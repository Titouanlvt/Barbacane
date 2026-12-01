#!/bin/bash
# Preuves du service des clés avec un VRAI TPM 2.0 logiciel (swtpm, marqué comme tel, D9) :
#   - clés créées dans le TPM, aucune clé privée ni aucun secret en clair dans le magasin ;
#   - signatures du TPM vérifiées par openssl avec la clé publique lue dans le TPM ;
#   - reprise de fichiers PEM de la 2.3.0 (tpm2_import) puis effacement des fichiers ;
#   - rôles par compte (SO_PEERCRED) : socket « racine » refusée à un autre compte ;
#   - production : moteur « fichiers » et CA de la PKI de TEST refusés au démarrage ;
#   - TPM redémarré : clés rechargées ; AUTRE TPM : clés inutilisables (non portables) ;
#   - clé d'audit : transition signée d'une clé en fichier vers la clé du TPM, journal vérifiable
#     avec l'une ou l'autre clé publique ;
#   - v2.5.0 : clé d'échange « secours » née dans le TPM ; clé de secours d'une borne chiffrée
#     pour elle (outil de la borne), ouverte par ECDH DANS le TPM, socket « console » seule.
# Prérequis : root, swtpm, tpm2-tools, openssl ; binaires dans ${CARGO_TARGET_DIR:-target}/debug.
#   tests/serveur/tpm.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
for o in swtpm tpm2_createprimary openssl; do
    command -v "$o" >/dev/null || { echo "prérequis absent : $o" >&2; exit 2; }
done
[ "$(id -u)" = 0 ] || { echo "à lancer en root (comptes des rôles)" >&2; exit 2; }
CIBLE=${CARGO_TARGET_DIR:-$PWD/target}
cargo build -q -p barbacane-cles -p barbacane-audit -p barbacane-agent
C=$CIBLE/debug/barbacane-cles A=$CIBLE/debug/barbacane-audit AG=$CIBLE/debug/barbacane-agent
W=$(mktemp -d "${TMPDIR:-/tmp}/tpm-XXXXXX"); chmod 755 "$W"
PIDS=()
fin() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    for f in "$W"/tpm*/pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; done
    rm -rf "$W"
}
trap fin EXIT
n=0 ko=0
ok() { n=$((n + 1)); echo "OK    $*"; }
echec() { ko=$((ko + 1)); echo "ÉCHEC $*"; }
si() { local m_ok=$1 m_ko=$2; shift 2; if "$@"; then ok "$m_ok"; else echec "$m_ko"; fi; }

port=$((20000 + RANDOM % 20000))
tpm_demarrer() { # ÉTAT PORT
    mkdir -p "$1"
    swtpm socket --tpmstate "dir=$1" --tpm2 --server "type=tcp,port=$2" --ctrl "type=tcp,port=$(($2 + 1))" \
        --flags not-need-init,startup-clear --daemon --pid "file=$1/pid"
    sleep 0.5
}
tpm_arreter() { kill "$(cat "$1/pid")"; sleep 0.5; }
conf() { # FICHIER MODE MOTEUR PORT [ca_bornes]
    cat > "$1" <<FIN
mode = $2
moteur = $3
tcti = swtpm:port=$4
magasin = $W/magasin
etat = $W/etat
travail = $W/run
sockets = $W/sockets
uid_services = 65534
uid_racine = 0
FIN
    [ -z "${5:-}" ] || echo "ca_bornes = $5" >> "$1"
}
servir() { # CONFIG JOURNAL
    "$C" servir "$1" 2> "$2" & PIDS+=($!)
    for _ in $(seq 50); do [ -S "$W/sockets/racine/socket" ] && grep -q prêt "$2" && return 0; sleep 0.2; done
    return 1
}
arreter_service() { kill "${PIDS[-1]}"; wait "${PIDS[-1]}" 2>/dev/null || true; unset 'PIDS[-1]'; rm -rf "$W/sockets"; }

echo "== TPM logiciel swtpm (port $port) : clés créées dans le TPM"
tpm_demarrer "$W/tpm1" "$port"
conf "$W/prod.conf" production tpm "$port"
"$C" initialiser "$W/prod.conf" > "$W/init.txt"
si "10 clés créées" "création incomplète" test "$(grep -c créée "$W/init.txt")" = 10
si "6 clés de signature et la clé d'échange « secours » nées dans le TPM (fixedtpm, sensitivedataorigin)" "clé hors TPM" \
    test "$(grep -c 'Tpm, NeeDansLeTpm' "$W/init.txt")" = 7
si "clé d'échange « secours » née dans le TPM" "clé « secours » hors TPM" grep -q '^secours : créée (Tpm, NeeDansLeTpm' "$W/init.txt"
si "secrets (poivre, pseudonymes, quarantaine) scellés" "secret non scellé" test "$(grep -c 'Scellee' "$W/init.txt")" = 3
si "magasin sans aucun champ en clair" "champ « clair » dans le magasin" bash -c "! grep -l '\"clair\"' '$W'/magasin/*.cle"
si "magasin sans clé PEM" "clé PEM dans le magasin" bash -c "! grep -rl 'PRIVATE KEY' '$W/magasin'"
si "fiches du magasin 0600" "droits trop larges" bash -c "[ -z \"\$(find '$W/magasin' -type f ! -perm 600)\" ]"

echo "== service (production) et signatures du TPM"
servir "$W/prod.conf" "$W/service.log" || { cat "$W/service.log"; exit 1; }
"$C" publique "$W/prod.conf" audit > "$W/audit.pub"
echo "journal à signer" > "$W/m"
"$C" signer "$W/prod.conf" audit "$W/m" > "$W/m.sig"
si "signature d'audit (P-384) du TPM vérifiée par openssl" "signature d'audit invalide" \
    openssl dgst -sha384 -verify "$W/audit.pub" -signature "$W/m.sig" "$W/m"
"$C" publique "$W/prod.conf" sauvegarde > "$W/sauv.pub"
"$C" signer "$W/prod.conf" sauvegarde "$W/m" > "$W/m2.sig"
si "signature de sauvegarde du TPM vérifiée" "signature de sauvegarde invalide" \
    openssl dgst -sha384 -verify "$W/sauv.pub" -signature "$W/m2.sig" "$W/m"
"$C" demande "$W/prod.conf" serveur "serveur barbacane" 10.0.2.15 10.0.3.15 > "$W/serveur.csr"
si "demande de certificat du serveur signée par le TPM" "demande invalide" \
    openssl req -in "$W/serveur.csr" -noout -verify
si "racine : signature avec la clé TLS refusée (rôle)" "racine signe avec la clé TLS" \
    bash -c "! '$C' signer '$W/prod.conf' serveur '$W/m' >/dev/null 2>&1"
chmod 755 "$C" "$W" "$W/prod.conf"
si "socket « racine » refusée à un autre compte (SO_PEERCRED)" "socket racine ouverte à nobody" \
    bash -c "! setpriv --reuid=65534 --regid=65534 --clear-groups '$C' publique '$W/prod.conf' audit >/dev/null 2>&1"
si "refus journalisé avec le compte de l'appelant" "refus non journalisé" grep -q "uid=65534 REFUS" "$W/service.log"
arreter_service

echo "== reprise des fichiers de la 2.3.0 (tpm2_import) puis effacement"
serveur/pki/racine-test.sh "$W/pki" > /dev/null 2>&1
rm -rf "$W/magasin"
cp "$W/pki/serveur/cle.pem" "$W/cle-serveur.pem"; cp "$W/pki/ca-bornes/cle.pem" "$W/cle-ca.pem"
openssl pkey -in "$W/cle-serveur.pem" -pubout > "$W/serveur.pub"
"$C" importer "$W/prod.conf" serveur "$W/cle-serveur.pem" > "$W/imp.txt"
"$C" importer "$W/prod.conf" ca-bornes "$W/cle-ca.pem" >> "$W/imp.txt"
head -c 32 /dev/urandom > "$W/poivre"; cp "$W/poivre" "$W/poivre.copie"
"$C" importer "$W/prod.conf" poivre-pin "$W/poivre" >> "$W/imp.txt"
si "clés importées dans le TPM" "import hors TPM" test "$(grep -c '(Tpm)' "$W/imp.txt")" = 2
si "fichiers de clés effacés après reprise" "fichier de clé encore présent" \
    bash -c "[ ! -e '$W/cle-serveur.pem' ] && [ ! -e '$W/cle-ca.pem' ] && [ ! -e '$W/poivre' ]"
servir "$W/prod.conf" "$W/service2.log" || { cat "$W/service2.log"; exit 1; }
"$C" etat "$W/prod.conf" > "$W/etat.txt"
si "état : clé du serveur importée dans le TPM" "état inattendu" grep -qP '^serveur\tTpm\tImportee' "$W/etat.txt"
arreter_service

echo "== production : PKI de TEST et clés en clair refusées"
conf "$W/prod-test-ca.conf" production tpm "$port" "$W/pki/ca-bornes/cert.pem"
si "service de production refusé avec la CA de la PKI de TEST" "CA de TEST acceptée en production" \
    bash -c "! '$C' servir '$W/prod-test-ca.conf' 2> '$W/refus.log'; grep -q 'PKI de TEST' '$W/refus.log'"
conf "$W/prod-fichiers.conf" production fichiers "$port"
si "moteur « fichiers » refusé en production" "moteur fichiers accepté en production" \
    bash -c "! '$C' etat '$W/prod-fichiers.conf' 2>&1 | grep -q '^mode'"
conf "$W/test-ca.conf" test tpm "$port" "$W/pki/ca-bornes/cert.pem"
servir "$W/test-ca.conf" "$W/service3.log" || { cat "$W/service3.log"; exit 1; }
si "mode test : CA de TEST acceptée, signalée au démarrage" "mode test non signalé" grep -q "MODE TEST" "$W/service3.log"
arreter_service

echo "== TPM redémarré, puis autre TPM"
tpm_arreter "$W/tpm1"; tpm_demarrer "$W/tpm1" "$port"
si "TPM redémarré : clés rechargées depuis le magasin" "clés perdues après redémarrage du TPM" \
    servir "$W/prod.conf" "$W/service4.log"
arreter_service
tpm_arreter "$W/tpm1"
tpm_demarrer "$W/tpm2" "$port"
si "AUTRE TPM : clés du magasin inutilisables (refus de démarrer)" "clés portées sur un autre TPM" \
    bash -c "! '$C' etat '$W/prod.conf' >/dev/null 2>&1"
tpm_arreter "$W/tpm2"; tpm_demarrer "$W/tpm1" "$port"

echo "== clé d'audit : transition signée fichier → TPM"
rm -rf "$W/magasin"; "$C" initialiser "$W/prod.conf" audit >/dev/null
servir "$W/prod.conf" "$W/service5.log" || { cat "$W/service5.log"; exit 1; }
mkdir -p "$W/a"; "$A" cle "$W/a" >/dev/null
J=$W/a/audit.jsonl
"$A" sceller "$J" "$W/a/cle-audit.pem" >/dev/null
"$A" consigner-purge-sauvegardes "$J" 1 0 >/dev/null
"$A" changer-cle "$J" "$W/a/cle-audit.pem" "tpm:$W/prod.conf" > "$W/a/transition.txt"
"$A" publique "tpm:$W/prod.conf" > "$W/a/nouvelle.pub"
"$A" consigner-purge-sauvegardes "$J" 2 0 >/dev/null
"$A" sceller "$J" "tpm:$W/prod.conf" >/dev/null
si "journal vérifié avec l'ANCIENNE clé publique" "vérification avec l'ancienne clé" "$A" verifier "$J" "$W/a/cle-audit.pub"
si "journal vérifié avec la NOUVELLE clé publique (TPM)" "vérification avec la nouvelle clé" "$A" verifier "$J" "$W/a/nouvelle.pub"
si "l'ancienne clé ne scelle plus" "ancienne clé encore acceptée" bash -c "! '$A' sceller '$J' '$W/a/cle-audit.pem' 2>/dev/null"
arreter_service

echo "== sauvegarde signée par la clé du TPM (format 2)"
rm -rf "$W/magasin"; "$C" initialiser "$W/prod.conf" sauvegarde >/dev/null
servir "$W/prod.conf" "$W/service6.log" || { cat "$W/service6.log"; exit 1; }
S=serveur/sauvegarde/barbacane-sauvegarde
bash "$S" cles-destinataire "$W/coffre" --sans-phrase >/dev/null
mkdir -p "$W/r/etc/barbacane-serveur" "$W/support"; echo "VERSION=essai" > "$W/r/etc/barbacane-serveur/serveur.conf"
echo /etc/barbacane-serveur > "$W/liste"
"$C" publique "$W/prod.conf" sauvegarde > "$W/signature.pub"
BARBACANE_CLES="$C" bash "$S" creer --destination "$W/support" --racine "$W/r" --liste "$W/liste" \
    --destinataire "$W/coffre/destinataire.pem" --cles "$W/prod.conf" --conservation-jours aucune > "$W/sauv.txt" 2>&1 || cat "$W/sauv.txt"
A1=$(find "$W/support" -name '*.cms' | head -1)
si "sauvegarde format 2 vérifiée avec la clé publique du TPM" "sauvegarde format 2 invalide" \
    bash "$S" verifier --archive "$A1" --cle-privee "$W/coffre/destinataire.cle.pem" --signataire "$W/signature.pub"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 2>/dev/null | openssl pkey -pubout > "$W/autre.pub"
si "sauvegarde refusée avec une autre clé publique" "signature d'un tiers acceptée" \
    bash -c "! bash '$S' verifier --archive '$A1' --cle-privee '$W/coffre/destinataire.cle.pem' --signataire '$W/autre.pub' >/dev/null 2>&1"
arreter_service

echo "== rôles : socket « passerelle » sans émission ni ouverture d'enveloppe"
rm -rf "$W/magasin"
cp "$W/pki/ca-bornes/cle.pem" "$W/cle-ca2.pem"
"$C" importer "$W/test-ca.conf" ca-bornes "$W/cle-ca2.pem" >/dev/null; "$C" initialiser "$W/test-ca.conf" >/dev/null
sed -i 's/^uid_services = 65534$/uid_services = 0/' "$W/test-ca.conf"
servir "$W/test-ca.conf" "$W/service7.log" || { cat "$W/service7.log"; exit 1; }
openssl ecparam -name prime256v1 -genkey -noout -out "$W/b.cle" 2>/dev/null
openssl req -new -key "$W/b.cle" -sha256 -subj "/CN=b" -out "$W/b.csr"
csr=$(sed ':a;N;$!ba;s/\n/\\n/g' "$W/b.csr")
req="{\"op\":\"emettre-borne\",\"csr_pem\":\"$csr\\n\",\"nom\":\"b1\",\"site\":\"site-1\",\"uuid\":\"0b6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11\"}"
si "passerelle : émission d'une borne REFUSÉE (rôle)" "passerelle : émission permise" \
    bash -c "! '$C' appel '$W/sockets/passerelle/socket' '$req' >/dev/null"
"$C" appel "$W/sockets/console/socket" "$req" > "$W/emis.json" || true
sed -n 's/.*"pem":"\([^"]*\)".*/\1/p' "$W/emis.json" | sed 's/\\n/\n/g' > "$W/b.pem"
si "console : borne émise par la CA du TPM, vérifiée par openssl" "émission par la console" \
    openssl verify -CAfile "$W/pki/racine/cert.pem" -untrusted "$W/pki/ca-bornes/cert.pem" "$W/b.pem"
si "émission journalisée par le service (appelant, série)" "émission non journalisée" grep -q "rôle=console.*émission borne série=" "$W/service7.log"
si "passerelle : ouverture d'enveloppe REFUSÉE (rôle)" "passerelle : ouverture permise" \
    bash -c "! '$C' appel '$W/sockets/passerelle/socket' '{\"op\":\"desenvelopper\",\"aad\":\"00\",\"enveloppe\":\"00\"}' >/dev/null"
# v2.5.0 : clé de secours d'une borne chiffrée (outil de la borne) pour la clé d'échange du TPM.
spki=$("$C" appel "$W/sockets/passerelle/socket" '{"op":"publique","cle":"secours"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["hex"])')
CLE_ESSAI=cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv
echo "$CLE_ESSAI" | "$AG" sceller-secours "$spki" 0b4a3d6e-1f2a-4c5d-8e9f-a0b1c2d3e4f5 > "$W/depot.json"
si "dépôt de la borne sans la clé en clair" "clé de secours en clair dans le dépôt" bash -c "! grep -q '$CLE_ESSAI' '$W/depot.json'"
ouvrir=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps({"op":"ouvrir-secours","luks_uuid":d["luks_uuid"],"cle":d["cle"]}))' "$W/depot.json")
si "passerelle : ouverture d'une clé de secours REFUSÉE (rôle)" "passerelle : clé de secours ouverte" \
    bash -c "! '$C' appel '$W/sockets/passerelle/socket' '$ouvrir' >/dev/null"
"$C" appel "$W/sockets/console/socket" "$ouvrir" > "$W/ouverte.json" || true
si "console : clé de secours ouverte par ECDH dans le TPM (tpm2_ecdhzgen)" "ouverture de la clé de secours" \
    grep -q "\"texte\":\"$CLE_ESSAI\"" "$W/ouverte.json"
si "ouverture journalisée (appelant, disque), jamais la clé" "ouverture non journalisée ou clé au journal" \
    bash -c "grep -q 'rôle=console.*ouverture d.une clé de secours de borne luks=0b4a3d6e' '$W/service7.log' && ! grep -q '$CLE_ESSAI' '$W/service7.log'"
arreter_service

echo "BILAN : $n OK, $ko ÉCHEC"
[ "$ko" = 0 ]
