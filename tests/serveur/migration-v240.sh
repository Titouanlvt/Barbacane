#!/bin/bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Banc de migration d'un serveur 2.3.0 → 2.4.0 (vrais binaires des deux versions, mêmes fichiers,
# TPM logiciel swtpm, serveur/maj/barbacane-migrer-2.4 en mode banc) :
#   1. 2.3.0 : PKI de TEST et clés EN FICHIERS (TLS, CA bornes, CA administrateurs, audit, sauvegarde,
#      client Syslog, poivre, pseudonymes, quarantaine), borne enrôlée par le protocole réel,
#      rapports, Console, journal scellé, sauvegarde au format 1 ;
#   2. migration : clés et secrets dans le TPM, fichiers effacés, clé d'audit remplacée (transition
#      signée), configurations sans clé ;
#   3. 2.4.0 sur les MÊMES données : la borne de la 2.3.0 est toujours acceptée (même certificat), la
#      Console aussi (admin-01), une nouvelle borne est enrôlée par la CA émettrice du service des
#      clés, révocation publiée avec les révocations antérieures, journal vérifiable avec l'ancienne
#      ET la nouvelle clé publique, pseudonyme, PIN et enveloppe de quarantaine de la 2.3.0 toujours
#      valides (secrets conservés), sauvegarde 2.3.0 relue, nouvelle sauvegarde signée par le TPM ;
#      retour arrière : la 2.3.0 refuse la configuration 2.4.0 (jamais en silence).
#   tests/serveur/migration-v240.sh BINS_2_3_0 BINS_2_4_0 SOURCES_2_3_0 DOSSIER
# BINS_* : barbacane-passerelle, barbacane-registre, barbacane-web, barbacane-audit (+ barbacane-cles
# pour la 2.4.0) ; SOURCES_2_3_0 : arbre de la 2.3.0 (script de sauvegarde). Root ; swtpm, tpm2-tools,
# openssl, curl.
set -euo pipefail
A=$(realpath "$1"); N=$(realpath "$2"); S23=$(realpath "$3"); W=$(realpath -m "$4")
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ko=0 nok=0
ok() { nok=$((nok + 1)); echo "OK : $*"; }
echec() { echo "ÉCHEC : $*" >&2; ko=1; }
rm -rf "$W"; mkdir -p "$W"
"$REPO/serveur/pki/racine-test.sh" --cas-de-test "$W/pki" >/dev/null 2>&1
P=$W/pki
# Arborescence d'un serveur : ETC (/etc/barbacane-serveur), H (/var/lib/barbacane-serveur/svc).
ETC=$W/etc H=$W/svc K=$W/etc-cles R=$W/svc/etat/registre HORS=$W/hors-serveur
mkdir -p "$ETC/audit" "$ETC/sauvegarde" "$H/pki" "$H/web" "$H/etat" "$K" "$HORS"
cp "$P/serveur/chaine.pem" "$H/pki/chaine.pem"; cp "$P/ca-bornes/cert.pem" "$H/pki/ca-bornes.pem"
cp "$P/ca-bornes/crl.pem" "$H/etat/crl-bornes.pem"
cp "$P/ca-administrateurs/cert.pem" "$H/web/ca-administrateurs.pem"; cp "$P/ca-administrateurs/crl.pem" "$H/web/crl-administrateurs.pem"
( umask 077; cp "$P/serveur/cle.pem" "$H/pki/cle.pem"; cp "$P/ca-bornes/cle.pem" "$H/pki/cle-ca-bornes.pem"
  cp "$P/ca-administrateurs/cle.pem" "$H/web/cle-ca-administrateurs.pem" )
MDP="Banc de migration 2.3.0 vers 2.4.0"
( umask 077; printf '%s\n' "$MDP" | "$A/barbacane-web" compte admin-01 administrateur "$P/administrateurs/admin-01.cert.pem" > "$H/web/comptes" )
"$A/barbacane-audit" cle "$ETC/audit" >/dev/null
cp "$ETC/audit/cle-audit.pub" "$H/web/cle-audit.pub"
bash "$S23/serveur/sauvegarde/barbacane-sauvegarde" cles-signature "$ETC/sauvegarde" >/dev/null
bash "$S23/serveur/sauvegarde/barbacane-sauvegarde" cles-destinataire "$HORS/coffre" --sans-phrase >/dev/null
PG=$(shuf -i 20000-29990 -n 1); PW=$((PG + 1)); PE=$((PG + 2)) # sous la plage des ports éphémères
cat > "$H/pki/passerelle.conf" <<FIN
adresse = 127.0.0.1
port = $PG
port_enrolement = $PE
chaine_serveur = $H/pki/chaine.pem
cle_serveur = $H/pki/cle.pem
ca_bornes = $H/pki/ca-bornes.pem
cle_ca_bornes = $H/pki/cle-ca-bornes.pem
crl_bornes = $H/etat/crl-bornes.pem
registre = $R
FIN
cp "$H/pki/passerelle.conf" "$H/registre.conf"
cat > "$H/web/web.conf" <<FIN
adresse = 127.0.0.1
port = $PW
chaine_serveur = $H/pki/chaine.pem
cle_serveur = $H/pki/cle.pem
ca_administrateurs = $H/web/ca-administrateurs.pem
crl_administrateurs = $H/web/crl-administrateurs.pem
cle_ca_administrateurs = $H/web/cle-ca-administrateurs.pem
comptes = $H/web/comptes
passerelle = $H/pki/passerelle.conf
cle_audit_publique = $H/web/cle-audit.pub
FIN
chmod 400 "$H/pki/passerelle.conf" "$H/registre.conf" "$H/web/web.conf"
U=https://127.0.0.1:$PW
PIDS=()
arreter() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done; PIDS=(); }
TPM_PID=''
trap 'arreter; [ -z "$TPM_PID" ] || kill "$TPM_PID" 2>/dev/null || true' EXIT
lancer_web() { # BINS
    "$1/barbacane-web" "$H/web/web.conf" >> "$W/web.log" 2>&1 &
    PIDS+=($!)
    for _ in $(seq 60); do
        curl --silent --insecure --max-time 5 --cert "$P/administrateurs/admin-01.cert.pem" --key "$P/administrateurs/admin-01.cle.pem" \
            -o /dev/null "$U/connexion" 2>/dev/null && return 0
        sleep 0.25
    done
    echo "Console non démarrée : $(tail -n 5 "$W/web.log")" >&2; return 1
}
C=(--silent --max-time 30 --insecure --cert "$P/administrateurs/admin-01.cert.pem" --key "$P/administrateurs/admin-01.cle.pem")
champ() { sed -n "s/.*name=\"$2\" value=\"\([^\"]*\)\".*/\1/p" "$1" | head -1; }
connexion() {
    rm -f "$W/jar"
    curl "${C[@]}" -c "$W/jar" -o "$W/cx.html" "$U/connexion" || true
    curl "${C[@]}" -b "$W/jar" -c "$W/jar" -o /dev/null --data-urlencode "csrf=$(champ "$W/cx.html" csrf)" \
        --data-urlencode identifiant=admin-01 --data-urlencode "mot_de_passe=$MDP" "$U/connexion" || true
    curl "${C[@]}" -b "$W/jar" -o "$W/tableau.html" -w '%{http_code}' "$U/tableau" || true
}
H_P=passerelle.barbacane.invalid
CP=(--silent --max-time 30 --cacert "$P/racine/cert.pem")
enroler() { # BINS NOM → $W/NOM.pem, $W/NOM.cle
    local j csr r id emp
    j=$("$1/barbacane-registre" "$H/registre.conf" jeton labo | tail -n 1)
    openssl ecparam -name prime256v1 -genkey -noout -out "$W/$2.cle"
    openssl req -new -key "$W/$2.cle" -sha256 -subj "/CN=borne" -out "$W/$2.csr"
    csr=$(sed ':a;N;$!ba;s/\n/\\n/g' "$W/$2.csr")
    r=$(curl "${CP[@]}" --resolve "$H_P:$PE:127.0.0.1" -H 'Content-Type: application/json' \
        --data "{\"version\":1,\"jeton\":\"${j#*-}\",\"csr_pem\":\"$csr\\n\",\"version_logiciel\":\"2.3.0\"}" "https://$H_P:$PE/enrolement/demande" || true)
    id=$(sed -n 's/.*"demande_id":"\([0-9a-f]*\)".*/\1/p' <<<"$r"); emp=$(sed -n 's/.*"empreinte":"\([0-9a-f]*\)".*/\1/p' <<<"$r")
    "$1/barbacane-registre" "$H/registre.conf" valider "$id" "$emp" "$2" > "$W/$2.uuid" 2>&1 || true
    r=$(curl "${CP[@]}" --resolve "$H_P:$PE:127.0.0.1" -H 'Content-Type: application/json' --data "{\"version\":1,\"demande_id\":\"$id\"}" "https://$H_P:$PE/enrolement/retrait" || true)
    printf '%b' "$(sed -n 's/.*"certificat_pem":"\([^"]*\)".*/\1/p' <<<"$r")" > "$W/$2.pem"
}
rapport() { # NOM → réponse (rapport de passage par mTLS)
    curl "${CP[@]}" --cert "$W/$1.pem" --key "$W/$1.cle" --resolve "$H_P:$PG:127.0.0.1" -H 'Content-Type: application/json' \
        --data "{\"version\":1,\"id\":\"$(cat /proc/sys/kernel/random/uuid)\",\"horodatage\":$(date +%s),\"verdict\":\"sain\",\"support\":\"$(printf s | sha256sum | cut -c1-64)\",\"partie\":1,\"parties\":1,\"fichiers\":[{\"taille\":3,\"sha256\":\"$(printf '%064d' 1)\",\"verdict\":\"sain\"}]}" \
        "https://$H_P:$PG/rapport/passage" 2>&1 || true
}

echo "== 1. Serveur 2.3.0 (clés et secrets EN FICHIERS)"
"$A/barbacane-passerelle" "$H/pki/passerelle.conf" >> "$W/passerelle.log" 2>&1 &
PIDS+=($!); sleep 1
enroler "$A" borne-23
grep -q '"deja_recu":false' <<<"$(rapport borne-23)" && ok "2.3.0 : borne enrôlée par le protocole réel, rapport de passage reçu" || echec "2.3.0 : borne"
lancer_web "$A"
[ "$(connexion)" = 200 ] && ok "2.3.0 : Console, admin-01 connecté" || echec "2.3.0 : connexion"
arreter
"$A/barbacane-audit" sceller "$R/audit.jsonl" "$ETC/audit/cle-audit.pem" >/dev/null
"$A/barbacane-audit" verifier "$R/audit.jsonl" "$ETC/audit/cle-audit.pub" >/dev/null && ok "2.3.0 : journal scellé par la clé d'audit EN FICHIER" || echec "2.3.0 : journal"
# Secrets créés par la 2.3.0 (passerelle : poivre et pseudonymes ; quarantaine et client Syslog
# comme au premier usage).
mkdir -p "$R/quarantaine" "$R/syslog"
( umask 077; head -c 32 /dev/urandom > "$R/quarantaine/cle-quarantaine"; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$R/syslog/client.cle.pem" )
for f in "$R/utilisateurs/poivre-pin" "$R/utilisateurs/cle-pseudonyme"; do [ -f "$f" ] || echec "2.3.0 : $f non créé"; done
n_cles=$(grep -rlE -- '-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----' "$ETC" "$H" | wc -l)
ok "2.3.0 : $n_cles clés privées en fichier + 3 secrets de 32 octets (état de départ)"
# Valeurs de référence calculées HORS du serveur avec les secrets de la 2.3.0 (copies gardées hors
# de l'arborescence) : pseudonyme (HMAC-SHA256), PIN Argon2id poivré, enveloppe de quarantaine.
cp "$R/utilisateurs/poivre-pin" "$R/utilisateurs/cle-pseudonyme" "$R/quarantaine/cle-quarantaine" "$HORS/"
PS_ATTENDU="u-$(printf 'j.dupont' | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$(od -An -tx1 -v "$HORS/cle-pseudonyme" | tr -d ' \n')" -binary | head -c 8 | od -An -tx1 | tr -d ' \n')"
cat > "$HORS/essai.conf" <<FIN
mode = test
moteur = fichiers
magasin = $HORS/magasin
etat = $HORS/etat
travail = $HORS/travail
sockets = $HORS/sockets
uid_services = $(id -u)
uid_racine = $(id -u)
FIN
"$N/barbacane-cles" importer "$HORS/essai.conf" poivre-pin "$HORS/poivre-pin" --garder >/dev/null
"$N/barbacane-cles" importer "$HORS/essai.conf" quarantaine "$HORS/cle-quarantaine" --garder >/dev/null
"$N/barbacane-cles" servir "$HORS/essai.conf" 2>/dev/null &
PIDS+=($!)
for _ in $(seq 50); do [ -S "$HORS/sockets/console/socket" ] && break; sleep 0.2; done
PHC=$("$N/barbacane-cles" appel "$HORS/sockets/console/socket" '{"op":"hacher-pin","pin":"24681357"}' | sed -n 's/.*"texte":"\([^"]*\)".*/\1/p')
CLE_FICHIER=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
ENV=$("$N/barbacane-cles" appel "$HORS/sockets/console/socket" "{\"op\":\"envelopper\",\"aad\":\"616164\",\"clair\":\"$CLE_FICHIER\"}" | sed -n 's/.*"hex":"\([^"]*\)".*/\1/p')
arreter
[ -n "$PHC" ] && [ -n "$ENV" ] && ok "références 2.3.0 : PIN haché avec le poivre de la 2.3.0, clé de fichier enveloppée par sa clé de quarantaine" || echec "références"
echo /svc/web > "$HORS/liste"
bash "$S23/serveur/sauvegarde/barbacane-sauvegarde" creer --destination "$HORS" --racine "$W" --liste "$HORS/liste" \
    --destinataire "$HORS/coffre/destinataire.pem" --signature-cle "$ETC/sauvegarde/signature.cle.pem" \
    --signature-cert "$ETC/sauvegarde/signature.pem" --conservation-jours aucune >/dev/null
S1=$(find "$HORS" -maxdepth 1 -name '*.cms' | head -1)
[ -f "$S1" ] && ok "2.3.0 : sauvegarde au format 1 (CMS signé par la clé en fichier)" || echec "sauvegarde 2.3.0"

echo "== 2. Migration 2.3.0 → 2.4.0 (TPM logiciel swtpm)"
port=$(shuf -i 40001-50000 -n 1)
mkdir -p "$W/tpm"
swtpm socket --tpmstate "dir=$W/tpm" --tpm2 --server "type=tcp,port=$port" --ctrl "type=tcp,port=$((port + 1))" \
    --flags not-need-init,startup-clear > "$W/swtpm.log" 2>&1 &
TPM_PID=$!; sleep 1
cat > "$K/cles.conf" <<FIN
mode = test
moteur = tpm
tcti = swtpm:port=$port
magasin = $W/var-cles/magasin
etat = $W/var-cles/etat
travail = $W/run-cles/travail
sockets = $W/run-cles
uid_services = $(id -u)
uid_racine = $(id -u)
ca_bornes = $K/ca-bornes.pem
ca_administrateurs = $K/ca-administrateurs.pem
racine = $K/racine.pem
FIN
mkdir -p "$W/tmp"
if env SYSTEME=0 ETC="$ETC" SVC_H="$H" K="$K" CONF="$K/cles.conf" CL="$N/barbacane-cles" AUDIT="$N/barbacane-audit" \
    SOCKET_PASSERELLE="$W/run-cles/passerelle/socket" SOCKET_REGISTRE="$W/run-cles/console/socket" \
    SOCKET_WEB="$W/run-cles/console/socket" TMPDIR_CLES="$W/tmp" JOURNAL_SERVICE="$W/service-migration.log" \
    bash "$REPO/serveur/maj/barbacane-migrer-2.4" > "$W/migration.txt" 2>&1; then
    ok "barbacane-migrer-2.4 : terminée ($(tail -n 1 "$W/migration.txt" | cut -c1-140))"
else
    echec "migration : $(tail -n 8 "$W/migration.txt")"
fi
reste=$(grep -rlE -- '-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----' "$ETC" "$H" "$K" "$W/var-cles" 2>/dev/null || true)
[ -z "$reste" ] && ok "après migration : aucune clé privée en fichier (était : $n_cles)" || echec "clés encore en fichier : $reste"
for f in "$R/utilisateurs/poivre-pin" "$R/utilisateurs/cle-pseudonyme" "$R/quarantaine/cle-quarantaine" "$ETC/audit/cle-audit.pem" "$ETC/sauvegarde/signature.cle.pem"; do
    [ ! -e "$f" ] || echec "secret encore en fichier : $f"
done
[ -f "$R/utilisateurs/secrets-dans-le-tpm" ] && ok "secrets de 32 octets effacés, marque « secrets-dans-le-tpm » posée" || echec "marque absente"
grep -qE '^(cle_serveur|cle_ca_bornes|cle_ca_administrateurs)' "$H/pki/passerelle.conf" "$H/registre.conf" "$H/web/web.conf" \
    && echec "configuration avec clé en fichier" || ok "configurations réécrites : aucune clé en fichier, socket du service des clés, mode test"
"$N/barbacane-cles" etat "$K/cles.conf" > "$W/etat.txt" 2>&1 || true
grep -qP '^serveur\tTpm\tImportee' "$W/etat.txt" && grep -qP '^ca-bornes\tTpm\tImportee' "$W/etat.txt" && grep -qP '^ca-administrateurs\tTpm\tImportee' "$W/etat.txt" \
    && grep -qP '^audit\tTpm\tNeeDansLeTpm' "$W/etat.txt" && grep -qP '^poivre-pin\tScellee\tImportee' "$W/etat.txt" \
    && ok "clés reprises dans le TPM (TLS, CA bornes, CA administrateurs, Syslog : tpm2_import ; poivre, pseudonymes, quarantaine : scellés), audit et sauvegarde nées dans le TPM" \
    || echec "état des clés : $(tr '\n' ' ' < "$W/etat.txt")"
grep -q 'cle_audit_remplacee' "$R/audit.jsonl" && ok "journal : remplacement de la clé d'audit inscrit (signé par l'ancienne clé)" || echec "transition d'audit absente"

echo "== 3. Serveur 2.4.0 sur les mêmes données"
rm -rf "$W/run-cles"   # sockets du service lancé par la migration (arrêté)
"$N/barbacane-cles" servir "$K/cles.conf" 2> "$W/service.log" &
PIDS+=($!)
for _ in $(seq 50); do grep -q prêt "$W/service.log" && [ -S "$W/run-cles/racine/socket" ] && break; sleep 0.2; done
"$N/barbacane-passerelle" "$H/pki/passerelle.conf" >> "$W/passerelle.log" 2>&1 &
PIDS+=($!); sleep 1.5
grep -q '"deja_recu":false' <<<"$(rapport borne-23)" \
    && ok "2.4.0 : la borne enrôlée en 2.3.0 est toujours acceptée (même certificat, TLS signé par le TPM)" || echec "2.4.0 : borne 2.3.0 refusée ($(tail -n 3 "$W/passerelle.log"))"
lancer_web "$N"
[ "$(connexion)" = 200 ] && ok "2.4.0 : Console, admin-01 connecté avec le même certificat et le même mot de passe" || echec "2.4.0 : connexion ($(tail -n 3 "$W/web.log"))"
grep -q 'MODE TEST' "$W/cx.html" && ok "2.4.0 : bandeau « MODE TEST » sur la page de connexion" || echec "bandeau MODE TEST absent"
enroler "$N" borne-24
grep -q '"deja_recu":false' <<<"$(rapport borne-24)" && grep -q 'émission borne' "$W/service.log" \
    && ok "2.4.0 : nouvelle borne enrôlée par la CA émettrice du service des clés (émission journalisée)" || echec "2.4.0 : enrôlement"
uuid23=$(grep -o '[0-9a-f]\{8\}-[0-9a-f-]\{27\}' "$W/borne-23.uuid" | head -1)
"$N/barbacane-registre" "$H/registre.conf" revoquer "$uuid23" cle-suspecte >/dev/null
r=$(rapport borne-23)
serie_rev=$(openssl x509 -in "$P/bornes/borne-revoquee.cert.pem" -noout -serial | cut -d= -f2)
! grep -q '"deja_recu"' <<<"$r" && openssl crl -in "$H/etat/crl-bornes.pem" -noout -text | grep -qi "$serie_rev" \
    && ok "révocation publiée par le service : borne 2.3.0 refusée, révocation antérieure (borne-revoquee) conservée dans la CRL" \
    || echec "révocation : $r"
"$N/barbacane-audit" verifier "$R/audit.jsonl" "$ETC/audit/cle-audit-2.3.pub" >/dev/null && "$N/barbacane-audit" verifier "$R/audit.jsonl" "$ETC/audit/cle-audit.pub" >/dev/null \
    && ok "journal d'audit vérifiable de bout en bout avec l'ANCIENNE (2.3.0) et la NOUVELLE (TPM) clé publique" || echec "vérification du journal"
"$N/barbacane-audit" sceller "$R/audit.jsonl" "tpm:$K/cles.conf" >/dev/null && "$N/barbacane-audit" verifier "$R/audit.jsonl" "$ETC/audit/cle-audit-2.3.pub" >/dev/null \
    && ok "scellement par la clé du TPM, chaîne toujours vérifiable avec la clé 2.3.0" || echec "scellement 2.4.0"
SC=$W/run-cles/console/socket
ps=$("$N/barbacane-cles" appel "$SC" '{"op":"pseudonyme","identifiant":"j.dupont"}' | sed -n 's/.*"texte":"\([^"]*\)".*/\1/p')
[ "$ps" = "$PS_ATTENDU" ] && ok "pseudonyme inchangé ($ps = HMAC de la clé 2.3.0)" || echec "pseudonyme : $ps au lieu de $PS_ATTENDU"
"$N/barbacane-cles" appel "$SC" "{\"op\":\"verifier-pin\",\"phc\":\"$PHC\",\"pin\":\"24681357\"}" | grep -q '"oui":true' \
    && ! "$N/barbacane-cles" appel "$SC" "{\"op\":\"verifier-pin\",\"phc\":\"$PHC\",\"pin\":\"24681358\"}" | grep -q '"oui":true' \
    && ok "PIN haché avec le poivre 2.3.0 vérifié par le TPM (bon PIN accepté, mauvais refusé)" || echec "PIN 2.3.0"
"$N/barbacane-cles" appel "$SC" "{\"op\":\"desenvelopper\",\"aad\":\"616164\",\"enveloppe\":\"$ENV\"}" | grep -q "\"hex\":\"$CLE_FICHIER\"" \
    && ok "enveloppe de quarantaine de la 2.3.0 ouverte par la clé scellée" || echec "enveloppe de quarantaine"
bash "$REPO/serveur/sauvegarde/barbacane-sauvegarde" verifier --archive "$S1" --cle-privee "$HORS/coffre/destinataire.cle.pem" \
    --signataire "$ETC/sauvegarde/signature-2.3.pem" >/dev/null 2>&1 && ok "sauvegarde 2.3.0 (format 1) relue avec l'ancien certificat gardé" || echec "sauvegarde 2.3.0"
mkdir -p "$HORS/s2"
BARBACANE_CLES="$N/barbacane-cles" bash "$REPO/serveur/sauvegarde/barbacane-sauvegarde" creer --destination "$HORS/s2" --racine "$W" \
    --liste "$HORS/liste" --destinataire "$HORS/coffre/destinataire.pem" --cles "$K/cles.conf" --conservation-jours aucune \
    --signature-cle "$W/absente" >/dev/null 2>&1 || true
S2=$(find "$HORS/s2" -name '*.cms' | head -1)
[ -n "$S2" ] && bash "$REPO/serveur/sauvegarde/barbacane-sauvegarde" verifier --archive "$S2" --cle-privee "$HORS/coffre/destinataire.cle.pem" \
    --signataire "$ETC/sauvegarde/signature.pub" >/dev/null 2>&1 && ok "nouvelle sauvegarde signée par la clé du TPM (format 2)" || echec "sauvegarde 2.4.0"
arreter
echo "== 4. Retour arrière vers la 2.3.0"
set +e; "$A/barbacane-passerelle" --verifier-config "$H/pki/passerelle.conf" > "$W/retour.txt" 2>&1; c=$?; set -e
[ "$c" != 0 ] && ok "retour arrière : la 2.3.0 refuse la configuration 2.4.0 (code $c : $(head -c 100 "$W/retour.txt")) — restauration de la sauvegarde 2.3.0 nécessaire" \
    || echec "retour arrière : la 2.3.0 démarre avec la configuration 2.4.0"
echo "BILAN : $nok OK"
[ "$ko" = 0 ] && echo "MIGRATION 2.3.0 → 2.4.0 : OK"
exit "$ko"
