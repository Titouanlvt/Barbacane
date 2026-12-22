#!/bin/bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Banc de migration 2.4.0/2.5.0 → 2.6.0 (PIN d'administration nominatifs), vrais binaires des deux
# versions sur les MÊMES fichiers (mode test, clés en fichiers : la migration ne touche aucune clé) :
#   1. serveur 2.4.0 : borne enrôlée par le protocole réel, Console (admin-01) ; borne 2.4.0
#      (barbacane-admind, simulation) : PIN partagé posé à l'installation ;
#   2. serveur 2.6.0 : comptes conservés, liste des PIN de borne publiée vide au démarrage, la borne
#      reçoit un cache vide ; admind 2.6.0 sur l'état de la 2.4.0 avec la configuration de l'agent :
#      TRANSITION (PIN partagé toujours accepté, connexion rapportée « pin-partage ») ;
#   3. PIN de borne défini dans la Console (mot de passe exigé), cache reçu par la borne (vraie
#      réponse de la passerelle posée comme le ferait l'agent) : PIN partagé effacé et REFUSÉ,
#      admin-01 connecté par son PIN, actions rapportées à son nom ; événements transmis à la
#      passerelle → journal d'audit (schéma 4) nominatif, rejeu sans doublon, journal vérifiable ;
#   4. PIN retiré dans la Console : nouvelle version du cache, PIN refusé par la borne ;
#   5. retour arrière : la Console 2.4.0 refuse la base des comptes 2.6.0 (jamais en silence).
#   [DEPART=2.5.1] tests/serveur/migration-v260.sh BINS_DÉPART BINS_2_6_0 DOSSIER
# BINS_* : barbacane-passerelle, barbacane-registre, barbacane-web, barbacane-audit, barbacane-admind.
# Prérequis : openssl, curl, python3.
set -euo pipefail
A=$(realpath "$1"); N=$(realpath "$2"); W=$(realpath -m "$3")
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ko=0 nok=0
ok() { nok=$((nok + 1)); echo "OK : $*"; }
echec() { echo "ÉCHEC : $*" >&2; ko=1; }
rm -rf "$W"; mkdir -p "$W"
"$REPO/serveur/pki/racine-test.sh" --cas-de-test "$W/pki" >/dev/null 2>&1
P=$W/pki
H=$W/svc R=$W/svc/etat/registre ETC=$W/etc
mkdir -p "$H/pki" "$H/web" "$H/etat" "$ETC/audit"
cp "$P/serveur/chaine.pem" "$H/pki/chaine.pem"; cp "$P/ca-bornes/cert.pem" "$H/pki/ca-bornes.pem"
cp "$P/ca-bornes/crl.pem" "$H/etat/crl-bornes.pem"
cp "$P/ca-administrateurs/cert.pem" "$H/web/ca-administrateurs.pem"; cp "$P/ca-administrateurs/crl.pem" "$H/web/crl-administrateurs.pem"
( umask 077; cp "$P/serveur/cle.pem" "$H/pki/cle.pem"; cp "$P/ca-bornes/cle.pem" "$H/pki/cle-ca-bornes.pem"
  cp "$P/ca-administrateurs/cle.pem" "$H/web/cle-ca-administrateurs.pem" )
chmod 400 "$H/web/cle-ca-administrateurs.pem"
DEPART=${DEPART:-2.4.0} # version des binaires de départ (libellés)
MDP="Banc de migration $DEPART vers 2.6.0"
PIN=502817 PIN_PARTAGE=246813
( umask 077; printf '%s\n' "$MDP" | "$A/barbacane-web" compte admin-01 administrateur "$P/administrateurs/admin-01.cert.pem" > "$H/web/comptes" )
"$A/barbacane-audit" cle "$ETC/audit" >/dev/null
cp "$ETC/audit/cle-audit.pub" "$H/web/cle-audit.pub"
PG=$(shuf -i 20000-29990 -n 1); PW=$((PG + 1)); PE=$((PG + 2))
cat > "$H/pki/passerelle.conf" <<FIN
mode = test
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
mode = test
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
trap arreter EXIT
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
lancer_passerelle() { # BINS
    "$1/barbacane-passerelle" "$H/pki/passerelle.conf" >> "$W/passerelle.log" 2>&1 &
    PIDS+=($!); sleep 1.5
}
C=(--silent --max-time 60 --insecure --cert "$P/administrateurs/admin-01.cert.pem" --key "$P/administrateurs/admin-01.cle.pem")
champ() { sed -n "s/.*name=\"$2\" value=\"\([^\"]*\)\".*/\1/p" "$1" | head -1; }
connexion() {
    rm -f "$W/jar"
    curl "${C[@]}" -c "$W/jar" -o "$W/cx.html" "$U/connexion" || true
    curl "${C[@]}" -b "$W/jar" -c "$W/jar" -o /dev/null --data-urlencode "csrf=$(champ "$W/cx.html" csrf)" \
        --data-urlencode identifiant=admin-01 --data-urlencode "mot_de_passe=$MDP" "$U/connexion" || true
    curl "${C[@]}" -b "$W/jar" -o "$W/tableau.html" -w '%{http_code}' "$U/tableau" || true
}
console_post() { # CHEMIN champ=valeur… → code HTTP ; page dans $W/post.html
    local chemin=$1; shift
    curl "${C[@]}" -b "$W/jar" -o "$W/pinpage.html" "$U/pin-borne" || true
    local args=(--data-urlencode "csrf=$(champ "$W/pinpage.html" csrf)")
    for c in "$@"; do args+=(--data-urlencode "$c"); done
    curl "${C[@]}" -b "$W/jar" -o "$W/post.html" -w '%{http_code}' "${args[@]}" "$U$chemin" || true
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
        --data "{\"version\":1,\"jeton\":\"${j#*-}\",\"csr_pem\":\"$csr\\n\",\"version_logiciel\":\"$DEPART\"}" "https://$H_P:$PE/enrolement/demande" || true)
    id=$(sed -n 's/.*"demande_id":"\([0-9a-f]*\)".*/\1/p' <<<"$r"); emp=$(sed -n 's/.*"empreinte":"\([0-9a-f]*\)".*/\1/p' <<<"$r")
    "$1/barbacane-registre" "$H/registre.conf" valider "$id" "$emp" "$2" > "$W/$2.uuid" 2>&1 || true
    r=$(curl "${CP[@]}" --resolve "$H_P:$PE:127.0.0.1" -H 'Content-Type: application/json' --data "{\"version\":1,\"demande_id\":\"$id\"}" "https://$H_P:$PE/enrolement/retrait" || true)
    printf '%b' "$(sed -n 's/.*"certificat_pem":"\([^"]*\)".*/\1/p' <<<"$r")" > "$W/$2.pem"
}
borne() { # ROUTE CORPS → réponse (mTLS de la borne « borne-24 »)
    curl "${CP[@]}" --cert "$W/borne-24.pem" --key "$W/borne-24.cle" --resolve "$H_P:$PG:127.0.0.1" -H 'Content-Type: application/json' \
        --data "$2" "https://$H_P:$PG$1" 2>&1 || true
}
# Borne simulée : barbacane-admind (dry_run) sur un état persistant ; requêtes sur sa socket.
B=$W/borne; mkdir -p "$B/etat" "$B/agent" "$B/run"
cat > "$B/admind.toml" <<FIN
socket = "$B/admin.sock"
state_dir = "$B/etat"
analyzer_config = "$B/analyzer.toml"
analyzer_url = "http://127.0.0.1:9"
dry_run = true
agent_config = "$B/agent.toml"
FIN
printf 'listen = "127.0.0.1:8042"\n' > "$B/analyzer.toml"
ADMIND_PID=''
admind() { # BINS : (re)lance admind
    [ -z "$ADMIND_PID" ] || { kill "$ADMIND_PID" 2>/dev/null || true; wait "$ADMIND_PID" 2>/dev/null || true; }
    rm -f "$B/admin.sock"
    RUST_LOG=info "$1/barbacane-admind" -c "$B/admind.toml" >> "$B/admind.log" 2>&1 &
    ADMIND_PID=$!; PIDS+=("$ADMIND_PID")
    for _ in $(seq 50); do [ -S "$B/admin.sock" ] && return 0; sleep 0.1; done
    echo "admind non démarré" >&2; return 1
}
op() { # JSON → réponse d'admind
    python3 -I -c 'import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()+b"\n")
print(s.makefile().readline().strip())' "$B/admin.sock" "$1"
}
jeton() { sed -n 's/.*"token":"\([0-9a-f]*\)".*/\1/p' <<<"$1"; }

echo "== 1. Serveur et borne $DEPART"
lancer_passerelle "$A"
enroler "$A" borne-24
[ -s "$W/borne-24.pem" ] && ok "$DEPART : borne enrôlée par le protocole réel" || echec "$DEPART : enrôlement"
lancer_web "$A"
[ "$(connexion)" = 200 ] && ok "$DEPART : Console, admin-01 connecté" || echec "$DEPART : connexion"
arreter
"$A/barbacane-audit" sceller "$R/audit.jsonl" "$ETC/audit/cle-audit.pem" >/dev/null
printf '%s\n' "$PIN_PARTAGE" | "$A/barbacane-admind" -c "$B/admind.toml" --set-pin >/dev/null
admind "$A"
t=$(jeton "$(op "{\"op\":\"login\",\"pin\":\"$PIN_PARTAGE\"}")")
[ -n "$t" ] && ok "borne $DEPART : PIN partagé posé à l'installation, connexion" || echec "borne $DEPART : PIN partagé"

echo "== 2. Serveur 2.6.0 sur les mêmes données ; borne 2.6.0 en transition"
lancer_passerelle "$N"
lancer_web "$N"
[ "$(connexion)" = 200 ] && ok "2.6.0 : Console, admin-01 connecté (comptes conservés)" || echec "2.6.0 : connexion ($(tail -n 3 "$W/web.log"))"
L=$R/administrateurs/pins-bornes.json
[ -f "$L" ] && grep -q '"entrees": \[\]' "$L" && [ "$(stat -c %a "$L")" = 600 ] \
    && ok "2.6.0 : liste des PIN de borne publiée au démarrage, vide, 0600" || echec "liste des PIN : $(cat "$L" 2>&1)"
c0=$(borne /administration/pins '{"version":1}')
v0=$(sed -n 's/.*"version_cache":\([0-9]*\).*/\1/p' <<<"$c0")
grep -q '"entrees":\[\]' <<<"$c0" && [ -n "$v0" ] && ok "la borne de la $DEPART reçoit le cache (vide, version $v0)" || echec "cache vide : $c0"
cat > "$B/agent.toml" <<FIN
adresse = "127.0.0.1"
port_enrolement = $PE
port_service = $PG
ca_serveur = "$P/ca-serveur/cert.pem"
empreinte_ca_serveur = "$(printf '0%.0s' $(seq 64))"
etat = "$B/agent"
execution = "$B/run"
FIN
printf '%s' "$c0" > "$B/agent/pins-administrateurs.json"
admind "$N"
grep -q '"pin_mode":"transition"' <<<"$(op '{"op":"status"}')" && ok "borne 2.6.0 en ligne, cache vide : mode transition" || echec "mode transition"
r=$(op "{\"op\":\"login\",\"pin\":\"$PIN_PARTAGE\"}")
grep -q '"administrateur":"pin-partage"' <<<"$r" && ok "transition : PIN partagé de la $DEPART toujours accepté" || echec "transition : $r"
ls "$B/agent"/admin-*.json >/dev/null 2>&1 && grep -q '"administrateur":"pin-partage"' "$B"/agent/admin-*.json \
    && ok "transition : connexion rapportée au serveur au nom « pin-partage »" || echec "événement pin-partage"

echo "== 3. PIN de borne défini dans la Console, distribué, ancien PIN refusé"
[ "$(console_post /pin-borne actuel=mauvais "nouveau=$PIN" "confirmation=$PIN")" = 400 ] && grep -q 'actuel incorrect' "$W/post.html" \
    && ok "Console : mot de passe exigé pour définir le PIN" || echec "PIN sans mot de passe"
[ "$(console_post /pin-borne "actuel=$MDP" nouveau=123456 confirmation=123456)" = 400 ] && ok "Console : PIN trop simple refusé" || echec "PIN 123456 accepté"
[ "$(console_post /pin-borne "actuel=$MDP" "nouveau=$PIN" "confirmation=$PIN")" = 200 ] && grep -q 'PIN de borne enregistré' "$W/post.html" \
    && ok "Console : PIN de borne défini" || echec "définition du PIN : $(grep -o 'Refusé[^<]*' "$W/post.html")"
grep -rq "$PIN" "$R" "$H/web" && echec "PIN en clair dans le registre" || ok "aucun PIN en clair sur le serveur (registre, Console)"
c1=$(borne /administration/pins '{"version":1}')
v1=$(sed -n 's/.*"version_cache":\([0-9]*\).*/\1/p' <<<"$c1")
grep -q '"identifiant":"admin-01"' <<<"$c1" && [ "$v1" -gt "$v0" ] && ! grep -q "$PIN" <<<"$c1" \
    && ok "cache distribué à la borne : admin-01, version $v1 > $v0, empreinte seulement" || echec "cache : $c1"
printf '%s' "$c1" > "$B/agent/pins-administrateurs.json"
grep -q '"pin_mode":"nominatif"' <<<"$(op '{"op":"status"}')" && [ ! -e "$B/etat/pin" ] \
    && ok "borne : mode nominatif, empreinte du PIN partagé effacée" || echec "mode nominatif"
r=$(op "{\"op\":\"login\",\"pin\":\"$PIN_PARTAGE\"}")
grep -q '"error"' <<<"$r" && ok "ancien PIN partagé refusé" || echec "PIN partagé accepté : $r"
grep -q '"error"' <<<"$(op '{"op":"login","identifiant":"admin-01","pin":"502818"}')" && ok "mauvais PIN nominatif refusé" || echec "mauvais PIN"
r=$(op "{\"op\":\"login\",\"identifiant\":\"admin-01\",\"pin\":\"$PIN\"}"); t=$(jeton "$r")
[ -n "$t" ] && grep -q '"administrateur":"admin-01"' <<<"$r" && ok "admin-01 connecté sur la borne par son PIN nominatif" || echec "connexion nominative : $r"
grep -q '"message"' <<<"$(op "{\"op\":\"set_preferences\",\"token\":\"$t\",\"theme\":\"nuit\"}")" && ok "action d'administration faite" || echec "action"
grep -q '"error"' <<<"$(op "{\"op\":\"set_pin\",\"token\":\"$t\",\"pin\":\"111111\"}")" && ok "changement du PIN sur la borne refusé (Console seulement)" || echec "set_pin accepté"
grep -rq -e "$PIN" -e "$PIN_PARTAGE" "$B/agent" "$B/etat" && echec "PIN en clair sur la borne" || ok "aucun PIN en clair sur la borne (état, file de l'agent)"
n=0 dup=0
for f in "$B"/agent/admin-*.json; do
    r=$(borne /administration/evenement "$(cat "$f")")
    grep -q '"deja_recu":false' <<<"$r" && n=$((n + 1))
done
f=$(find "$B/agent" -name 'admin-*.json' | sort | tail -n 1)
grep -q '"deja_recu":true' <<<"$(borne /administration/evenement "$(cat "$f")")" && dup=1
[ "$n" -ge 6 ] && [ "$dup" = 1 ] && ok "$n événements transmis à la passerelle (comme l'agent), rejeu accusé sans doublon" || echec "événements : $n transmis, rejeu $dup"
uuid=$(grep -o '[0-9a-f]\{8\}-[0-9a-f-]\{27\}' "$W/borne-24.uuid" | head -1)
for a in 'connexion","resultat":"echec' 'connexion","resultat":"reussite' 'set_preferences","resultat":"reussite' 'set_pin","resultat":"echec'; do
    grep -q "\"administration_borne\":{\"borne\":\"$uuid\",\"administrateur\":\"admin-01\",\"action\":\"$a\"" "$R/audit.jsonl" || echec "audit : $a absent"
done
grep -q '"administrateur":"pin-partage","action":"connexion","resultat":"reussite"' "$R/audit.jsonl" \
    && grep -q '"administrateur":"pin-partage","action":"pin_partage_retire"' "$R/audit.jsonl" \
    && ok "journal d'audit nominatif : actions d'admin-01 sur la borne $uuid, transition « pin-partage »" || echec "journal d'audit nominatif"
[ "$(grep -c '"administration_borne"' "$R/audit.jsonl")" = "$n" ] && ok "aucun doublon au journal ($n)" || echec "doublons au journal"
grep -q '"v":4,' "$R/audit.jsonl" && grep -q '"v":3,' "$R/audit.jsonl" && ok "journal : lignes de schéma 3 ($DEPART) suivies de lignes de schéma 4" || echec "schémas"
"$N/barbacane-audit" sceller "$R/audit.jsonl" "$ETC/audit/cle-audit.pem" >/dev/null && "$N/barbacane-audit" verifier "$R/audit.jsonl" "$ETC/audit/cle-audit.pub" >/dev/null \
    && ok "journal scellé et vérifié de bout en bout par la 2.6.0" || echec "vérification du journal"
grep -q "$PIN" "$R/audit.jsonl" && echec "PIN dans le journal" || ok "aucun PIN dans le journal d'audit"

echo "== 4. PIN retiré dans la Console : refusé par la borne"
[ "$(console_post /pin-borne/retirer)" = 200 ] && ok "Console : PIN de borne retiré" || echec "retrait"
c2=$(borne /administration/pins '{"version":1}')
v2=$(sed -n 's/.*"version_cache":\([0-9]*\).*/\1/p' <<<"$c2")
printf '%s' "$c2" > "$B/agent/pins-administrateurs.json"
[ "$v2" -gt "$v1" ] && grep -q '"error"' <<<"$(op "{\"op\":\"login\",\"identifiant\":\"admin-01\",\"pin\":\"$PIN\"}")" \
    && grep -q '"error"' <<<"$(op "{\"op\":\"login\",\"pin\":\"$PIN_PARTAGE\"}")" \
    && ok "révocation propagée (version $v2) : PIN retiré refusé, PIN partagé toujours refusé" || echec "révocation : $c2"
grep -q 'pin-borne-retire:admin-01' "$R/audit.jsonl" && grep -q 'pin-borne-defini' "$R/audit.jsonl" \
    && ok "journal : définition et retrait du PIN (acteur web:admin-01)" || echec "journal Console"
arreter

echo "== 5. Retour arrière"
set +e; "$A/barbacane-web" --verifier-config "$H/web/web.conf" > "$W/retour.txt" 2>&1; c=$?; set -e
[ "$c" != 0 ] && ok "retour arrière : la Console $DEPART refuse la base des comptes 2.6.0 (code $c : $(head -c 120 "$W/retour.txt")) — restauration de la sauvegarde nécessaire" \
    || echec "retour arrière : la $DEPART accepte la base 2.6.0"
echo "BILAN : $nok OK"
[ "$ko" = 0 ] && echo "MIGRATION $DEPART → 2.6.0 : OK"
exit "$ko"
