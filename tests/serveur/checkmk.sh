#!/bin/bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Supervision du serveur (v2.15.0, docs/suite/checkmk.md) lue par un VRAI Checkmk, en conteneur : règle
# « Individual program call » écrite comme sur la page de la Console, découverte des services, pannes
# et attaques. La Console est la vraie, avec un service des clés d'essai (moteur « fichiers »).
#   tests/serveur/checkmk.sh [IMAGE…]      défaut : les deux versions suivies de Checkmk
#   GARDER=1 : laisse tourner Checkmk et la Console (adresses affichées)
# Root, dans une VM ou un conteneur jetable avec Docker, jamais sur un hôte Proxmox. Avant :
#   cargo build -p barbacane-web -p barbacane-passerelle -p barbacane-cles -p barbacane-audit
set -euo pipefail
export LC_ALL=C.UTF-8
[ ! -e /etc/pve ] || { echo "REFUS : hôte Proxmox VE" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "root exigé" >&2; exit 1; }
for o in docker openssl curl python3; do command -v "$o" >/dev/null || { echo "outil manquant : $o" >&2; exit 1; }; done
cd "$(dirname "$0")/../.."
BINS=$(realpath "${CARGO_TARGET_DIR:-target}/debug")
[ $# -gt 0 ] || set -- checkmk/check-mk-raw:2.4.0-latest checkmk/check-mk-community:2.5.0-latest
RESEAU=barbacane-essai-cmk SOUS=10.77.9 IP=10.77.9.1 PORT=8443 NOM=passerelle.barbacane.invalid
MDP=Essai-Local-2026
W=$(mktemp -d); chmod 755 "$W"
CMK=() PIDC='' PIDW='' ko=0
ok() { echo "OK    $*"; }
echec() { echo "ÉCHEC $*" >&2; ko=1; }
menage() {
    [ -z "${GARDER:-}" ] || { echo "Gardé : $W, conteneurs ${CMK[*]}, Console https://$IP:$PORT"; return; }
    [ -z "$PIDW" ] || kill "$PIDW" 2>/dev/null || true
    [ -z "$PIDC" ] || kill "$PIDC" 2>/dev/null || true
    [ "${#CMK[@]}" = 0 ] || docker rm -f "${CMK[@]}" >/dev/null 2>&1 || true
    docker network rm "$RESEAU" >/dev/null 2>&1 || true
    rm -rf "$W"
}
trap menage EXIT

echo "== Console d'essai"
serveur/pki/racine-test.sh --cas-de-test "$W/pki" >/dev/null 2>&1
P=$W/pki
cat > "$W/cles.conf" <<FIN
mode = test
moteur = fichiers
magasin = $W/cles/magasin
etat = $W/cles/etat
travail = $W/cles/travail
sockets = $W/cles/sockets
uid_services = 0
uid_passerelle = 65534
uid_racine = 0
ca_bornes = $P/ca-bornes/cert.pem
ca_administrateurs = $P/ca-administrateurs/cert.pem
racine = $P/racine/cert.pem
FIN
for c in serveur ca-bornes ca-administrateurs; do
    "$BINS/barbacane-cles" importer "$W/cles.conf" "$c" "$P/$c/cle.pem" --garder >/dev/null
done
"$BINS/barbacane-cles" initialiser "$W/cles.conf" >/dev/null
"$BINS/barbacane-cles" servir "$W/cles.conf" 2> "$W/cles.log" & PIDC=$!
for _ in $(seq 50); do grep -q prêt "$W/cles.log" && break; sleep 0.2; done
"$BINS/barbacane-audit" cle "$W/audit" >/dev/null; cp "$W"/audit/*.pub "$W/audit.pub"
mkdir "$W/web"
cp "$P/ca-administrateurs/cert.pem" "$W/web/ca-administrateurs.pem"
cp "$P/ca-administrateurs/crl.pem" "$W/web/crl-administrateurs.pem"
cat > "$W/registre.conf" <<FIN
mode = test
adresse = 127.0.0.1
port = 41001
port_enrolement = 41002
chaine_serveur = $P/serveur/chaine.pem
ca_bornes = $P/ca-bornes/cert.pem
crl_bornes = $P/ca-bornes/crl.pem
registre = $W/registre
cles = $W/cles/sockets/console/socket
FIN
cat > "$W/web.conf" <<FIN
mode = test
adresse = $IP
port = $PORT
chaine_serveur = $P/serveur/chaine.pem
ca_administrateurs = $W/web/ca-administrateurs.pem
crl_administrateurs = $W/web/crl-administrateurs.pem
comptes = $W/comptes
passerelle = $W/registre.conf
cle_audit_publique = $W/audit.pub
cles = $W/cles/sockets/console/socket
racine = $P/racine/cert.pem
FIN
echo 'phrase de passe de TEST du premier compte' | "$BINS/barbacane-web" compte admin-01 administrateur \
    "$P/administrateurs/admin-01.cert.pem" > "$W/comptes"
chmod 600 "$W/comptes"
"$BINS/barbacane-registre" "$W/registre.conf" sauvegarde-plan quotidien 02:30 7 >/dev/null
docker network inspect "$RESEAU" >/dev/null 2>&1 || docker network create --subnet "$SOUS.0/24" --gateway "$IP" "$RESEAU" >/dev/null
web() { "$BINS/barbacane-web" checkmk "$W/registre.conf" "$@"; }
# Prête quand elle répond : elle écoute avant d'avoir fini de démarrer.
console() {
    "$BINS/barbacane-web" "$W/web.conf" 2>> "$W/web.log" & PIDW=$!
    for _ in $(seq 50); do
        [ "$(lire --cert "$P/administrateurs/admin-01.cert.pem" --key "$P/administrateurs/admin-01.cle.pem" "https://$NOM:$PORT/")" = 303 ] && return
        sleep 0.2
    done
    echec "Console non démarrée"; tail -5 "$W/web.log" >&2
}
arreter_console() { kill "$PIDW"; wait "$PIDW" 2>/dev/null || true; PIDW=''; }
#   etat ARRETES(JSON) LIBRES_POUR_CENT [ÂGE_S]    relevé du système et état transmis par root, comme sur le serveur
etat() {
    python3 - "$W/registre" "$1" "$2" "${3:-0}" <<'FIN'
import json, os, sys, time
r, arretes, libres, age = sys.argv[1], json.loads(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
le = int(time.time()) - age
g = 1 << 30
def ecrire(f, x):
    os.makedirs(os.path.dirname(f), mode=0o700, exist_ok=True)
    with open(f + ".neuf", "w") as o: json.dump(x, o)
    os.replace(f + ".neuf", f)
ecrire(r + "/checkmk/sante.json", {"le": le, "arretes": arretes, "echecs": 0, "redemarrer": False,
    "volumes": [{"point": "/", "octets": 20 * g, "libres": 12 * g}, {"point": "/var", "octets": 100 * g, "libres": libres * g}]})
ecrire(r + "/serveur/etat.json", {"le": le, "version": "essai", "mode": "test", "destinataire": True,
    "integrite": {"le": le, "reference": 1, "ecarts": 0}})
FIN
}
lire() { curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --noproxy '*' --cacert "$P/racine/cert.pem" --resolve "$NOM:$PORT:$IP" "$@" 2>/dev/null || true; }

n=9
for image in "$@"; do
    n=$((n + 1)) c=barbacane-essai-cmk-$n ip=$SOUS.$n
    echo "== $image"
    docker run -d --name "$c" --network "$RESEAU" --ip "$ip" -e CMK_SITE_ID=cmk -e CMK_PASSWORD="$MDP" --tmpfs /opt/omd/sites/cmk/tmp:uid=1000,gid=1000 "$image" >/dev/null
    CMK+=("$c")
    site() { docker exec "$c" su - cmk -c "$1"; }
    for _ in $(seq 120); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$c")" = healthy ] && break; sleep 2; done
    echo "      $(site 'omd version')"
    api() { # CHEMIN JSON
        docker exec -i "$c" curl -sS --fail-with-body -H "Authorization: Bearer cmkadmin $MDP" -H 'Accept: application/json' \
            -H 'Content-Type: application/json' -d @- "http://localhost:5000/cmk/check_mk/api/1.0/$1" <<<"$2"
    }
    # Livestatus se coupe un instant quand la configuration est rechargée.
    # shellcheck disable=SC2016 # évalué dans le conteneur
    pret() { site 'for _ in $(seq 60); do lq "GET status\nColumns: program_start" >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'; }
    # Console jamais ouverte : le réglage se fait d'abord par la commande.
    rm -rf "$W/registre/administrateurs"
    # Étape 1 de la page : la clé naît sur Checkmk.
    cle=$(sed -n 's/^const COMMANDE_CLE: &str = "\(.*\)";$/\1/p' serveur/web/src/pages_checkmk.rs)
    [ -n "$cle" ] || { echec "commande de la page introuvable"; exit 1; }
    site "$cle" 2>/dev/null > "$W/affiche.txt"
    sed -n '/BEGIN/,/END/p' "$W/affiche.txt" > "$W/demande.pem"
    [ "$(web controler "$ip" < "$W/demande.pem" | grep -oE '[0-9a-f]{64}')" = "$(tail -n 1 "$W/affiche.txt" | tr -cd 0-9a-f)" ] && ok "empreinte affichée sur Checkmk = celle de la Console" || echec "empreintes"
    grep -q 'BEGIN CERTIFICATE REQUEST' "$W/demande.pem" && ok "clé et demande créées par la commande de la page" || echec "demande absente"
    [ "$(site 'stat -c %a ~/etc/barbacane/checkmk.key')" = 600 ] && ok "clé lisible par le seul compte du site" || echec "droits de la clé"

    web controler "$ip" < "$W/demande.pem" >/dev/null && [ ! -e "$W/registre/checkmk/actif.json" ] && ok "--simuler ne change rien" || echec "controler"
    web configurer "$ip" < "$W/demande.pem" > "$W/actif.json" || { echec "configurer"; exit 1; }
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["certificat"], end="")' "$W/actif.json" > "$W/cmk.pem"
    docker exec -i "$c" su - cmk -c 'cat > ~/etc/barbacane/checkmk.pem' < "$W/cmk.pem"
    docker exec -i "$c" su - cmk -c 'cat > ~/etc/barbacane/racine.pem' < "$P/racine/cert.pem"
    etat '[]' 60
    console
    web configurer "$ip" < "$W/demande.pem" >/dev/null 2>&1 && echec "réglage par commande accepté, Console ouverte" || ok "Console ouverte : réglage par commande refusé"

    # Étape 4 : la règle, mot pour mot.
    # shellcheck disable=SC2016 # macro de Checkmk
    commande=$(sed -n '/^pub fn commande/,/^}/s/^ *"\(curl .*\)"$/\1/p' serveur/web/src/pages_checkmk.rs \
        | sed -e "s/{nom}/$NOM/g" -e "s/{port}/$PORT/g" -e 's|{ROUTE_LECTURE}|/checkmk/lecture|')
    [ -n "$commande" ] || { echec "ligne de la règle introuvable"; exit 1; }
    api domain-types/host_config/collections/all "{\"folder\":\"/\",\"host_name\":\"barbacane\",\"attributes\":{\"ipaddress\":\"$IP\"}}" >/dev/null
    regle() { python3 -c 'import json,sys; print(json.dumps({"ruleset":sys.argv[1],"folder":"/","properties":{},"value_raw":repr(sys.argv[2]),"conditions":{"host_name":{"match_on":["barbacane"],"operator":"one_of"}}}))' "$1" "$2"; }
    api domain-types/rule/collections/all "$(regle datasource_programs "$commande")" >/dev/null || echec "règle refusée"
    api domain-types/rule/collections/all "$(regle host_check_commands agent)" >/dev/null || echec "règle « Host check command » refusée"
    site 'cmk -IIv barbacane && cmk -O' > "$W/decouverte.txt" 2>&1 || { echec "découverte"; tail -5 "$W/decouverte.txt" >&2; }
    sleep 3; pret || echec "Checkmk ne répond plus"
    #   services : NOM;ÉTAT;texte, après un passage
    services() { # contrôle forcé, puis attente de son résultat
        # shellcheck disable=SC2016 # évalué dans le conteneur
        site 'vu() { lq "GET services\nColumns: last_check\nFilter: host_name = barbacane\nFilter: description = Check_MK"; }
            av=$(vu); sleep 1; t=$(date +%s)
            lq "COMMAND [$t] SCHEDULE_FORCED_SVC_CHECK;barbacane;Check_MK;$t"
            for _ in $(seq 60); do [ "$(vu)" -gt "${av:-0}" ] && break; sleep 0.5; done; sleep 2
            lq "GET services\nColumns: description state plugin_output perf_data\nFilter: host_name = barbacane"'
    }
    hote() { site 'lq "GET hosts\nColumns: state\nFilter: name = barbacane"'; }
    etat_de() { awk -F';' -v s="$1" '$1 == s { print $2 }' <<<"$S"; }
    attendu() { # SERVICE ÉTAT LIBELLÉ
        local e; e=$(etat_de "$1")
        [ "$e" = "$2" ] && ok "$3" || echec "$3 : « $1 » = « $e », attendu $2 : $(grep -F "$1" <<<"$S" || true)"
    }
    S=$(services); while read -r l; do echo "      $l"; done <<<"$S"
    [ "$(grep -c '^Barbacane ' <<<"$S")" = 11 ] && ok "11 services découverts" || echec "services : $(grep -c '^Barbacane ' <<<"$S")"
    grep -q '^Barbacane Intégrité;0' <<<"$S" && ok "accents gardés" || echec "accents"
    grep -q '^Barbacane Disques;0;.*occupe=40' <<<"$S" && ok "mesures lues" || echec "mesures"
    attendu "Check_MK" 0 "service Check_MK en marche"
    [ "$(hote)" = 0 ] && ok "hôte en ligne sans ping" || echec "hôte : $(hote)"

    echo "-- Pannes"
    etat '["pare-feu"]' 15; S=$(services)
    attendu "Barbacane Services" 2 "service arrêté : critique"
    attendu "Barbacane Disques" 1 "disque à 85 % : attention"
    etat '[]' 5; S=$(services); attendu "Barbacane Disques" 2 "disque à 95 % : critique"
    etat '[]' 60 14400; S=$(services)
    attendu "Barbacane Services" 2 "relevé arrêté : critique"
    attendu "Barbacane Disques" 3 "relevé arrêté : disques inconnus"
    attendu "Barbacane Intégrité" 2 "état du serveur périmé : critique"
    etat '[]' 60; S=$(services); attendu "Barbacane Services" 0 "retour à la normale"
    arreter_console; S=$(services)
    attendu "Check_MK" 2 "Console arrêtée : critique"
    grep -q 'Barbacane Services' <<<"$S" && [ "$(hote)" != 0 ] && ok "hôte signalé en panne" || echec "hôte encore en ligne"
    console; S=$(services); attendu "Check_MK" 0 "Console revenue"

    echo "-- Attaques"
    docker cp -q "$c:/omd/sites/cmk/etc/barbacane/checkmk.key" "$W/vole.key"
    v=(--cert "$W/cmk.pem" --key "$W/vole.key") u=https://$NOM:$PORT
    [ "$(lire "${v[@]}" "$u/checkmk/lecture")" = 403 ] && ok "certificat volé, autre adresse : refusé" || echec "certificat volé accepté"
    [ "$(lire "$u/checkmk/lecture")" = 000 ] && ok "sans certificat : rien" || echec "sans certificat"
    dans() { site "$(sed -e "s/\\\$HOSTADDRESS\\\$/$IP/" -e "s|/checkmk/lecture|$1|" -e 's/--fail/-o \/dev\/null -w %{http_code}/' <<<"$commande") ${2:-} 2>/dev/null" || true; }
    for r in /connexion /tableau /checkmk /audit /statique/barbacane.css; do
        [ "$(dans "$r")" = 403 ] || echec "$r ouvert au certificat de Checkmk"
    done
    [ "$(dans /checkmk/arreter '-d x=1')" = 403 ] && ok "aucune autre page ni action pour ce certificat" || echec "POST accepté"
    a=(--cert "$P/administrateurs/admin-01.cert.pem" --key "$P/administrateurs/admin-01.cle.pem")
    [ "$(lire "${a[@]}" "$u/checkmk/lecture")" = 303 ] && ok "certificat d'administrateur : renvoyé à la connexion" || echec "lecture par un administrateur"
    r=(); for _ in $(seq 60); do lire "${v[@]}" "$u/checkmk/lecture" >/dev/null & r+=("$!"); done; wait "${r[@]}"
    S=$(services); attendu "Check_MK" 0 "rafale de 60 lectures refusées : Checkmk lit toujours"
    [ "$(grep -c checkmk-refuse "$W/registre/audit.jsonl")" -le $((2 * (n - 9))) ] && ok "refus au journal, sans le remplir" || echec "journal rempli de refus"

    echo "-- Arrêt"
    arreter_console; rm -rf "$W/registre/administrateurs/comptes.json"
    web arreter >/dev/null || echec "arreter"
    console
    [ "$(dans /checkmk/lecture)" = 000 ] && ok "après l'arrêt : certificat révoqué, poignée de main refusée" || echec "lecture après l'arrêt"
    arreter_console
done
[ "$ko" = 0 ] && echo "Tout est bon." || { echo "Des essais ont échoué." >&2; exit 1; }
