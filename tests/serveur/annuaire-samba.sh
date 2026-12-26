#!/bin/bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Annuaire (v2.14.0, docs/suite/annuaire.md) contre un VRAI contrôleur de domaine Active Directory
# Samba, créé ici : LDAPS, plus de 1000 comptes (au-delà d'une page et de la limite d'AD), groupes
# contenus l'un dans l'autre, comptes désactivés, expirés, renommés, retirés, recréés, annuaire coupé,
# mauvaise autorité, mauvais nom, mauvais mot de passe.
#   tests/serveur/annuaire-samba.sh [DOSSIER_DES_BINAIRES]        joue le scénario, code 0 si tout est bon
#   tests/serveur/annuaire-samba.sh --servir DOSSIER [IPV4]       crée le domaine et le laisse tourner, pour
#       un serveur Barbacane installé : ac.pem, secret.txt et reglage.txt (commande prête) dans DOSSIER.
#       Changer le domaine ensuite : tests/serveur/annuaire-samba.sh --changer DOSSIER ACTION
#       (desactiver|expirer|renommer|retirer|recreer|vider-groupe|couper|remettre|autre-ac)
# Root, dans une VM ou un conteneur jetable (Debian 13), jamais sur un hôte Proxmox :
#   apt install samba-ad-dc samba-ad-provision samba-common-bin ldb-tools openssl python3
#   docker run --rm --privileged -v "$PWD":/d:ro -w /d debian:trixie bash -c \
#     'apt-get update -qq && apt-get install -y -qq samba-ad-dc samba-ad-provision samba-common-bin ldb-tools openssl python3 && tests/serveur/annuaire-samba.sh'
set -euo pipefail
export LC_ALL=C.UTF-8
[ ! -e /etc/pve ] || { echo "REFUS : hôte Proxmox VE" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "root exigé" >&2; exit 1; }
for o in samba samba-tool ldbadd ldbmodify ldbrename openssl; do
    command -v "$o" >/dev/null || { echo "outil manquant : $o (voir l'en-tête)" >&2; exit 1; }
done
DEPOT=$(cd "$(dirname "$0")/../.." && pwd)
B=DC=essai,DC=invalid
MDP='Compte-de-TEST-2026'
N=${N:-1300}
[ "$N" -ge 1200 ] || { echo "N : 1200 comptes au moins (membres des groupes)" >&2; exit 2; }

# ldbadd et ldbmodify peuvent rendre 0 après une erreur : leur sortie est lue aussi.
sam() {
    local o=$1 s; shift
    if ! s=$("$o" -H "$D/samba/private/sam.ldb" --option="acl_xattr:security_acl_name=user.NTACL" "$@" 2>&1) || grep -q '^ERR' <<<"$s"; then
        echo "ÉCHEC : $o : $(grep -m1 ERR <<<"$s" || tail -n 1 <<<"$s")" >&2
        exit 1
    fi
}
certificats() { # DOSSIER NOM IPV4 : autorité et certificat du contrôleur
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -keyout "$1/ac.key" -out "$1/ac.pem" \
        -subj "/CN=AC de TEST de l'annuaire" -addext basicConstraints=critical,CA:TRUE 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout "$1/dc.key" -out "$1/dc.csr" -subj "/CN=$2" 2>/dev/null
    openssl x509 -req -in "$1/dc.csr" -CA "$1/ac.pem" -CAkey "$1/ac.key" -CAcreateserial -days 30 -out "$1/dc.pem" \
        -extfile <(echo "subjectAltName=DNS:$2") 2>/dev/null
    chmod 600 "$1"/*.key
}
demarrer() {
    samba -s "$D/samba/etc/smb.conf" -D
    for _ in $(seq 60); do
        if (exec 3<>"/dev/tcp/$IP/636") 2>/dev/null; then return; fi
        sleep 0.5
    done
    echo "ÉCHEC : le contrôleur Samba ne répond pas" >&2; tail -n 20 "$D"/samba/var/log/* 2>/dev/null >&2; exit 1
}
arreter() {
    local p; p=$(cat "$D/samba/run/samba.pid" 2>/dev/null) || return 0
    kill -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null || true
    for _ in $(seq 60); do (exec 3<>"/dev/tcp/$IP/636") 2>/dev/null || return 0; sleep 0.5; done
}
creer_domaine() {
    mkdir -p "$D/samba/run"
    samba-tool domain provision --realm=ESSAI.INVALID --domain=ESSAI --server-role=dc --dns-backend=NONE \
        --host-name=dc1 --host-ip="$IP" --adminpass="$MDP-admin" --targetdir="$D/samba" \
        --option="acl_xattr:security_acl_name=user.NTACL" >"$D/provision.log" 2>&1 || { tail -20 "$D/provision.log" >&2; exit 1; }
    certificats "$D" dc1.essai.invalid "$IP"
    # LDAP seulement : ni Kerberos, ni DNS, ni partage de fichiers.
    sed -i -e "/server services = /d" -e "/^\[global\]/a server services = ldap\npid directory = $D/samba/run\ninterfaces = $IP\nbind interfaces only = yes\ntls enabled = yes\ntls keyfile = $D/dc.key\ntls certfile = $D/dc.pem\ntls cafile = $D/ac.pem\nacl_xattr:security_acl_name = user.NTACL" \
        "$D/samba/etc/smb.conf"
    local i
    {
        printf 'dn: OU=Gens,%s\nobjectClass: organizationalUnit\n\n' "$B"
        printf 'dn: CN=svc-barbacane,OU=Gens,%s\nobjectClass: user\nsAMAccountName: svc-barbacane\nunicodePwd:: %s\nuserAccountControl: 66048\n\n' \
            "$B" "$(printf '"%s"' "$MDP" | iconv -t UTF-16LE | base64 -w0)"
        # 544 : actif, sans mot de passe exigé (personne ne se connecte avec ces comptes).
        for i in $(seq "$N"); do
            printf 'dn: CN=P%04d,OU=Gens,%s\nobjectClass: user\nsAMAccountName: P%04d\nuserAccountControl: 544\n\n' "$i" "$B" "$i"
        done
        # Bornes : p0001 à p0020 directement ; p0021 à p1200 par le groupe Atelier qu'il contient.
        printf 'dn: CN=Atelier,OU=Gens,%s\nobjectClass: group\nsAMAccountName: Atelier\n' "$B"
        for i in $(seq 21 1200); do printf 'member: CN=P%04d,OU=Gens,%s\n' "$i" "$B"; done
        printf '\ndn: CN=Bornes (site 1),OU=Gens,%s\nobjectClass: group\nsAMAccountName: Bornes\nmember: CN=Atelier,OU=Gens,%s\n' "$B" "$B"
        for i in $(seq 20); do printf 'member: CN=P%04d,OU=Gens,%s\n' "$i" "$B"; done
    } > "$D/gens.ldif"
    sam ldbadd "$D/gens.ldif"
    printf '%s\n' "$MDP" > "$D/secret.txt"
    chmod 600 "$D/secret.txt"
}
GROUPE="CN=Bornes (site 1),OU=Gens,$B"
COMPTE="CN=svc-barbacane,OU=Gens,$B"
modifier() { printf 'dn: CN=%s,OU=Gens,%s\nchangetype: modify\nreplace: %s\n%s: %s\n' "$1" "$B" "$2" "$2" "$3" | sam ldbmodify; }
changer() {
    case "$1" in
    desactiver) modifier P0001 userAccountControl 546 ;;
    # 100 ns depuis 1601 : hier.
    expirer) modifier P0002 accountExpires "$((($(date +%s) - 86400 + 11644473600) * 10000000))" ;;
    renommer) modifier P0003 sAMAccountName Nouveau.Nom ;;
    retirer) printf 'dn: %s\nchangetype: modify\ndelete: member\nmember: CN=P0004,OU=Gens,%s\n' "$GROUPE" "$B" | sam ldbmodify ;;
    # Même identifiant, autre personne.
    recreer)
        sam ldbdel "CN=P0005,OU=Gens,$B"
        printf 'dn: CN=Autre,OU=Gens,%s\nobjectClass: user\nsAMAccountName: P0005\nuserAccountControl: 544\n' "$B" | sam ldbadd
        printf 'dn: %s\nchangetype: modify\nadd: member\nmember: CN=Autre,OU=Gens,%s\n' "$GROUPE" "$B" | sam ldbmodify ;;
    vider-groupe) printf 'dn: %s\nchangetype: modify\ndelete: member\nmember: CN=Atelier,OU=Gens,%s\n' "$GROUPE" "$B" | sam ldbmodify ;;
    couper) arreter ;;
    remettre) demarrer ;;
    autre-ac) arreter; certificats "$D" dc1.essai.invalid "$IP"; demarrer ;;
    *) echo "action inconnue : $1" >&2; exit 2 ;;
    esac
}

case "${1:-}" in
--servir)
    D=$(realpath -m "$2") IP=${3:-$(hostname -I | awk '{ print $1 }')}
    [ ! -e "$D" ] || { echo "$D existe déjà" >&2; exit 1; }
    creer_domaine
    echo "$IP" > "$D/ip"
    demarrer
    cat > "$D/reglage.txt" <<FIN
sudo barbacane executer annuaire.configurer --type active-directory --nom dc1.essai.invalid --adresse $IP \\
  --autorite usb:ac.pem --compte "$COMPTE" --fichier-secret usb:secret.txt --base "$B" --groupe "$GROUPE"
FIN
    echo "Domaine de TEST prêt sur $IP:636. Attendu : 1200 comptes dans le groupe, $((N + 3)) sans groupe."
    echo "Réglage : $D/reglage.txt (ac.pem et secret.txt dans $D)"
    exit 0 ;;
--changer)
    D=$(realpath "$2") IP=$(cat "$2/ip")
    changer "$3"
    exit 0 ;;
esac

BINS=$(realpath "${1:-$DEPOT/${CARGO_TARGET_DIR:-target}/debug}")
W=$(mktemp -d) D=$W/ad IP=$(hostname -I | awk '{ print $1 }')
trap 'arreter; rm -rf "$W"' EXIT
ko=0
ok() { echo "OK    $*"; }
echec() { echo "ÉCHEC $*" >&2; ko=1; }
"$DEPOT/serveur/pki/racine-test.sh" --cas-de-test "$W/pki" >/dev/null 2>&1
P=$W/pki
cat > "$W/registre.conf" <<FIN
mode = test
adresse = 127.0.0.1
port = 41001
port_enrolement = 41002
chaine_serveur = $P/serveur/chaine.pem
cle_serveur = $P/serveur/cle.pem
ca_bornes = $P/ca-bornes/cert.pem
cle_ca_bornes = $P/ca-bornes/cle.pem
crl_bornes = $P/ca-bornes/crl.pem
registre = $W/etat
FIN
annuaire() { "$BINS/barbacane-web" annuaire "$W/registre.conf" "$@"; }
registre() { "$BINS/barbacane-registre" "$W/registre.conf" "$@"; }
#   regler AC MOT_DE_PASSE [NOM] [GROUPE] [TYPE]
regler() {
    python3 - "$1" "$2" "${3:-dc1.essai.invalid}" "${4-$GROUPE}" "$IP" "$COMPTE" "$B" <<'FIN' | annuaire configurer >/dev/null
import json, sys
ac, mdp, nom, groupe, ip, compte, base = sys.argv[1:]
print(json.dumps({"genre": "active-directory", "nom": nom, "adresse": ip, "port": 636, "ac": open(ac).read(),
    "compte": compte, "mot_de_passe": mdp, "base": base, "groupe": groupe}))
FIN
}
#   attendre LIBELLÉ TEXTE COMMANDE…   la sortie (ou l'erreur) contient TEXTE
attendre() {
    local l=$1 x=$2 s; shift 2
    s=$("$@" 2>&1) || true
    if grep -qF -- "$x" <<<"$s"; then ok "$l"; else echec "$l : attendu « $x », obtenu : ${s:0:400}"; fi
}
compte() { registre utilisateurs | awk -v i="$1" '$1 == i { print $3 }' | sort | tr '\n' ' '; }
pseudo() { python3 -c 'import json,sys; print(next(u["pseudonyme"] for u in json.load(open(sys.argv[1]))["utilisateurs"] if u["identifiant"] == sys.argv[2] and u["actif"]))' "$W/etat/utilisateurs/base.json" "$1"; }

echo "== Domaine Samba ($(samba -V)), $N comptes"
creer_domaine
demarrer
s=$(openssl s_client -connect "$IP:636" -CAfile "$D/ac.pem" -verify_hostname dc1.essai.invalid </dev/null 2>/dev/null || true)
echo "      LDAPS : $(grep -oE 'TLSv1\.[23]' <<<"$s" | head -n 1), $(grep 'Verify return code' <<<"$s" | head -n 1 | xargs)"

echo "== Refus"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -keyout "$W/x.key" -out "$W/fausse.pem" \
    -subj "/CN=Autre AC" 2>/dev/null
regler "$W/fausse.pem" "$MDP"; attendre "autre autorité refusée" "n'est pas signé par l'AC" annuaire essayer
regler "$D/ac.pem" "$MDP" dc2.essai.invalid; attendre "autre nom refusé" "ne porte pas ce nom" annuaire essayer
regler "$D/ac.pem" faux; attendre "mauvais mot de passe refusé" "mot de passe refusé" annuaire essayer
regler "$D/ac.pem" "$MDP" dc1.essai.invalid "CN=Absent,$B"
attendre "groupe inconnu : rien n'est retiré ni ajouté" "aucun identifiant valide" annuaire synchroniser
[ "$(registre utilisateurs)" = "Aucun utilisateur." ] && ok "aucun compte après les refus" || echec "comptes créés malgré les refus"

echo "== Lecture"
regler "$D/ac.pem" "$MDP" dc1.essai.invalid ''
attendre "sans groupe : tous les comptes, au-delà de 1000" "\"ajoutes\":$((N + 3))" annuaire essayer
regler "$D/ac.pem" "$MDP"
attendre "groupe et groupe contenu : 1200" '"ajoutes":1200' annuaire essayer
debut=$(date +%s%N)
attendre "synchronisation : 1200 comptes" '"actifs":1200' annuaire synchroniser
echo "      durée : $((($(date +%s%N) - debut) / 1000000)) ms"
attendre "seconde synchronisation : rien ne change" '"ajoutes":0,"conflits":0,"ignores":0,"renommes":0,"retires":0' annuaire synchroniser

echo "== Vie des comptes"
registre utilisateur-pin p0003 >/dev/null; registre utilisateur-pin p0005 >/dev/null
registre utilisateur-creer visiteur.1 >/dev/null; registre utilisateur-pin visiteur.1 >/dev/null
registre utilisateur-creer p0006.local >/dev/null; registre utilisateur-pin p0006.local >/dev/null
registre utilisateur-lier p0006.local p0006 >/dev/null
p3=$(pseudo p0003) p5=$(pseudo p0005)
for a in desactiver expirer renommer retirer recreer; do changer "$a"; done
attendre "changements vus" '"desactives":2' annuaire synchroniser --automatique
[ "$(compte p0001)$(compte p0002)$(compte p0004)" = "retiré retiré retiré " ] && ok "désactivé, expiré et sorti du groupe : retirés" || echec "désactivé, expiré ou retiré : $(compte p0001)/$(compte p0002)/$(compte p0004)"
[ "$(pseudo nouveau.nom)" = "$p3" ] && registre utilisateurs | grep -q '^nouveau.nom .*pin=provisoire' && ok "renommé : même personne, PIN gardé" || echec "renommé : PIN ou pseudonyme perdu"
[ "$(pseudo p0005)" != "$p5" ] && registre utilisateurs | grep '^p0005 ' | grep -q 'actif.*pin=aucun' && ok "identifiant repris par une autre personne : ni PIN ni pseudonyme hérités" || echec "identifiant repris : compte hérité"
registre utilisateurs | grep -q '^p0006.local .*actif.*pin=provisoire' && ok "compte relié : gardé avec son PIN" || echec "compte relié perdu"
registre utilisateurs | grep -q '^visiteur.1 .*actif.*pin=provisoire' && ok "compte local : jamais touché" || echec "compte local touché"

echo "== Pannes"
avant=$(registre utilisateurs | grep -c ' actif ')
changer couper
for _ in 1 2 3; do attendre "annuaire coupé" "injoignable" annuaire synchroniser --automatique; done
[ "$(registre utilisateurs | grep -c ' actif ')" = "$avant" ] && ok "annuaire coupé : comptes et PIN gardés" || echec "comptes perdus pendant la panne"
attendre "alerte affichée" "injoignable" annuaire etat
changer remettre
attendre "annuaire revenu" '"retires":0' annuaire synchroniser --automatique
changer vider-groupe
attendre "départs en nombre refusés" "confirmer les départs" annuaire synchroniser --automatique
[ "$(registre utilisateurs | grep -c ' actif ')" = "$avant" ] && ok "aucun départ sans confirmation" || echec "départs appliqués sans accord"
attendre "départs confirmés" '"retires":11' annuaire synchroniser --confirmer-departs
changer autre-ac
attendre "autorité remplacée dans l'annuaire : refus" "n'est pas signé par l'AC" annuaire synchroniser --automatique

echo "== Traces"
[ "$(cat "$W"/etat/audit*.jsonl | grep -c synchronisation-annuaire-refusee)" -le 5 ] && ok "journal : une ligne par panne" || echec "journal : trop de lignes de refus"
if grep -rqF -- "$MDP" "$W/etat"; then echec "mot de passe du compte de service en clair"; else ok "mot de passe jamais en clair dans le registre"; fi
if cat "$W"/etat/audit*.jsonl | grep -qiE 'p0003|nouveau.nom|visiteur'; then echec "identifiant en clair dans le journal"; else ok "journal : pseudonymes seulement"; fi
annuaire arreter >/dev/null
[ "$(cat "$W/etat/annuaire/pare-feu")" = aucun ] && ok "arrêt : pare-feu fermé" || echec "arrêt"
[ "$ko" = 0 ] && echo "TOUT EST BON" || { echo "DES ÉCHECS" >&2; exit 1; }
