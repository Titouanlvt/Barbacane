# shellcheck shell=bash disable=SC1091,SC2015,SC2034,SC2154
# Rôles séparés (v2.11.0, docs/suite/roles-separes.md), sourcé par agent-bout-en-bout.sh (ROLES=1).
# Deux comptes d'essai créés puis supprimés ; le registre commence comme celui d'une version
# antérieure (tout à un compte, registre.json et CRL à leur ancienne place), puis roles.sh le migre.
[ "$(id -u)" = 0 ] || { echo "ROLES=1 : root exigé (deux comptes d'essai)" >&2; exit 2; }
# shellcheck source=serveur/iso/fichiers/usr/share/barbacane-serveur/roles.sh
. serveur/iso/fichiers/usr/share/barbacane-serveur/roles.sh
SVC=bb-essai-svc BORNES=bb-essai-bornes
for c in "$SVC" "$BORNES"; do ! id "$c" >/dev/null 2>&1 || { echo "compte $c déjà présent" >&2; exit 2; }; done
COMPTES=("$BORNES" "$SVC")
useradd --system --no-create-home --home-dir "$W/svc" --shell /usr/sbin/nologin "$SVC"
creer_compte_bornes "$W/bornes"
chmod 755 "$W"
E=$W/svc/etat REG=$W/svc/etat/registre
install -d "$W/bin" "$W/svc/pki"
chmod 750 "$W/svc"
cargo build -q -p barbacane-cles
install -m 755 "$CIBLE"/debug/barbacane-{passerelle,registre,cles} "$W/bin/"
P=(runuser -u "$BORNES" -- "$W/bin/barbacane-passerelle")
R=(runuser -u "$SVC" -- "$W/bin/barbacane-registre")

# Ancienne disposition, avec un registre et des comptes déjà écrits.
install -d -m 700 "$E" "$REG" "$REG/administrateurs" "$REG/maj"
echo '{"secret":"comptes"}' > "$REG/administrateurs/comptes.json"
install -m 600 "$W/pki/ca-bornes/crl.pem" "$E/crl-bornes.pem"
cp "$W/pki/serveur/chaine.pem" "$W/svc/pki/chaine.pem"
cp "$W/pki/ca-bornes/cert.pem" "$W/svc/pki/ca-bornes.pem"
cat > "$W/cles.conf" <<C
mode = test
moteur = fichiers
magasin = $W/cles-svc/magasin
etat = $W/cles-svc/etat
travail = $W/cles-svc/travail
sockets = $W/cles-svc/sockets
uid_services = $(id -u "$SVC")
uid_passerelle = $(id -u "$BORNES")
uid_racine = 0
ca_bornes = $W/pki/ca-bornes/cert.pem
ca_administrateurs = $W/pki/ca-administrateurs/cert.pem
racine = $W/pki/racine/cert.pem
C
for c in serveur ca-bornes ca-administrateurs; do
    "$W/bin/barbacane-cles" importer "$W/cles.conf" "$c" "$W/pki/$c/cle.pem" --garder >/dev/null
done
"$W/bin/barbacane-cles" initialiser "$W/cles.conf" >/dev/null
chmod 755 "$W/cles-svc"
"$W/bin/barbacane-cles" servir "$W/cles.conf" 2> "$W/cles.log" & PIDS+=("$!")
for _ in $(seq 50); do grep -q prêt "$W/cles.log" 2>/dev/null && break; sleep 0.2; done

conf() { # FICHIER CRL SOCKET
    cat > "$1" <<C
adresse = 127.0.0.1
port = $PS
port_enrolement = $PE
mode = test
chaine_serveur = $W/svc/pki/chaine.pem
ca_bornes = $W/svc/pki/ca-bornes.pem
crl_bornes = $2
registre = $REG
cles = $W/cles-svc/sockets/$3/socket
C
}
conf "$W/ancienne.conf" "$E/crl-bornes.pem" console
chown -R "$SVC:$SVC" "$W/svc"
chmod 644 "$W/ancienne.conf"
"${R[@]}" "$W/ancienne.conf" jeton site-avant >/dev/null
[ -f "$REG/registre.json" ] || { echo "registre d'avant non créé" >&2; exit 1; }
# Migration, rejouée une fois (mise à jour interrompue puis reprise).
droits_registre "$E"; droits_registre "$E"
droits_pki "$W/svc/pki"
conf "$W/passerelle.conf" "$REG/parc/crl-bornes.pem" passerelle
conf "$W/registre.conf" "$REG/parc/crl-bornes.pem" console
chmod 644 "$W/passerelle.conf" "$W/registre.conf"
CONF_REGISTRE=$W/registre.conf
[ -L "$REG/registre.json" ] && [ -L "$E/crl-bornes.pem" ] && grep -q site-avant "$REG/parc/registre.json" \
    || { echo "migration du registre : données ou liens absents" >&2; exit 1; }

controler_roles() {
    etape "5. rôles séparés : ce que la Liaison bornes ne peut pas faire"
    local b=(runuser -u "$BORNES" --) f
    pgrep -u "$BORNES" -P "$PASSERELLE" >/dev/null || echec "passerelle hors de $BORNES"
    refuse() { local quoi=$1; shift; if "${b[@]}" "$@" >/dev/null 2>&1; then echec "la Liaison bornes peut : $quoi"; fi; echo "refusé : $quoi"; }
    install -d -o "$SVC" -g "$SVC" -m 700 "$REG/serveur"
    refuse "lire les comptes des administrateurs" cat "$REG/administrateurs/comptes.json"
    refuse "lister le dossier des comptes" ls "$REG/administrateurs"
    refuse "remplacer le dossier des comptes" mv "$REG/administrateurs" "$REG/x"
    refuse "créer un fichier dans le registre" touch "$REG/modules"
    refuse "demander une action du serveur" touch "$REG/serveur/demande"
    refuse "remplacer la clé des mises à jour" cp "$W/cles/autre.pub" "$REG/maj/cle-bornes.pub"
    refuse "remplacer le dossier des paquets" mv "$REG/maj/paquets" "$REG/maj/x"
    refuse "effacer le journal d'audit" rm -f "$REG/audit.jsonl"
    refuse "régler l'export Syslog" touch "$REG/syslog/actif.json"
    refuse "modifier les certificats" touch "$W/svc/pki/chaine.pem"
    # Sockets du service des clés : chaque compte n'a que la sienne.
    demander_cles() { runuser -u "$1" -- "$W/bin/barbacane-cles" appel "$W/cles-svc/sockets/$2/socket" '{"op":"etat"}' 2>&1 || true; }
    demander_cles "$BORNES" console | grep -q 'compte non admis' || echec "la Liaison bornes est admise sur la socket de la Console"
    demander_cles "$SVC" passerelle | grep -q 'compte non admis' || echec "la Console est admise sur la socket de la Liaison bornes"
    ! demander_cles "$BORNES" passerelle | grep -q 'compte non admis' || echec "la Liaison bornes n'est pas admise sur sa propre socket"
    echo "sockets du service des clés : chaque compte n'a que la sienne"
    [ -L "$REG/registre.json" ] || echec "lien registre.json perdu"

    etape "6. retour à la version précédente puis nouvelle mise à jour : rien n'est perdu"
    kill "$PASSERELLE"; wait "$PASSERELLE" 2>/dev/null || true
    chown -R -h "$SVC:$SVC" "$E"
    # La version précédente remplace les liens par de vrais fichiers.
    local t; t=$(mktemp); cat "$REG/registre.json" > "$t"
    sed -i 's/site-avant/site-retour/' "$t"
    install -o "$SVC" -g "$SVC" -m 600 "$t" "$REG/.neuf" && mv -T "$REG/.neuf" "$REG/registre.json"; rm -f "$t"
    droits_registre "$E"
    [ -L "$REG/registre.json" ] && grep -q site-retour "$REG/parc/registre.json" || echec "écritures de la version précédente perdues"
    "${b[@]}" "$W/bin/barbacane-passerelle" --verifier-config "$W/passerelle.conf" || echec "passerelle refusée après le retour"
}
