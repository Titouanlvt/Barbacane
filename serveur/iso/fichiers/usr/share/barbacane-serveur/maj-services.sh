#!/bin/bash
# Serveur Barbacane : actions système d'une mise à jour (v2.7.0, docs/suite/maj-serveur.md), appelées
# par barbacane-maj-serveur, qui a déjà vérifié la signature et fait la sauvegarde.
#   maj-services.sh arreter | paquets DOSSIER | configurer IDENTIFIANT | demarrer | controler
#                   | consigner RÉSULTAT LOGICIEL VERSION
#   maj-services.sh droits                     après la restauration d'une sauvegarde (v2.11.0)
#   maj-services.sh source-heure (IPV4|aucune)   appelé par « barbacane » (v2.10.0)
set -Eeuo pipefail
export LC_ALL=C.UTF-8
trap 'echo "maj-services : ÉCHEC ligne $LINENO : $BASH_COMMAND" >&2' ERR
[ "${RACINE:-/}" = / ] || { echo "maj-services : racine d'essai refusée ($RACINE)" >&2; exit 1; }
[ ! -e /etc/pve ] || { echo "REFUS : hôte Proxmox VE" >&2; exit 1; }
C=/etc/barbacane-serveur M=/usr/share/barbacane-serveur H=/var/lib/barbacane-serveur/svc B=/var/lib/barbacane-serveur/bornes
# shellcheck source=/dev/null
. "$M/roles.sh"
cd / # podman, lancé en barbacane-svc, échoue depuis un dossier que ce compte ne peut pas lire
#   en COMPTE COMMANDE…   (gestionnaire systemd et Podman de ce compte)
en() { local c=$1; shift; runuser -u "$c" -- env XDG_RUNTIME_DIR="/run/user/$(id -u "$c")" "$@"; }
# Conteneur → compte et image : seule correspondance, pour toutes les actions ci-dessous.
compte_de() { case "$1" in barbacane-passerelle) echo "$BORNES" ;; *) echo "$SVC" ;; esac; }
SERVICES=(barbacane-syslog-pare-feu.path barbacane-syslog.service barbacane-conservation.timer
    barbacane-sauvegarde-plan.path barbacane-sauvegarde-demande.path barbacane-maj-depot.path
    barbacane-maj-console.path barbacane-etat-console.timer barbacane-integrite.timer
    barbacane-annuaire-pare-feu.path barbacane-annuaire.timer barbacane-reseau.path
    barbacane-installation.path barbacane-sante.timer)
I=/usr/local/sbin/barbacane-integrite

# Rôles séparés (v2.11.0) : compte des bornes et droits du registre. « web » et « tmp-web » restent à
# barbacane-svc seul ; son dossier est seulement traversé.
roles() {
    creer_compte_bornes "$B"
    droits_registre "$H/etat"
    droits_pki "$H/pki"
    chmod 750 "$H"
    chmod 700 "$H/web" "$H/tmp-web"
}

case "${1:-}" in
arreter)
    # Dernier contrôle d'intégrité avant de changer les fichiers : un écart déjà là reste écrit dans le
    # journal d'audit, puis l'opération prendra une nouvelle référence. Pas au milieu d'une opération.
    if [ -x "$I" ] && [ ! -e /var/lib/barbacane-serveur/maj-serveur/en-cours.json ]; then
        timeout 1800 "$I" verifier >/dev/null || timeout 120 /usr/local/sbin/barbacane service etat || true
    fi
    systemctl stop barbacane-integrite.service barbacane-annuaire.service barbacane-sante.service "${SERVICES[@]}" barbacane-conservation.service barbacane-conservation-registre.service \
        barbacane-sauvegarde.timer barbacane-sauvegarde.service barbacane-sauvegarde-demande.service barbacane-etat-console.service \
        barbacane-reseau-suivi.timer barbacane-reseau-suivi.service barbacane-reseau.service \
        barbacane-installation.timer barbacane-installation.service barbacane-installation-https.service || true
    for c in "$SVC" "$BORNES"; do
        u=$(id -u "$c" 2>/dev/null) && systemctl is-active -q "user@$u.service" || continue
        timeout 120 runuser -u "$c" -- env XDG_RUNTIME_DIR="/run/user/$u" \
            systemctl --user stop barbacane-web.service barbacane-passerelle.service barbacane-images.service || true
    done
    systemctl stop barbacane-cles.service
    # Un conteneur encore vivant écrirait pendant la sauvegarde.
    for c in "$SVC" "$BORNES"; do
        if id "$c" >/dev/null 2>&1 && pgrep -u "$c" -x 'barbacane-passe|barbacane-web|barbacane-syslo' >/dev/null; then
            echo "un service de Barbacane tourne encore ($c)" >&2; exit 1
        fi
    done
    # Une version antérieure à la 2.11.0, remise par un retour arrière, n'a qu'un compte : tout lui
    # appartient, et une demande qu'elle ne connaît pas lui rendrait la liste illisible (à refaire).
    [ ! -d "$H/etat" ] || chown -R -h "$SVC:$SVC" "$H/etat"
    f=$H/etat/registre/administrateurs/validations.json
    if grep -qE '"(changer_module|demande_certificat|configurer_annuaire|configurer_reseau|configurer_checkmk|activer_installation|ouvrir_installation)"' "$f" 2>/dev/null; then rm -f "$f"; fi
    ;;
paquets)
    mapfile -t debs < <(find "$2" -maxdepth 1 -name '*.deb' | sort)
    [ "${#debs[@]}" -gt 0 ] || exit 0
    # Aucune source réseau ; configuration modifiée sur le serveur gardée ; version plus ancienne
    # d'un paquet déjà à jour ignorée (apt refuserait de rétrograder tout le lot).
    a_poser=()
    for d in "${debs[@]}"; do
        n=$(dpkg-deb -f "$d" Package) v=$(dpkg-deb -f "$d" Version)
        i=$(dpkg-query -W -f '${db:Status-Abbrev} ${Version}' "$n" 2>/dev/null | awk '$1 == "ii" { print $2 }' || true)
        if [ -n "$i" ] && dpkg --compare-versions "$v" le "$i"; then continue; fi
        a_poser+=("$d")
    done
    echo "paquets Debian : ${#a_poser[@]} à installer sur ${#debs[@]}"
    [ "${#a_poser[@]}" -gt 0 ] || exit 0
    if ! DEBIAN_FRONTEND=noninteractive timeout 1800 apt-get install -y -q --no-install-recommends \
        -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
        -o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/nonexistent "${a_poser[@]}"; then
        DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold || true
        exit 1
    fi
    # Un noyau plus récent que celui qui tourne : redémarrage demandé à l'administrateur.
    recent=$(find /lib/modules -mindepth 1 -maxdepth 1 -printf '%f\n' | sort -V | tail -1)
    [ "$recent" = "$(uname -r)" ] || touch /run/reboot-required
    ;;
configurer)
    v=$2
    # shellcheck source=/dev/null
    . "$C/serveur.conf"
    PORT=$(cat "$C/port-passerelle") PORT_ENROLEMENT=$(cat "$C/port-enrolement") PORT_WEB=$(cat "$C/port-web")
    MODE=$(cat "$C/mode")
    # shellcheck source=/dev/null
    . "$M/rendu.sh"
    # shellcheck source=/dev/null
    . "$M/passerelle-conf.sh"
    # shellcheck source=/dev/null
    . "$M/web-conf.sh"
    ecrire_pare_feu
    nft -c -f /etc/nftables.conf
    verrouillage_comptes
    install -d -o "$SVC" -g "$SVC" -m 700 "$H/.config" "$H/.config/containers" "$H/.config/containers/systemd" \
        "$H/.config/systemd" "$H/.config/systemd/user"
    roles
    cles=/etc/barbacane-cles/cles.conf
    sed -i '/^uid_passerelle[[:space:]]*=/d' "$cles"
    sed -i "/^uid_services[[:space:]]*=/a uid_passerelle = $(id -u "$BORNES")" "$cles"
    ecrire_unites "$H" "$v" "$B"
    chown -R "$SVC:$SVC" "$H/.config"
    chown -R "$BORNES:$SVC" "$B/.config"
    ecrire_conf_passerelle "$H/pki/passerelle.conf" "$PORT" "$PORT_ENROLEMENT" /pki /etat /cles/socket "$MODE"
    ecrire_conf_passerelle "$H/registre.conf" "$PORT" "$PORT_ENROLEMENT" "$H/pki" "$H/etat" /run/barbacane-cles/console/socket "$MODE"
    ecrire_conf_web "$H/web/web.conf" "$PORT_WEB" "$MODE"
    droits_pki "$H/pki"
    chown "$SVC:$SVC" "$H/registre.conf" "$H/web/web.conf"
    chmod 400 "$H/registre.conf" "$H/web/web.conf"
    echo "$v" > "$C/version"
    sed -i "s|^VERSION=.*|VERSION='$v'|" "$C/serveur.conf"
    ;;
demarrer)
    systemctl daemon-reload
    sysctl -q --system >/dev/null || true
    systemctl mask -q --now stunnel4.service stunnel.target 2>/dev/null || true # celui de Debian ne sert pas (v2.16.0)
    systemctl enable -q barbacane-cles.service "${SERVICES[@]}" barbacane-syslog-pare-feu.service barbacane-annuaire-pare-feu.service \
        barbacane-serveur-etat.service barbacane-maj-serveur-reprise.service barbacane-reseau.service barbacane-installation.service 2>/dev/null || true
    systemctl restart nftables.service barbacane-cles.service
    systemctl restart barbacane-syslog-pare-feu.service barbacane-annuaire-pare-feu.service || true
    # Images toujours rechargées depuis les fichiers en place : une image de même étiquette mais d'un
    # autre contenu resterait sinon en service sans bruit. Autres étiquettes : « controler ».
    v=$(cat "$C/version")
    # Avant la 2.11.0, les deux images étaient chez barbacane-svc.
    en "$SVC" podman rm -f barbacane-passerelle >/dev/null 2>&1 || true
    en "$SVC" podman rmi -f "localhost/barbacane-passerelle:$v" >/dev/null 2>&1 || true
    for n in barbacane-passerelle barbacane-web; do
        c=$(compte_de "$n") u=$(id -u "$(compte_de "$n")")
        systemctl start "user@$u.service"
        en "$c" systemctl --user daemon-reload
        en "$c" podman rmi -f "localhost/$n:$v" >/dev/null 2>&1 || true
        timeout 600 runuser -u "$c" -- env XDG_RUNTIME_DIR="/run/user/$u" systemctl --user restart barbacane-images.service
        en "$c" systemctl --user restart --no-block "$n.service"
    done
    systemctl start --no-block "${SERVICES[@]}"
    # Minuterie des sauvegardes : remise en route si un plan existe (v2.10.0 ; absente avant).
    [ ! -x /usr/local/sbin/barbacane ] || /usr/local/sbin/barbacane service sauvegarde-plan \
        || echo "sauvegardes planifiées : à vérifier (sudo barbacane executer sauvegarde.etat)" >&2
    # Pare-feu rechargé : les adresses des bornes sont données de nouveau, si ce serveur s'en charge (v2.15.0).
    systemctl restart barbacane-reseau.service || echo "réseau des bornes : à vérifier (sudo barbacane executer reseau.etat)" >&2
    # Une fenêtre d'installation encore ouverte reprend pour le temps qu'il lui reste (v2.16.0).
    systemctl restart barbacane-installation.service || echo "installation par le réseau : à vérifier (sudo barbacane executer installation.etat)" >&2
    ;;
controler)
    ko=0
    mal() { echo "contrôle : ÉCHEC : $*" >&2; ko=1; }
    v=$(cat "$C/version")
    # shellcheck source=/dev/null
    . "$C/serveur.conf"
    systemctl is-active -q nftables.service || mal "pare-feu inactif"
    systemctl is-active -q barbacane-cles.service || mal "service des clés inactif"
    timeout 60 /usr/local/sbin/barbacane-cles etat /etc/barbacane-cles/cles.conf >/dev/null || mal "service des clés (TPM)"
    # Sans PKI déposée (avant la cérémonie), les deux services attendent : « condition non remplie ».
    if [ -s "$H/pki/chaine.pem" ] && [ -s "$H/pki/ca-bornes.pem" ]; then
        attendus=(barbacane-passerelle:"${IP_BORNES%/*}:$(cat "$C/port-passerelle")")
        [ ! -s "$H/web/ca-administrateurs.pem" ] || attendus+=(barbacane-web:"${IP_ADMIN%/*}:$PORT_ADMIN")
        for a in "${attendus[@]}"; do
            n=${a%%:*} ip=$(cut -d: -f2 <<<"$a") port=${a##*:} bon=0
            c=$(compte_de "$n")
            for _ in $(seq 60); do
                if en "$c" systemctl --user is-active -q "$n.service" \
                    && timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$ip" "$port" 2>/dev/null; then bon=1; break; fi
                sleep 2
            done
            [ "$bon" = 1 ] || { mal "$n ne répond pas sur $ip:$port"; continue; }
            image=$(en "$c" podman inspect -f '{{.ImageName}}' "$n" 2>/dev/null || true)
            [ "$image" = "localhost/$n:$v" ] || mal "$n tourne avec l'image « $image » (attendu : $v)"
            ! pgrep -u "$SVC" -x barbacane-passe >/dev/null || mal "la Liaison bornes tourne sous $SVC (attendu : $BORNES)"
        done
        # Tient-il ? (Restart=on-failure masquerait un service qui retombe aussitôt.)
        sleep 5
        for a in "${attendus[@]}"; do
            en "$(compte_de "${a%%:*}")" systemctl --user is-active -q "${a%%:*}.service" || mal "${a%%:*} s'est arrêté"
        done
        # Code 3 : registre lu, mais une borne est en alerte (éteinte, par exemple) : pas un défaut du serveur.
        r=0; timeout 60 /usr/local/sbin/barbacane-registre supervision >/dev/null || r=$?
        [ "$r" = 0 ] || [ "$r" = 3 ] || mal "registre des bornes illisible (code $r)"
    fi
    A=$H/etat/registre/audit.jsonl
    if [ -s "$A" ]; then
        timeout 300 /usr/local/sbin/barbacane-audit verifier "$A" "$C/audit/cle-audit.pub" >/dev/null || mal "journal d'audit"
    fi
    while read -r p; do
        [ -z "$p" ] || ! dpkg-query -W -f '${db:Status-Abbrev}' "$p" 2>/dev/null | grep -q '^ii' || mal "paquet interdit installé : $p"
    done < "$M/paquets-interdits"
    [ "$ko" = 0 ] || exit 1
    # Image de la version précédente : rechargée depuis ses fichiers en cas de retour arrière.
    for c in "$SVC" "$BORNES"; do
        en "$c" podman images --format '{{.Repository}}:{{.Tag}}' | grep '^localhost/barbacane-' | grep -v ":$v\$" \
            | while read -r i; do en "$c" podman rmi "$i" >/dev/null 2>&1 || true; done || true
    done
    # Fichiers de la version contrôlée : nouvelle référence. Son échec se verra dans la Console.
    if [ -x "$I" ]; then timeout 1800 "$I" reference || echo "référence d'intégrité non enregistrée" >&2; fi
    echo "contrôle : OK ($v)"
    ;;
droits)
    # Après une restauration (services arrêtés par « arreter ») : comptes et droits remis en place.
    roles
    ;;
source-heure)
    s=${2:-}
    [ "$s" != aucune ] || s=''
    [[ "$s" =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3})?$ ]] || { echo "source d'heure : IPv4 ou « aucune »" >&2; exit 2; }
    # shellcheck source=/dev/null
    . "$C/serveur.conf"
    # shellcheck disable=SC2034 # lues par rendu.sh
    SOURCE_HEURE=$s PORT=$(cat "$C/port-passerelle") PORT_ENROLEMENT=$(cat "$C/port-enrolement")
    # shellcheck source=/dev/null
    . "$M/rendu.sh"
    # Contrôlé avant de toucher au fichier en service.
    ecrire_pare_feu /etc/nftables.conf.neuf
    nft -c -f /etc/nftables.conf.neuf
    ligne="# aucune source : horloge locale (sudo barbacane executer serveur.heure)"
    [ -z "$s" ] || ligne="server $s iburst"
    sed "s|@SOURCE_HEURE@|$ligne|" "$M/chrony.conf.modele" > /etc/chrony/chrony.conf.neuf
    if grep -q '^SOURCE_HEURE=' "$C/serveur.conf"; then sed -i "s|^SOURCE_HEURE=.*|SOURCE_HEURE='$s'|" "$C/serveur.conf"
    else echo "SOURCE_HEURE='$s'" >> "$C/serveur.conf"; fi
    mv /etc/nftables.conf.neuf /etc/nftables.conf
    mv /etc/chrony/chrony.conf.neuf /etc/chrony/chrony.conf
    chmod 644 /etc/chrony/chrony.conf
    systemctl reload-or-restart nftables.service
    # Les ensembles Syslog, annuaire et installation et les règles DHCP, vidés par le rechargement, sont remplis de nouveau.
    systemctl restart barbacane-syslog-pare-feu.service barbacane-annuaire-pare-feu.service barbacane-reseau.service \
        barbacane-installation.service || true
    systemctl restart chrony.service
    echo "source d'heure : ${s:-aucune}"
    ;;
consigner)
    A=$H/etat/registre/audit.jsonl
    [ -e "$A" ] || exit 0
    timeout 60 /usr/local/sbin/barbacane-audit consigner-maj-serveur "$A" "$2" "$3" "$4"
    ;;
*) echo "usage : $0 arreter|paquets|configurer|demarrer|controler|consigner|droits|source-heure" >&2; exit 2 ;;
esac
