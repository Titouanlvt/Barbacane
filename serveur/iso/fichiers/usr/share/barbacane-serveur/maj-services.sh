#!/bin/bash
# Serveur Barbacane : actions système d'une mise à jour (v2.7.0, docs/suite/maj-serveur.md), appelées
# par barbacane-maj-serveur, qui a déjà vérifié la signature et fait la sauvegarde.
#   maj-services.sh arreter | paquets DOSSIER | configurer IDENTIFIANT | demarrer | controler
#                   | consigner RÉSULTAT LOGICIEL VERSION
#   maj-services.sh source-heure (IPV4|aucune)   appelé par « barbacane » (v2.10.0)
set -Eeuo pipefail
export LC_ALL=C.UTF-8
trap 'echo "maj-services : ÉCHEC ligne $LINENO : $BASH_COMMAND" >&2' ERR
[ "${RACINE:-/}" = / ] || { echo "maj-services : racine d'essai refusée ($RACINE)" >&2; exit 1; }
[ ! -e /etc/pve ] || { echo "REFUS : hôte Proxmox VE" >&2; exit 1; }
C=/etc/barbacane-serveur M=/usr/share/barbacane-serveur H=/var/lib/barbacane-serveur/svc SVC=barbacane-svc
uid=$(id -u "$SVC")
cd / # podman, lancé en barbacane-svc, échoue depuis un dossier que ce compte ne peut pas lire
utilisateur() { runuser -u "$SVC" -- env XDG_RUNTIME_DIR="/run/user/$uid" "$@"; }
SERVICES=(barbacane-syslog-pare-feu.path barbacane-syslog.service barbacane-conservation.timer
    barbacane-sauvegarde-plan.path barbacane-sauvegarde-demande.path barbacane-maj-depot.path
    barbacane-maj-console.path barbacane-etat-console.timer)

case "${1:-}" in
arreter)
    systemctl stop "${SERVICES[@]}" barbacane-conservation.service barbacane-conservation-registre.service \
        barbacane-sauvegarde.timer barbacane-sauvegarde.service barbacane-sauvegarde-demande.service barbacane-etat-console.service || true
    if systemctl is-active -q "user@$uid.service"; then
        timeout 120 runuser -u "$SVC" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
            systemctl --user stop barbacane-web.service barbacane-passerelle.service barbacane-images.service || true
    fi
    systemctl stop barbacane-cles.service
    # Un conteneur encore vivant écrirait pendant la sauvegarde.
    if pgrep -u "$SVC" -x 'barbacane-passe|barbacane-web|barbacane-syslo' >/dev/null; then
        echo "un service de Barbacane tourne encore" >&2; exit 1
    fi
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
    install -d -o "$SVC" -g "$SVC" -m 700 "$H/.config" "$H/.config/containers" "$H/.config/containers/systemd" \
        "$H/.config/systemd" "$H/.config/systemd/user"
    ecrire_unites "$H" "$v"
    chown -R "$SVC:$SVC" "$H/.config"
    ecrire_conf_passerelle "$H/pki/passerelle.conf" "$PORT" "$PORT_ENROLEMENT" /pki /etat /cles/socket "$MODE"
    ecrire_conf_passerelle "$H/registre.conf" "$PORT" "$PORT_ENROLEMENT" "$H/pki" "$H/etat" /run/barbacane-cles/console/socket "$MODE"
    ecrire_conf_web "$H/web/web.conf" "$PORT_WEB" "$MODE"
    chown "$SVC:$SVC" "$H/pki/passerelle.conf" "$H/registre.conf" "$H/web/web.conf"
    chmod 400 "$H/pki/passerelle.conf" "$H/registre.conf" "$H/web/web.conf"
    echo "$v" > "$C/version"
    sed -i "s|^VERSION=.*|VERSION='$v'|" "$C/serveur.conf"
    ;;
demarrer)
    systemctl daemon-reload
    sysctl -q --system >/dev/null || true
    systemctl enable -q barbacane-cles.service "${SERVICES[@]}" barbacane-syslog-pare-feu.service \
        barbacane-serveur-etat.service barbacane-maj-serveur-reprise.service 2>/dev/null || true
    systemctl restart nftables.service barbacane-cles.service
    systemctl restart barbacane-syslog-pare-feu.service || true
    systemctl start "user@$uid.service"
    utilisateur systemctl --user daemon-reload
    # Images toujours rechargées depuis les fichiers en place : une image de même étiquette mais d'un
    # autre contenu resterait sinon en service sans bruit. Autres étiquettes : « controler ».
    v=$(cat "$C/version")
    for n in passerelle web; do utilisateur podman rmi -f "localhost/barbacane-$n:$v" >/dev/null 2>&1 || true; done
    timeout 600 runuser -u "$SVC" -- env XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user restart barbacane-images.service
    utilisateur systemctl --user restart --no-block barbacane-passerelle.service barbacane-web.service
    systemctl start --no-block "${SERVICES[@]}"
    # Minuterie des sauvegardes : remise en route si un plan existe (v2.10.0 ; absente avant).
    [ ! -x /usr/local/sbin/barbacane ] || /usr/local/sbin/barbacane service sauvegarde-plan \
        || echo "sauvegardes planifiées : à vérifier (sudo barbacane executer sauvegarde.etat)" >&2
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
            for _ in $(seq 60); do
                if utilisateur systemctl --user is-active -q "$n.service" \
                    && timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$ip" "$port" 2>/dev/null; then bon=1; break; fi
                sleep 2
            done
            [ "$bon" = 1 ] || { mal "$n ne répond pas sur $ip:$port"; continue; }
            image=$(utilisateur podman inspect -f '{{.ImageName}}' "$n" 2>/dev/null || true)
            [ "$image" = "localhost/$n:$v" ] || mal "$n tourne avec l'image « $image » (attendu : $v)"
        done
        # Tient-il ? (Restart=on-failure masquerait un service qui retombe aussitôt.)
        sleep 5
        for a in "${attendus[@]}"; do
            utilisateur systemctl --user is-active -q "${a%%:*}.service" || mal "${a%%:*} s'est arrêté"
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
    utilisateur podman images --format '{{.Repository}}:{{.Tag}}' | grep '^localhost/barbacane-' | grep -v ":$v\$" \
        | while read -r i; do utilisateur podman rmi "$i" >/dev/null 2>&1 || true; done || true
    echo "contrôle : OK ($v)"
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
    # L'ensemble Syslog, vidé par le rechargement, est rempli de nouveau.
    systemctl restart barbacane-syslog-pare-feu.service || true
    systemctl restart chrony.service
    echo "source d'heure : ${s:-aucune}"
    ;;
consigner)
    A=$H/etat/registre/audit.jsonl
    [ -e "$A" ] || exit 0
    timeout 60 /usr/local/sbin/barbacane-audit consigner-maj-serveur "$A" "$2" "$3" "$4"
    ;;
*) echo "usage : $0 arreter|paquets|configurer|demarrer|controler|consigner|source-heure" >&2; exit 2 ;;
esac
