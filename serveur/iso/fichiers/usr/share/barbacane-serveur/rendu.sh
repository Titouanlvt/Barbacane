# shellcheck shell=bash
# Serveur Barbacane : rendu des modèles de configuration (pare-feu, unités des conteneurs), sourcé
# par configurer-serveur.sh (installation) et par maj-services.sh (mise à jour, v2.7.0).
# Variables de serveur.conf (IF_BORNES, IP_BORNES, IF_ADMIN, IP_ADMIN, PORT_ADMIN, SOURCE_HEURE) et
# ports tirés à l'installation (PORT, PORT_ENROLEMENT, PORT_WEB).
MODELES=/usr/share/barbacane-serveur

#   ecrire_pare_feu [FICHIER]
ecrire_pare_feu() {
    local f=${1:-/etc/nftables.conf} sortie_heure
    if [ -n "${SOURCE_HEURE:-}" ]; then
        sortie_heure="oifname \"$IF_ADMIN\" ip daddr $SOURCE_HEURE udp dport 123 accept"
    else
        sortie_heure="# aucune source d'heure réseau (horloge locale de référence)"
    fi
    sed -e "s|@IF_BORNES@|$IF_BORNES|g" -e "s|@IF_ADMIN@|$IF_ADMIN|g" -e "s|@IP_BORNES@|${IP_BORNES%/*}|g" \
        -e "s|@PORT@|$PORT|g" -e "s|@PORT_ENROLEMENT@|$PORT_ENROLEMENT|g" -e "s|@PORT_ADMIN@|$PORT_ADMIN|g" \
        -e "s|@IP_ADMIN@|${IP_ADMIN%/*}|g" -e "s|@SORTIE_HEURE@|$sortie_heure|" \
        "$MODELES/nftables.conf.modele" > "$f"
    chmod 600 "$f"
}

#   ecrire_unites DOSSIER_DE_BARBACANE_SVC VERSION DOSSIER_DE_BARBACANE_BORNES   (VERSION : étiquette des images)
ecrire_unites() {
    local h=$1 v=$2 b=$3
    sed -e "s|@VERSION@|$v|g" -e "s|@IP_BORNES@|${IP_BORNES%/*}|g" -e "s|@PORT@|$PORT|g" \
        -e "s|@PORT_ENROLEMENT@|$PORT_ENROLEMENT|g" \
        "$MODELES/barbacane-passerelle.container" > "$b/.config/containers/systemd/barbacane-passerelle.container"
    rm -f "$h/.config/containers/systemd/barbacane-passerelle.container" # avant la 2.11.0
    sed -e "s|@VERSION@|$v|g" -e "s|@IP_ADMIN@|${IP_ADMIN%/*}|g" -e "s|@PORT_WEB@|$PORT_WEB|g" \
        -e "s|@IF_ADMIN@|$IF_ADMIN|g" -e "s|@PORT_ADMIN@|$PORT_ADMIN|g" \
        "$MODELES/barbacane-web.container" > "$h/.config/containers/systemd/barbacane-web.container"
    sed -e "s|@VERSION@|$v|g" -e "s|@IMAGE@|web|g" "$MODELES/barbacane-images.service" > "$h/.config/systemd/user/barbacane-images.service"
    sed -e "s|@VERSION@|$v|g" -e "s|@IMAGE@|passerelle|g" "$MODELES/barbacane-images.service" > "$b/.config/systemd/user/barbacane-images.service"
}

# Console du système : 5 échecs en 15 minutes verrouillent le compte 15 minutes (v2.11.0,
# docs/suite/durcissement.md). Profils copiés : un paquet de mise à jour n'écrit pas hors de ses dossiers.
verrouillage_comptes() {
    install -m 644 /usr/share/barbacane-serveur/pam-configs/* /usr/share/pam-configs/
    DEBIAN_FRONTEND=noninteractive pam-auth-update --package --enable barbacane-essais barbacane-echecs
    grep -q 'pam_faillock.so authfail' /etc/pam.d/common-auth \
        || { echo "ÉCHEC : verrouillage après échecs non posé dans /etc/pam.d/common-auth" >&2; return 1; }
}
