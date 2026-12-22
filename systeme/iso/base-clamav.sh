#!/bin/bash
# Télécharge la base ClamAV et la copie dans DOSSIER (créé au besoin). Utilisé par build-iso.sh et l'Atelier.
#   systeme/iso/base-clamav.sh DOSSIER     (root ; paquet clamav-freshclam installé)
# Le profil AppArmor de Debian n'autorise freshclam qu'avec sa propre configuration et /var/lib/clamav :
# on passe donc par eux. Le service, qui verrouille son journal, est arrêté puis relancé s'il tournait.
set -Eeuo pipefail
[ $# -eq 1 ] || { sed -n '2,3p' "$0" >&2; exit 2; }
service=0
if [ -d /run/systemd/system ] && systemctl is-active -q clamav-freshclam; then service=1; systemctl stop clamav-freshclam; fi
trap '[ $service = 0 ] || systemctl start clamav-freshclam' EXIT
# --no-dns : version lue directement sur le miroir (pas d'avertissement « DNS Update Info »).
freshclam --config-file=/etc/clamav/freshclam.conf --foreground --stdout --no-dns
mkdir -p "$1"
cp /var/lib/clamav/*.c[lv]d "$1/"
