#!/bin/bash
# Base ClamAV : téléchargée puis copiée dans DOSSIER (créé au besoin), ou seulement contrôlée. Utilisé par build-iso.sh et l'Atelier.
#   systeme/iso/base-clamav.sh DOSSIER               (root ; paquet clamav-freshclam installé)
#   systeme/iso/base-clamav.sh --verifier DOSSIER    (écrit la date de la base ; code 1 si elle est absente, incomplète ou abîmée)
# Le profil AppArmor de Debian n'autorise freshclam qu'avec sa propre configuration et /var/lib/clamav :
# on passe donc par eux. Le service, qui verrouille son journal, est arrêté puis relancé s'il tournait.
set -Eeuo pipefail
export LC_ALL=C.UTF-8
LOCALE=/var/lib/clamav

# main et daily présents, en-tête reconnu, empreinte de l'en-tête exacte. La signature de ClamAV est contrôlée par
# freshclam à l'arrivée, puis par clamd au chargement.
verifier() {
    local n f md5 bases
    for n in main daily; do
        compgen -G "$1/$n.c[lv]d" > /dev/null || { echo "base antivirus incomplète : $n absent de $1" >&2; return 1; }
    done
    bases=("$1"/*.c[lv]d)
    for f in "${bases[@]}"; do
        [ "$(head -c 11 "$f")" = ClamAV-VDB: ] || { echo "base antivirus abîmée : $f" >&2; return 1; }
        md5=$(head -c 512 "$f" | cut -d: -f6)
        # Une base .cld, assemblée sur place par freshclam, n'a pas d'empreinte.
        case "$f" in *.cvd) [ "$md5" = "$(tail -c +513 "$f" | md5sum | cut -d' ' -f1)" ] || { echo "base antivirus abîmée : $f" >&2; return 1; } ;; esac
    done
    head -c 512 "$1"/daily.c[lv]d | cut -d: -f2 | tail -1
}

[ "${1:-}" != --verifier ] || { [ $# -eq 2 ] || exit 2; verifier "$2"; exit; }
[ $# -eq 1 ] || { sed -n '3,4p' "$0" >&2; exit 2; }
service=0
if [ -d /run/systemd/system ] && systemctl is-active -q clamav-freshclam; then service=1; systemctl stop clamav-freshclam; fi
trap '[ $service = 0 ] || systemctl start clamav-freshclam' EXIT
# --no-dns : version lue directement sur le miroir (pas d'avertissement « DNS Update Info »).
controle=0
freshclam --config-file=/etc/clamav/freshclam.conf --foreground --stdout --no-dns || controle=$?
if ! date=$(verifier "$LOCALE"); then
    echo "ÉCHEC : pas de base antivirus valide (freshclam : code $controle). Sans elle, une borne refuserait tous les fichiers." >&2
    echo "À faire : vérifier l'accès de ce poste à database.clamav.net, puis recommencer dans une heure (ce site limite les téléchargements répétés)." >&2
    exit 1
fi
# freshclam ne remplace une base qu'après l'avoir contrôlée : celle d'un passage précédent reste bonne, seulement plus ancienne.
[ "$controle" = 0 ] || echo "ATTENTION : base antivirus du $date gardée, la version du jour n'a pas pu être téléchargée"
mkdir -p "$1"
cp "$LOCALE"/*.c[lv]d "$1/"
