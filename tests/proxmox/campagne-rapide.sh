#!/bin/bash
# Campagne rapide sur VRAIES clés (VM indiquée par VMID, ex. 950) SANS reconstruire l'ISO ni réinstaller :
# instantané « installee » → PIN + enrôlement → instantané « propre » (mémoire comprise),
# restauré avant chaque scénario. Lancement : nohup bash tests/proxmox/campagne-rapide.sh > logs/campagne-rapide.log 2>&1 &
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
VMID=${VMID:?VMID de la borne à tester (ex. VMID=950)}
REV=${REV:-HEAD}; TESTS=${TESTS:-"grub pin enrolement transfert blanchiment maj ventoy export clavier vide pleine illisible retrait veille verrouillage journal"}
E=/root/BARBACANE/exec-rapide; rm -rf $E; mkdir -p $E
git -C "$REPO" archive "$REV" | tar x -C $E; cd $E || exit 1
timeout 2m qm delsnapshot "$VMID" propre >/dev/null 2>&1 || true
O=/root/BARBACANE/campagne-rapide; [ -e $O ] && mv $O "$O-$(date +%H%M%S)"
# Les deux clés du labo, reconnues à la fin de leur numéro de série (le dépôt est public : jamais le numéro entier).
serie() { cat /sys/bus/usb/devices/*/serial 2>/dev/null | grep -m1 -xE -- "$1"; }
SERIE_SOURCE=${SERIE_SOURCE:-$(serie "[0-9]{16}5725")}; SERIE_SORTIE=${SERIE_SORTIE:-$(serie "[0-9a-f]{116}0edb")}
: "${SERIE_SOURCE:?clé source absente (numéro finissant par 5725)}" "${SERIE_SORTIE:?clé de sortie absente (numéro finissant par 0edb)}"
timeout 8h env VMID="$VMID" STOCKAGE=nvme DISQUE=64 REPRISE="${REPRISE:-1}" PROPRE=1 CONTENU=/nvme/contenu-finale \
    MAJ=/var/lib/vz/barbacane/campagne-20261115c/maj VENTOY_REF=/nvme/contenu/ventoy-ref TESTS="$TESTS" \
    ISO=/nvme/contenu/iso-finale/barbacane.iso SERIE_SOURCE="$SERIE_SOURCE" \
    SERIE_SORTIE="$SERIE_SORTIE" \
    SERIE_INSTALL="${SERIE_INSTALL:-$SERIE_SORTIE}" SERIE_AUTRE=virtuelle \
    tests/proxmox/preuve.sh $O; echo FIN=$?
