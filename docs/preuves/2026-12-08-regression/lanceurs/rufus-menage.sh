#!/bin/bash
# Ménage (08/12) : contre-épreuve du refus de la clé Rufus de Windows sur la 950, avec le correctif
# de la tête d'origin/menage (message « plafond » corrigé) : REPRISE=propre, scénarios correctif + reel
# (CONTENU = rufus-ntfs seule, refus attendu déclaré par rufus-ntfs.refus).
# flock /root/BARBACANE/logs/950.verrou timeout 4h lab/rufus-menage.sh → logs/menage-rufus.log
set -u
E=/root/BARBACANE/exec-rufus-menage; rm -rf $E; mkdir -p $E
git -C /root/BARBACANE/wt-menage fetch -q origin
echo "REV=$(git -C /root/BARBACANE/wt-menage rev-parse --short origin/menage)"
git -C /root/BARBACANE/wt-menage archive origin/menage | tar x -C $E; cd $E || exit 1
B=$(timeout 60m tests/proxmox/correctif.sh origin/menage | tail -1); echo "CORRECTIF=$B"; [ -f "$B" ] || { echo FIN échec-correctif; exit 1; }
O=/root/BARBACANE/rufus-menage; rm -rf $O
timeout 3h env VMID=950 STOCKAGE=nvme DISQUE=64 MEMOIRE=8192 PROPRE=1 REPRISE=propre CORRECTIF="$B" CONTENU=/nvme/contenu-rufus \
    VIRT_DIR=/nvme/virt/950 VIRT_TAILLE=12G CLE_VIRTUELLE=/nvme/virt/950/autre.img ISO=/nvme/contenu/iso-test-menage/barbacane-TEST-menage.iso \
    SERIE_INSTALL=virt:install SERIE_SOURCE=virt:source SERIE_SORTIE=virt:sortie SERIE_AUTRE=virt:autre \
    TESTS="correctif reel" tests/proxmox/preuve.sh $O
echo "PREUVE=$?"; grep -cE "^OK" $O/resultats.txt; grep -E "^(ÉCHEC|NON TESTÉ)" $O/resultats.txt
timeout 5m qm rollback 950 propre; sleep 40
for _ in 1 2 3; do timeout 10m qm shutdown 950 && break; sleep 30; done
[ "$(qm status 950 | awk '{print $2}')" = stopped ] || timeout 5m qm stop 950; qm status 950; echo FIN
