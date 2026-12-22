#!/bin/bash
# Campagne COMPLÈTE de non-régression (ménage du 08/12/2026) sur la borne de dev 950 : TOUS les
# scénarios de tests/proxmox/preuve.sh, depuis une installation neuve.
#   1. ISO de TEST hors ligne de la tête (lab/iso-test-menage.sh, clé de mise à jour de TEST) ;
#   2. correctif de la tête (tests/proxmox/correctif.sh origin/menage) ;
#   3. paquets signés par la clé de TEST (après le correctif : versions supérieures) :
#      MAJ/valide (liste d'images = etcher.img), MAJ/ancienne (version 1), MAJ/mauvaise-signature
#      (autre clé), LISTE (liste d'images = ISO Windows 11) pour grandes-iso ;
#   4. passe 1 (PROPRE=1, retour à l'instantané « propre » avant chaque scénario) : tous les
#      scénarios sauf etcher, export et journal ; passe 2 enchaînée (RETOUR=0, comme la campagne
#      finale du 18/11) : transfert, maj, etcher (la liste d'images de MAJ/valide doit être sur la
#      borne), export et journal (ils lisent les traces des scénarios précédents : sans retour
#      à l'instantané entre eux).
# Lancer sous le verrou : flock /root/BARBACANE/logs/950.verrou timeout 14h lab/rapide-menage.sh
#   → logs/menage-rapide.log ; preuves /root/BARBACANE/rapide-menage{,-enchaine}
set -u
E=/root/BARBACANE/exec-rapide-menage; rm -rf $E; mkdir -p $E
# Scripts de test : tête LOCALE de menage (REV_TESTS) ; produit (ISO et correctif) : origin/menage.
git -C /root/BARBACANE/wt-menage fetch -q origin
REV=$(git -C /root/BARBACANE/wt-menage rev-parse --short origin/menage); RT=${REV_TESTS:-menage}
echo "REV=$REV REV_TESTS=$(git -C /root/BARBACANE/wt-menage rev-parse --short "$RT")"
git -C /root/BARBACANE/wt-menage diff --stat "$REV" "$RT" -- borne noyau systeme serveur Cargo.lock Cargo.toml | tail -1
git -C /root/BARBACANE/wt-menage archive "$RT" | tar x -C $E; cd $E || exit 1
ISO=/nvme/contenu/iso-test-menage/barbacane-TEST-menage.iso; [ -f $ISO ] || { echo "FIN ISO absente"; exit 1; }
sha256sum $ISO
B=$(timeout 60m tests/proxmox/correctif.sh origin/menage | tail -1); echo "CORRECTIF=$B"; [ -f "$B" ] || { echo FIN échec-correctif; exit 1; }
F=/root/BARBACANE/lab/ssh_config; ISOS=/var/lib/vz/template/iso
WIN=$ISOS/fr-fr_windows_11_business_editions_version_26h2_x64_dvd_fbef8553__1_.iso; DEB=$ISOS/debian-13.7.0-amd64-netinst.iso
ETCHER=/nvme/contenu/etcher.img
L=/nvme/correctifs/liste-menage; M=/nvme/correctifs/maj-menage; rm -rf $L $M; mkdir -p $L $M
# empreintes calculées sur l'hôte, seules les listes (texte) vont sur bu pour être signées avec la clé de TEST
echo "$(sha256sum "$WIN" | cut -d' ' -f1) $(stat -c %s "$WIN") $(basename "$WIN")" > $L/images-officielles.sha256
echo "$(sha256sum "$ETCHER" | cut -d' ' -f1) $(stat -c %s "$ETCHER") debian-etcher.iso" > $M/images-etcher.sha256
cat $L/images-officielles.sha256 $M/images-etcher.sha256
sleep 61   # version (minute) strictement supérieure à celle du correctif
timeout 10m ssh -F $F bu "rm -rf ~/menage-maj && mkdir -p ~/menage-maj/liste ~/menage-maj/valide ~/menage-maj/ancienne ~/menage-maj/mauvaise-signature" \
  && scp -q -F $F $L/images-officielles.sha256 $M/images-etcher.sha256 bu:menage-maj/
V=$(date +%Y%m%d%H%M)
timeout 20m ssh -F $F bu "cd ~/iso-test && P=borne/update/barbacane-update-prepare && M=~/menage-maj
  \$P --cle ~/cles-test/test.key --sans-clamav --version $V --images-officielles \$M/images-officielles.sha256 --sortie \$M/liste | tail -1
  \$P --cle ~/cles-test/test.key --sans-clamav --version $V --images-officielles \$M/images-etcher.sha256 --sortie \$M/valide | tail -1
  \$P --cle ~/cles-test/test.key --sans-clamav --version 1 --images-officielles \$M/images-etcher.sha256 --sortie \$M/ancienne | tail -1
  \$P --cle ~/cles-test/autre.key --sans-clamav --version $((V + 1)) --images-officielles \$M/images-etcher.sha256 --sortie \$M/mauvaise-signature | tail -1"
for d in liste valide ancienne mauvaise-signature; do mkdir -p $M/$d; timeout 10m scp -q -F $F "bu:menage-maj/$d/*" $M/$d/; done
LB=$(find $M/liste -name '*.bcu'); echo "LISTE=$LB"; ls -la $M/*/
for d in liste valide ancienne mauvaise-signature; do [ -f "$(find $M/$d -name '*.bcu' | head -1)" ] || { echo "FIN échec-paquets ($d)"; exit 1; }; done
O=/root/BARBACANE/rapide-menage; rm -rf $O $O-enchaine
COM=(env VMID=950 STOCKAGE=nvme DISQUE=64 MEMOIRE=8192 PROPRE=1 CORRECTIF="$B" MAJ=$M CONTENU=/nvme/contenu-finale
     VENTOY_REF=/nvme/contenu/ventoy-ref VIRT_DIR=/nvme/virt/950 VIRT_TAILLE=12G CLE_VIRTUELLE=/nvme/virt/950/autre.img ISO=$ISO
     SERIE_INSTALL=virt:install SERIE_SOURCE=virt:source SERIE_SORTIE=virt:sortie SERIE_AUTRE=virt:autre
     ISO_WIN="$WIN" ISO_DEB="$DEB" LISTE_BCU="$LB")
timeout 11h "${COM[@]}" TESTS="installation grub pin enrolement captures transfert blanchiment volumineux maj correctif reel ventoy veille grandes-iso clavier vide pleine illisible retrait verrouillage" \
    tests/proxmox/preuve.sh $O
echo "PASSE1=$?"; grep -cE "^OK" $O/resultats.txt; grep -E "^(ÉCHEC|NON TESTÉ)" $O/resultats.txt | head -20
timeout 3h "${COM[@]}" REPRISE=propre RETOUR=0 TESTS="transfert maj etcher export journal" tests/proxmox/preuve.sh $O-enchaine
echo "PASSE2=$?"; grep -cE "^OK" $O-enchaine/resultats.txt; grep -E "^(ÉCHEC|NON TESTÉ)" $O-enchaine/resultats.txt | head -20
# Après un rollback avec mémoire, qmeventd garde le verrou de la VM jusqu'à 30 s (nettoyage de l'ancien
# QEMU) : attendre avant l'arrêt, sinon « can't lock file … got timeout » (08/12).
timeout 5m qm rollback 950 propre; sleep 40
for _ in 1 2 3; do timeout 10m qm shutdown 950 && break; sleep 30; done
[ "$(qm status 950 | awk '{print $2}')" = stopped ] || timeout 5m qm stop 950; qm status 950; echo FIN
