#!/bin/bash
# Ménage (08/12) : ISO de borne HORS LIGNE (borne v1) de TEST à la RÉVISION, clé de mise à jour de
# TEST (~/cles-test/test.pub sur bu), pour la campagne complète de la 950 (lab/rapide-menage.sh).
#   lab/iso-test-menage.sh RÉVISION → logs/menage-iso-test.log ; ISO : /nvme/contenu/iso-test-menage/
set -u; F=/root/BARBACANE/lab/ssh_config; REV=$1; C=/nvme/contenu/iso-test-menage
git -C /root/BARBACANE/wt-menage archive "$REV" | timeout 10m ssh -F $F bu "rm -rf /travail/menaget && mkdir -p /travail/menaget && tar xf - -C /travail/menaget"
timeout 200m ssh -F $F bu "export TMPDIR=/travail/tmp; . ~/.cargo/env; cd /travail/menaget
  CARGO_BUILD_JOBS=${JOBS:-4} timeout 180m systeme/iso/build-iso.sh --cle-publique ~/cles-test/test.pub \
     --sortie /travail/menaget/barbacane-TEST-menage.iso > /travail/menaget/iso.log 2>&1; echo ISO=\$?; tail -4 /travail/menaget/iso.log
  bash tests/iso/hors-ligne.sh /travail/menaget/barbacane-TEST-menage.iso > /travail/menaget/hors-ligne.txt 2>&1; echo HORS_LIGNE=\$?; tail -3 /travail/menaget/hors-ligne.txt
  sha256sum /travail/menaget/barbacane-TEST-menage.iso"
mkdir -p $C && timeout 20m scp -q -F $F bu:/travail/menaget/barbacane-TEST-menage.iso $C/ && sha256sum $C/barbacane-TEST-menage.iso
echo "REV=$(git -C /root/BARBACANE/wt-menage rev-parse --short "$REV")"
echo FIN
