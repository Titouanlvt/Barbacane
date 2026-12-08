#!/bin/bash
# Ménage (08/12) : ISO de borne EN LIGNE à la RÉVISION, avec la PKI de TEST du banc 2.5.0 (copiée : l'ISO
# 2.5.0 du banc de migration lui fait confiance), binaires du banc (passerelle, registre, service des
# clés, agent), puis mise à jour signée de TEST (.bcu) des paquets construits.
#   lab/iso-menage.sh RÉVISION → logs/menage-iso.log ; sortie bu:/travail/menageb-banc, /travail/menagem
set -u; F=/root/BARBACANE/lab/ssh_config; REV=$1; D=/root/BARBACANE/wt-menage
git -C "$D" archive "$REV" | timeout 10m ssh -F $F bu "rm -rf /travail/menageb && mkdir -p /travail/menageb && tar xf - -C /travail/menageb"
timeout 220m ssh -F $F bu "export TMPDIR=/travail/tmp; . ~/.cargo/env; cd /travail/menageb
  B=/travail/menageb-banc; rm -rf \$B /travail/menagem; mkdir -p \$B /travail/menagem/maj /travail/menagem/debs /travail/menagem/plancher
  cp -a /travail/v250b-banc/pki \$B/pki; echo PKI=\$?
  cp /travail/v250m/plancher/plancher.json /travail/v250m/plancher/plancher.json.minisig /travail/menagem/plancher/; echo PLANCHER=\$?
  CARGO_TARGET_DIR=/travail/cible-menageb timeout 60m cargo build -q --release -p barbacane-passerelle -p barbacane-cles -p barbacane-agent; echo BUILD=\$?
  CARGO_BUILD_JOBS=6 timeout 150m systeme/iso/build-iso.sh --profil en-ligne --ca-serveur \$B/pki/ca-serveur/cert.pem --serveur 10.0.2.2 \
     --port-enrolement 43118 --port-service 43117 --netinst /travail/serveur-cache/debian-13.7.0-amd64-netinst.iso --sortie \$B/en-ligne.iso > \$B/iso.log 2>&1; echo ISO=\$?
  tail -5 \$B/iso.log; sha256sum \$B/en-ligne.iso
  bash tests/iso/en-ligne.sh \$B/en-ligne.iso 10.0.2.2 43118 43117 > \$B/en-ligne.txt 2>&1; echo EN_LIGNE=\$?; tail -3 \$B/en-ligne.txt
  cp systeme/mkosi/paquets/*.deb /travail/menagem/debs/ && ls /travail/menagem/debs
  borne/update/barbacane-update-prepare --cle ~/cles-test/test.key --sans-clamav --debs /travail/menagem/debs --sortie /travail/menagem/maj 2>&1 | tail -3; ls -la /travail/menagem/maj"
echo FIN
