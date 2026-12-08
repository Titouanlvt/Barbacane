#!/bin/bash
# Banc de la cérémonie de la racine (tests/serveur/ceremonie-qemu.sh), ménage du 08/12 : live Debian 13.8
# (sha256 vérifié contre SHA256SUMS-live), binaires du banc serveur (lab/qemu-menage-serveur.sh,
# /travail/cible-menages/release, registre compris), sources figées /travail/menages.
#   lab/ceremonie-menage.sh → logs/menage-ceremonie.log
set -u; F=/root/BARBACANE/lab/ssh_config
timeout 120m ssh -F $F bu "export TMPDIR=/travail/tmp; . ~/.cargo/env; cd /travail/menages
  C=/travail/serveur-cache; L=debian-live-13.8.0-amd64-standard.iso
  (cd \$C && grep \" \$L\\\$\" SHA256SUMS-live | sha256sum -c -); echo LIVE=\$?
  CARGO_TARGET_DIR=/travail/cible-menages timeout 30m cargo build -q --release -p barbacane-passerelle -p barbacane-cles; echo BUILD=\$?
  rm -rf /travail/menage-ceremonie
  timeout 100m bash tests/serveur/ceremonie-qemu.sh \$C/\$L /travail/cible-menages/release /travail/menage-ceremonie > /travail/menage-ceremonie.txt 2>&1; echo CEREMONIE=\$?
  grep -c '^OK' /travail/menage-ceremonie.txt; grep -E '^(ÉCHEC|BILAN|CÉRÉMONIE)' /travail/menage-ceremonie.txt"
echo FIN
