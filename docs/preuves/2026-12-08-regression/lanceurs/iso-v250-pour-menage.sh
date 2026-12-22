#!/bin/bash
# Ménage (08/12), migration 2.5.0 → tête : ISO de borne EN LIGNE 2.5.0 (3a1d2bd), clé de mise à jour de TEST, même PKI de
# TEST que lab/iso-menage.sh (/travail/menageb-banc/pki). → bu:/travail/menagem/en-ligne-250.iso
set -u; F=/root/BARBACANE/lab/ssh_config
git -C /root/BARBACANE/wt-menage archive 3a1d2bd | timeout 10m ssh -F $F bu "rm -rf /travail/menagem-src && mkdir -p /travail/menagem-src /travail/menagem && tar xf - -C /travail/menagem-src"
timeout 200m ssh -F $F bu "export TMPDIR=/travail/tmp; . ~/.cargo/env; cd /travail/menagem-src
  CARGO_BUILD_JOBS=6 timeout 150m systeme/iso/build-iso.sh --profil en-ligne --ca-serveur /travail/menageb-banc/pki/ca-serveur/cert.pem --serveur 10.0.2.2 \
     --port-enrolement 43118 --port-service 43117 --cle-publique ~/cles-test/test.pub --netinst /travail/serveur-cache/debian-13.7.0-amd64-netinst.iso \
     --sortie /travail/menagem/en-ligne-250.iso > /travail/menagem/iso-250.log 2>&1; echo ISO=\$?; tail -4 /travail/menagem/iso-250.log; rm -rf /travail/menagem-src"
echo FIN
