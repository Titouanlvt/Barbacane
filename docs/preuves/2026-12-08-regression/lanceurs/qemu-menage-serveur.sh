#!/bin/bash
# Preuve QEMU de l'ISO serveur v2.4.0 (variante « banc » : ens8/ens9, console série, mot de passe web de banc),
# PKI de TEST neuve, puis tests/serveur/qemu-serveur.sh avec les parcours comptes (2.2.0) et journal (2.3.0 :
# Syslog TLS/mTLS et en clair, coupure et reprise, conservation, purges, rotation d'audit, console série).
#   lab/qemu-menage-serveur.sh RÉVISION → logs/menage-serveur.log (ménage du 08/12 : non-régression)
set -u
F=/root/BARBACANE/lab/ssh_config; REV=$1
git -C /root/BARBACANE/wt-menage archive "$REV" | timeout 10m ssh -F $F bu "rm -rf /travail/menages && mkdir -p /travail/menages && tar xf - -C /travail/menages"
timeout 230m ssh -F $F bu "export TMPDIR=/travail/tmp; set -e; . ~/.cargo/env; cd /travail/menages
  B=/travail/menage-banc; rm -rf \$B /travail/menage-pki; mkdir -p \$B
  serveur/pki/racine-test.sh --cas-de-test --ip-serveur 10.0.3.15 /travail/menage-pki > \$B/pki.log 2>&1; echo PKI=\$?
  printf 'Banc-admin-%s\n' \"\$(head -c 12 /dev/urandom | base64 | tr -dc a-zA-Z0-9)\" > \$B/mdp-admin
  openssl passwd -6 -stdin < \$B/mdp-admin > \$B/hache-admin
  printf 'Banc-menage-%s\n' \"\$(head -c 12 /dev/urandom | base64 | tr -dc a-zA-Z0-9)\" > \$B/mdp-web
  CARGO_TARGET_DIR=/travail/cible-menages timeout 60m cargo build -q --release -p barbacane-passerelle -p barbacane-web -p barbacane-audit -p barbacane-cles -p barbacane-agent
  timeout 120m bash serveur/iso/build-iso-serveur.sh --if-bornes ens8 --ip-bornes 10.0.2.15/24 --if-admin ens9 --ip-admin 10.0.3.15/24 \
     --pki-test /travail/menage-pki --hache-admin \$B/hache-admin --mdp-web \$B/mdp-web --console-serie --port 43117 --port-enrolement 43118 \
     --passerelle /travail/cible-menages/release/barbacane-passerelle \
     --netinst /travail/serveur-cache/debian-13.7.0-amd64-netinst.iso --sortie \$B/serveur-banc.iso > \$B/construction.log 2>&1; echo ISO_BANC=\$?
  set +e
  AGENT=/travail/cible-menages/release/barbacane-agent MDP_ADMIN=\$B/mdp-admin NBD=/dev/nbd1 timeout 150m bash tests/serveur/qemu-serveur.sh \$B/serveur-banc.iso \$B/preuve /travail/menage-pki \$B/mdp-web > \$B/qemu-serveur.txt 2>&1; echo QEMU_SERVEUR=\$?
  grep -c '^OK' \$B/qemu-serveur.txt; grep '^ÉCHEC' \$B/qemu-serveur.txt; tail -n 5 \$B/qemu-serveur.txt"
echo FIN
