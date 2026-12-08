#!/bin/bash
# Banc de migration 2.5.0 → tête de menage (tests/iso/migration-v251.sh, copie figée /travail/menage-bancs) :
# ISO 2.5.0 de lab/iso-v250-pour-menage.sh, plancher, .bcu de la tête et binaires de lab/iso-menage.sh.
#   lab/migration-menage.sh → logs/menage-migration.log
set -u; F=/root/BARBACANE/lab/ssh_config
timeout 200m ssh -F $F bu "cd /travail/menage-bancs && B=/travail/menageb-banc; rm -rf /travail/menagem/banc; BCU=\$(ls /travail/menagem/maj/*.bcu | head -1);
  PLANCHER=/travail/menagem/plancher/plancher.json timeout 190m bash tests/iso/migration-v251.sh /travail/menagem/en-ligne-250.iso \$BCU /travail/menagem/banc \$B/pki /travail/cible-menageb/release ~/cles-test/test.pub > /travail/menagem/migration.txt 2>&1;
  echo \"code \$? ; \$(grep -c '^OK' /travail/menagem/migration.txt) OK\"; grep -E '^(OK|ÉCHEC)' /travail/menagem/migration.txt; rm -rf /travail/menagem/banc/disque.qcow2"
echo FIN
