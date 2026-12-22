#!/bin/bash
# Banc QEMU de la borne en ligne, ménage du 08/12 (chiffrement, swtpm) : N passages de tests/iso/qemu-chiffrement.sh
# (copie figée du worktree dans /travail/menage-bancs) avec l'ISO de lab/iso-menage.sh. Le premier passage
# essaie aussi l'installation SANS TPM.   lab/qemu-menage-borne.sh [N] → logs/menage-borne-qemu.log
set -u; F=/root/BARBACANE/lab/ssh_config; N=${1:-3}
(cd /root/BARBACANE/wt-menage && git ls-files -co --exclude-standard -z | tar --null -T - -cf -) | timeout 5m ssh -F $F bu "rm -rf /travail/menage-bancs && mkdir -p /travail/menage-bancs && tar xf - -C /travail/menage-bancs"
for i in $(seq "${DEBUT:-1}" "$N"); do
  sans=0; [ "$i" = 1 ] && sans=1
  timeout 150m ssh -F $F bu "cd /travail/menage-bancs && B=/travail/menageb-banc; rm -rf \$B/c$i; SANS_TPM=$sans timeout 140m bash tests/iso/qemu-chiffrement.sh \$B/en-ligne.iso \$B/c$i \$B/pki /travail/cible-menageb/release > \$B/c$i.txt 2>&1; echo \"passage $i : code \$? ; \$(grep -c '^OK' \$B/c$i.txt) OK\"; grep -h 'ÉCHEC' \$B/c$i.txt | head -12; rm -rf \$B/c$i"
done
echo FIN
