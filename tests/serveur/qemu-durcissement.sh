#!/bin/bash
# shellcheck disable=SC2015,SC2016,SC2054 # « test && ok || echec » : ok ne peut pas échouer ; virgules = options QEMU
# Serveur de PRODUCTION déjà mis en service par tests/serveur/qemu-guide.sh (v2.11.0, docs/suite/durcissement.md) : premier contrôle
# d'intégrité et durée, aucun écart après deux redémarrages, écart vu puis accepté, verrouillage de la vraie console après cinq
# échecs, restauration de la sauvegarde du support, services et Console revenus.
#   tests/serveur/qemu-durcissement.sh GUIDE DOSSIER      GUIDE : dossier laissé par qemu-guide.sh
set -euo pipefail
G=$(realpath "$1"); W=$(realpath -m "$2"); DEPOT=$(cd "$(dirname "$0")/../.." && pwd)
rm -rf "$W"; mkdir -p "$W"
ko=0
ok() { echo "OK : $*"; }
echec() { echo "ÉCHEC : $*" >&2; ko=1; }
lisible() { sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$1" | tr -d '\r'; }
mon() { echo "$2" | socat - "UNIX-CONNECT:$W/$1" >/dev/null 2>&1 || true; }
cp "$G/disque.qcow2" "$G/sauvegarde.img" "$W/"; cp -a "$G/tpm" "$W/"
export MDP_ADMIN=$G/mdp-suite
# Clé privée de sauvegarde « sortie du coffre » et clé publique de signature du serveur, sur leur propre support.
mkdir -p "$W/x" "$W/m"; cp "$G/destinataire.cle.pem" "$W/x/"
mount -o loop,ro "$G/transfert.img" "$W/m"; cp "$W/m/coffre/signature.pub" "$W/x/"; umount "$W/m"
qemu-img create -q -f raw "$W/coffre.img" 32M; mkfs.ext4 -q -F -L COFFRE -d "$W/x" "$W/coffre.img"
swtpm socket --tpm2 --tpmstate "dir=$W/tpm" --ctrl "type=unixio,path=$W/swtpm.sock" --terminate --log "file=$W/swtpm.log" &
for _ in $(seq 50); do [ -S "$W/swtpm.sock" ] && break; sleep 0.1; done
qemu-system-x86_64 -enable-kvm -cpu host -m 4096 -smp 2 -bios /usr/share/ovmf/OVMF.fd -vga std -display none \
    -drive "file=$W/disque.qcow2,if=none,id=disque" -device "virtio-blk-pci,drive=disque,bootindex=1" \
    -netdev user,id=nb,restrict=on,net=10.0.2.0/24 -device virtio-net-pci,netdev=nb,addr=0x8 \
    -netdev user,id=na,restrict=on,net=10.0.3.0/24,hostfwd=tcp:127.0.0.1:47110-10.0.3.15:443 -device virtio-net-pci,netdev=na,addr=0x9 \
    -device qemu-xhci,id=xhci \
    -drive "file=$W/sauvegarde.img,if=none,id=sauv,format=raw" -device usb-storage,drive=sauv,serial=SAUV-0001 \
    -drive "file=$W/coffre.img,if=none,id=coffre,format=raw" -device usb-storage,drive=coffre,serial=COFFRE-0001 \
    -chardev "socket,id=chrtpm,path=$W/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
    -chardev "socket,id=serie,path=$W/serie.sock,server=on,wait=off,logfile=$W/demarrage.log" -serial chardev:serie \
    -monitor "unix:$W/mon.sock,server,nowait" &
PID=$!
trap 'kill "$PID" 2>/dev/null || true' EXIT
# shellcheck source=tests/serveur/qemu-journal.sh
. "$DEPOT/tests/serveur/qemu-journal.sh" # connexion_console, racine, serie
demarre() { attendre_console '=== BARBACANE-ETAT FIN' 600 "$1" || { echec "démarrage : $(lisible "$W/demarrage.log" | tail -5)"; exit 1; }; sleep 3; }
redemarrer() { local n; n=$(lignes_console); serie "systemctl reboot"; demarre "$n"; connexion_console >/dev/null || { echec "connexion après redémarrage"; exit 1; }; }
services() { # LIBELLÉ : Liaison bornes et Console actives chacune sous son compte, aucune unité en échec
    racine 'for x in barbacane-bornes:passerelle barbacane-svc:web; do u=${x%:*}; systemctl --user --machine=$u@.host is-active barbacane-${x#*:}; pgrep -u $u -f barbacane-${x#*:} >/dev/null && echo sous-$u; done; systemctl --failed --no-legend --plain'
    [ "$(grep -c '^active$' "$SORTIE")" = 2 ] && [ "$(grep -c '^sous-' "$SORTIE")" = 2 ] && [ "$(wc -l < "$SORTIE")" = 4 ] \
        && ok "$1 : Liaison bornes et Console en service, chacune sous son compte, aucune unité en échec" || echec "$1 : services : $(tr '\n' ' ' < "$SORTIE")"
}
integre() { # LIBELLÉ : contrôle d'intégrité par l'unité systemd, code et nombre d'écarts attendus (0)
    local d; d=$(date +%s)
    racine "systemctl start barbacane-integrite; systemctl show -p Result --value barbacane-integrite; cat /var/lib/barbacane-serveur/integrite/etat; sed -n '1,60p' /var/lib/barbacane-serveur/integrite/rapport 2>/dev/null" 3000
    grep -qx 'success' "$SORTIE" && grep -qE '^[0-9]+ [0-9]+ 0$' "$SORTIE" \
        && ok "$1 : aucun écart ($(( $(date +%s) - d )) s)" || echec "$1 : $(head -70 "$SORTIE")"
}

demarre 0; connexion_console || exit 1
services "départ"
racine "systemctl is-enabled barbacane-integrite.timer; ls /var/lib/barbacane-serveur/integrite"
echo "minuterie et dossier : $(tr '\n' ' ' < "$SORTIE")"
integre "premier contrôle d'intégrité (référence)"
integre "contrôle suivant"
redemarrer; integre "après un premier redémarrage"
redemarrer; integre "après un second redémarrage"; services "après deux redémarrages"
racine "echo intrus > /usr/local/bin/essai-intrus; barbacane executer serveur.integrite --json; barbacane executer serveur.etat" 1800
grep -q '"intact": *false' "$SORTIE" && grep -q 'essai-intrus' "$SORTIE" && ok "programme ajouté : écart signalé avec son chemin" || echec "écart non vu : $(head -c 600 "$SORTIE")"
racine "barbacane executer serveur.integrite-accepter && barbacane executer serveur.integrite --json; rm /usr/local/bin/essai-intrus; barbacane executer serveur.integrite-accepter" 3000
grep -q '"intact": *true' "$SORTIE" && ok "écart accepté : nouvelle référence" || echec "acceptation : $(head -c 600 "$SORTIE")"

echo "== verrouillage de la console"
n=$(lignes_console); serie "exit"; sleep 1; serie "exit"
bon=$(head -n 1 "$MDP_ADMIN")
essai() { # MOT DE PASSE → 0 si la session s'ouvre
    local n; attendre_console 'login: *$' 60 "$1" || true
    n=$(lignes_console); serie "${COMPTE_ADMIN:-barbadmin}"; attendre_console 'password:' 30 "$((n - 1))" || true
    n=$(lignes_console); serie "$2"; attendre_console '\$ *$' 8 "$((n - 1))"
}
for i in 1 2 3 4 5; do essai "$n" "faux-$i" && echec "mot de passe faux accepté"; n=$(($(lignes_console) - 1)); done
if essai "$n" "$bon"; then echec "compte non verrouillé après cinq échecs"; else ok "cinq mots de passe faux : le bon est refusé à la vraie console"; fi
n=$(lignes_console); mon mon.sock "sendkey ctrl-alt-delete"; demarre "$n"
connexion_console >/dev/null && ok "décompte effacé par un redémarrage : connexion rétablie" || { echec "compte encore verrouillé après redémarrage"; exit 1; }

echo "== restauration"
R=/var/lib/barbacane-serveur/svc/etat/registre
racine "barbacane-registre jeton accueil >/dev/null; grep -c jeton_cree $R/audit.jsonl; mkdir -p /mnt/s /mnt/c; for d in /dev/sd?; do for c in s c; do mount -o ro \$d /mnt/\$c 2>/dev/null || continue; [ \$c = s -a -d /mnt/s/barbacane ] || [ \$c = c -a -f /mnt/c/signature.pub ] || { umount /mnt/\$c; continue; }; break; done; done; ls /mnt/s/barbacane /mnt/c"
cp "$SORTIE" "$W/avant-restauration.txt"
A=$(grep -o 'barbacane-sauvegarde-.*\.cms$' "$SORTIE" | head -1)
[ "$(head -1 "$SORTIE")" -ge 1 ] && [ -n "$A" ] && ok "événement postérieur à la sauvegarde $A inscrit" || echec "préparation de la restauration : $(cat "$SORTIE")"
racine "echo x | barbacane executer sauvegarde.restaurer --archive /mnt/s/barbacane/$A --cle-privee /mnt/c/destinataire.cle.pem --signataire /mnt/c/signature.pub --confirmer $A" 900
[ "$RC" = 0 ] && ok "sauvegarde.restaurer : code 0" || echec "sauvegarde.restaurer : code $RC : $(tail -15 "$SORTIE")"
racine "umount /mnt/s /mnt/c"
redemarrer; services "après restauration"
racine "grep -c jeton_cree $R/audit.jsonl; barbacane-audit verifier $R/audit.jsonl /etc/barbacane-serveur/audit/cle-audit.pub; barbacane executer site.lister"
[ "$(head -1 "$SORTIE")" = 0 ] && grep -q 'intègre' "$SORTIE" && grep -q accueil "$SORTIE" \
    && ok "données de la sauvegarde revenues : événement postérieur absent, journal intègre, site présent" || echec "données après restauration : $(cat "$SORTIE")"
integre "après restauration"
U=https://passerelle.barbacane.invalid:47110
C=(--silent --max-time 30 --cacert "$G/racine.pem" --resolve passerelle.barbacane.invalid:47110:127.0.0.1 --cert "$G/a.martin.pem" -b "$W/jar" -c "$W/jar")
curl "${C[@]}" -o "$W/cx.html" "$U/connexion" || true
curl "${C[@]}" -o /dev/null --data-urlencode "csrf=$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$W/cx.html" | head -1)" \
    --data-urlencode identifiant=a.martin --data-urlencode "mot_de_passe=$(cat "$G/mdp-console")" "$U/connexion" || true
code=$(curl "${C[@]}" -o "$W/serveur.html" -w '%{http_code}' "$U/serveur" || true)
[ "$code" = 200 ] && ok "Console ouverte avec le compte de la sauvegarde" || echec "Console après restauration : $code"
mon mon.sock system_powerdown; for _ in $(seq 60); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
echo "BILAN : $([ "$ko" = 0 ] && echo "tout est bon" || echo "des échecs")"
exit "$ko"
