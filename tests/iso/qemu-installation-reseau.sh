#!/bin/bash
# shellcheck disable=SC2015,SC2016,SC2054 # ok ne peut pas échouer ; textes développés ailleurs ; virgules = options QEMU
# Installation COMPLÈTE d'une borne connectée par HTTPS Boot (v2.16.0, docs/suite/installation-reseau.md) :
# micrologiciel UEFI avec Secure Boot et TPM 2.0 logiciel, relié au vrai serveur du banc (DHCP, pare-feu,
# stunnel, commande « barbacane »), avec l'ISO telle que livrée.
#   1. certificat d'un autre serveur dans le BIOS : rien n'est téléchargé, le disque reste intact ;
#   2. bon certificat : question EFFACER, « non » et Entrée refusés, disque intact ; EFFACER : installation ;
#   3. la borne installée démarre seule de son disque chiffré.
#   sudo tests/iso/qemu-installation-reseau.sh ISO-EN-LIGNE DOSSIER [DOSSIER_DES_BINAIRES]     REPRISE=1 : étape 3 seule
# Docker, qemu-system-x86, ovmf, swtpm, tesseract-ocr, virt-fw-vars (python3-virt-firmware), python3. Jamais sur un hôte Proxmox.
# Sans KVM : émulation, une à deux heures.
ISO=$(realpath "$1") W=$(realpath -m "$2"); shift 2
# shellcheck source=tests/serveur/banc-bornes.sh
. "$(dirname "$0")/../serveur/banc-bornes.sh"
mkdir -p "$W"
MAC=02:00:00:00:00:0d VM='' I=/var/lib/barbacane-serveur/iso-bornes
trap '[ -z "$VM" ] || kill "$VM" 2>/dev/null || true; fin' EXIT
ACCEL=(-accel tcg,thread=multi -cpu max) LENT=8
if [ -e /dev/kvm ]; then ACCEL=(-accel kvm -cpu host) LENT=1; fi
bb() { srv barbacane executer "$@"; }
moniteur() { # COMMANDE… : une par ligne au moniteur de QEMU
    python3 - "$W/mon" "$@" <<'P'
import socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
for c in sys.argv[2:]:
    s.sendall((c + "\n").encode())
    time.sleep(0.3)
time.sleep(0.7)
P
}
ecran() { # NOM : texte de l'écran, image gardée
    moniteur "screendump $W/$1.ppm" 2>/dev/null || return 0
    tesseract "$W/$1.ppm" - 2>/dev/null || true
}
attendre() { # MOTIF NOM SECONDES (× LENT)
    local t=$((SECONDS + $3 * LENT))
    while [ $SECONDS -lt $t ] && kill -0 "$VM" 2>/dev/null; do
        ecran "$2" | grep -qiE "$1" && return 0
        sleep $((2 * LENT))
    done
    return 1
}
esl() { # CERTIFICAT.pem SORTIE : liste d'autorités du BIOS
    python3 - "$1" "$2" <<'P'
import ssl, struct, sys, uuid
d = ssl.PEM_cert_to_DER_cert(open(sys.argv[1]).read())
x509 = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
open(sys.argv[2], "wb").write(x509 + struct.pack("<III", 44 + len(d), 0, 16 + len(d)) + bytes(16) + d)
P
}
demarrer() { # LISTE.esl : la VM, dans le réseau des bornes
    rm -f "$W/swtpm.sock" "$W/mon"; mkdir -p "$W/tpm"
    swtpm socket --tpm2 --tpmstate "dir=$W/tpm" --ctrl "type=unixio,path=$W/swtpm.sock" --terminate &
    for _ in $(seq 50); do [ -S "$W/swtpm.sock" ] && break; sleep 0.1; done
    nsenter -t "$R" -n qemu-system-x86_64 -machine q35,smm=on "${ACCEL[@]}" -smp 3 -m 4096 -display none -vga std -no-reboot \
        -global driver=cfi.pflash01,property=secure,value=on \
        -drive if=pflash,format=raw,unit=0,file=/usr/share/OVMF/OVMF_CODE_4M.ms.fd,readonly=on \
        -drive "if=pflash,format=raw,unit=1,file=$W/vars.fd" -fw_cfg "name=etc/edk2/https/cacerts,file=$1" \
        -chardev "socket,id=chrtpm,path=$W/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
        -device virtio-rng-pci -device "virtio-net-pci,netdev=n,mac=$MAC" -netdev tap,id=n,ifname=t-vm,script=no,downscript=no \
        -drive "file=$W/disque.img,format=raw,if=none,id=d,discard=unmap" -device virtio-blk-pci,drive=d \
        -serial "file:$W/serie.log" -monitor "unix:$W/mon,server,nowait" > "$W/qemu.log" 2>&1 &
    VM=$!
    sleep 2
    kill -0 "$VM" 2>/dev/null || { cat "$W/qemu.log" >&2; exit 1; }
}
arreter() { kill "$VM" 2>/dev/null || true; wait "$VM" 2>/dev/null || true; VM=''; }
# BIOS neuf, démarrage HTTPS choisi pour la prochaine fois seulement.
bios() { virt-fw-vars -i /usr/share/OVMF/OVMF_VARS_4M.ms.fd -o "$W/vars.fd" --set-boot-uri https://10.20.0.5/borne.iso >/dev/null 2>&1; }
intact() { [ "$(head -c 21 "$W/disque.img")" = "NE PAS EFFACER ENCORE" ] && ok "$1 : disque intact" || echec "$1 : disque modifié"; }
res sh -c 'ip tuntap add t-vm mode tap && ip link set t-vm master br0 up'

if [ -z "${REPRISE:-}" ]; then
    echo "== serveur : DHCP du serveur, ISO livrée, fenêtre pour ce poste"
    srv mkdir -p "$I"
    docker cp -q "$ISO" "$N-srv:$I/barbacane-borne-en-ligne.iso"
    srv sh -c "cd $I && sha256sum ./*.iso > SHA256SUMS"
    srv systemctl start barbacane-installation.service barbacane-installation.path
    bb reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 3 >/dev/null
    bb reseau.autoriser --mac $MAC >/dev/null
    bb installation.activer --accepter-risque >/dev/null
    bb installation.ouvrir --mac $MAC --heures 8 >/dev/null
    srv cat /var/lib/barbacane-serveur/installation/certificat.pem > "$W/bon.pem"
    openssl req -x509 -newkey rsa:3072 -nodes -keyout /dev/null -out "$W/faux.pem" -subj "/CN=Autre serveur" \
        -addext subjectAltName=IP:10.20.0.5 -days 30 2>/dev/null
    esl "$W/bon.pem" "$W/bon.esl"; esl "$W/faux.pem" "$W/faux.esl"
    rm -rf "$W/tpm" "$W/disque.img"; truncate -s 40G "$W/disque.img"
    printf 'NE PAS EFFACER ENCORE' | dd of="$W/disque.img" conv=notrunc status=none

    echo "== 1. certificat d'un autre serveur dans le BIOS"
    bios; demarrer "$W/faux.esl"
    attendre 'retrieve NBP file size|network error' faux 25 && ok "autre certificat : refusé par le micrologiciel" || echec "pas de refus à l'écran"
    arreter
    srv systemctl start barbacane-installation.service
    bb installation.etat --json | grep -q '"telechargements": \[\]' && ok "autre certificat : rien n'est téléchargé" || echec "téléchargement avec un autre certificat"
    intact "autre certificat"

    echo "== 2. bon certificat"
    bios; demarrer "$W/bon.esl"
    attendre 'EFFACER' question 400 && ok "question posée avant tout effacement" || { echec "pas de question"; exit 1; }
    intact "question affichée"
    moniteur "sendkey ret"; sleep $((2 * LENT)); attendre 'EFFACER' vide 30 && ok "Entrée seule : question reposée" || echec "Entrée seule"
    moniteur "sendkey n" "sendkey o" "sendkey n" "sendkey ret"; sleep $((2 * LENT))
    attendre 'EFFACER' non 30 && ok "autre mot : question reposée" || echec "autre mot"
    intact "refus"
    # Clavier français : A est à la place de Q.
    moniteur "sendkey shift-e" "sendkey shift-f" "sendkey shift-f" "sendkey shift-q" "sendkey shift-c" "sendkey shift-e" "sendkey shift-r"
    ecran saisie >/dev/null
    moniteur "sendkey ret"
    t=$((SECONDS + 1500 * LENT))
    while kill -0 "$VM" 2>/dev/null && [ $SECONDS -lt $t ]; do ecran installation >/dev/null; sleep 20; done
    kill -0 "$VM" 2>/dev/null && { echec "installation pas finie"; exit 1; }
    VM=''
    blkid -p "$W/disque.img" | grep -q gpt && ok "installation finie, poste redémarré" || echec "disque sans partitions"
    srv systemctl start barbacane-installation.service
    bb installation.etat --json | grep -q '"complet": true' && ok "téléchargement entier vu par le serveur" || echec "téléchargement"
    bb installation.fermer >/dev/null
fi

echo "== 3. démarrage de la borne installée"
demarrer "$W/bon.esl"
attendre 'jeton|enr.lement|borne' borne 200 && ok "la borne démarre seule de son disque" || echec "la borne ne démarre pas"
for d in $(partx -rgo START "$W/disque.img"); do blkid -p -O $((d * 512)) -s TYPE -o value "$W/disque.img" || true; done | grep -q crypto_LUKS \
    && ok "disque chiffré" || echec "disque en clair"
arreter
echo; [ "$ko" = 0 ] && echo "Installation complète par le réseau : $n contrôles, tous bons" || { echo "Installation complète par le réseau : ÉCHEC"; exit 1; }
