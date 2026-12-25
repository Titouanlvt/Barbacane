#!/bin/bash
# shellcheck disable=SC2015,SC2054 # « test && ok || echec » : ok ne peut pas échouer ; virgules = options QEMU
# Banc 2.12.0 : borne HORS LIGNE dans QEMU, avec un TPM 2.0 LOGICIEL (swtpm). Vérifie :
#   0. (SANS_TPM=1) poste sans TPM : installation menée à son terme, disque en clair comme en v1,
#      initramfs-tools gardé, état « non chiffré » publié ;
#   1. poste avec TPM : disque chiffré sans aucune question, démarrage par le TPM seul ;
#   2. clé de secours créée par l'administration (PIN) : absente du journal et du disque, la
#      précédente effacée ; PCR 7 modifié : le TPM refuse, aucune clé ne peut être créée ;
#   3. AUTRE TPM (carte mère remplacée) : clé demandée au démarrage, saisie, disque scellé de
#      nouveau depuis l'administration, démarrage suivant par le TPM seul, clé toujours valable.
# Usage : qemu-hors-ligne-chiffre.sh barbacane.iso DOSSIER   (REPRISE=1 : reprend le disque déjà installé dans DOSSIER)
#   qemu, ovmf, swtpm, cryptsetup, socat, xorriso, util-linux. Sans KVM : émulation (plusieurs heures).
#   Le disque est lu par décalage, sans périphérique loop ni device-mapper : marche aussi en conteneur.
set -euo pipefail
ISO="$(realpath "$1")" W="$(realpath -m "$2")"
mkdir -p "$W"
n=0 ko=0 VM=''
ok() { n=$((n + 1)); echo "OK : $*"; }
echec() { ko=1; echo "ÉCHEC : $*" >&2; }
luks() { # début (secteurs) de la partition LUKS du disque, rien s'il est en clair
    local d
    for d in $(partx -rgo START "$W/disque.img"); do
        [ "$(blkid -p -O $((d * 512)) -s TYPE -o value "$W/disque.img" || true)" != crypto_LUKS ] || echo "$d"
    done
}
trap '[ -z "$VM" ] || kill "$VM" 2>/dev/null || true' EXIT
lisible() { tr -d '\r' < "$1" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'; }
ACCEL=(-accel tcg,thread=multi -cpu max) LENT=8
if [ -e /dev/kvm ]; then ACCEL=(-accel kvm -cpu host) LENT=1; fi
commun=("${ACCEL[@]}" -m 4096 -smp 2 -bios /usr/share/ovmf/OVMF.fd -vga std -display none -nic none
    -drive "file=$W/disque.img,format=raw,if=none,id=disque" -device "virtio-blk-pci,drive=disque,bootindex=1"
    -device qemu-xhci -device usb-kbd -machine q35,i8042=off)
tpm() { # ÉTAT : swtpm pour UNE exécution de QEMU
    rm -f "$W/swtpm.sock"; mkdir -p "$1"
    swtpm socket --tpm2 --tpmstate "dir=$1" --ctrl "type=unixio,path=$W/swtpm.sock" --terminate &
    for _ in $(seq 50); do [ -S "$W/swtpm.sock" ] && return 0; sleep 0.1; done
    echo "swtpm n'a pas démarré" >&2; exit 1
}
AVEC_TPM=(-chardev "socket,id=chrtpm,path=$W/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0)

echo "== ISO d'essai : console série et diagnostic posé dans la borne (ESSAI SEULEMENT)"
xorriso -osirrox on -indev "$ISO" -extract /boot/grub/grub.cfg "$W/grub.cfg" \
    -extract /barbacane/configurer.sh "$W/configurer.sh" >/dev/null 2>&1
chmod u+w "$W/grub.cfg" "$W/configurer.sh"
sed -i -e 's/locale=fr_FR.UTF-8/locale=en_US.UTF-8/' -e 's/ --- quiet/ console=ttyS0,115200 --- console=tty0 console=ttyS0,115200/' -e 's/^set timeout=.*/set timeout=1/' "$W/grub.cfg"
grep -q -- '--- console=tty0' "$W/grub.cfg" || { echo "menu de l'ISO inattendu" >&2; exit 2; }
cat >> "$W/configurer.sh" <<'CONFIGURER'
cat > /usr/local/sbin/diag.sh <<'FIN'
#!/bin/bash
# Résultats sur la console série ; passage noté dans /var/lib/diag-n.
exec > /dev/ttyS0 2>&1
n=$(( $(cat /var/lib/diag-n 2>/dev/null || echo 0) + 1 )); echo "$n" > /var/lib/diag-n
d() { printf "\nDIAG %s\n" "$*"; }   # getty a pu laisser « login: » sans fin de ligne
d "DEMARRAGE $n"
for _ in $(seq 300); do [ -s /run/barbacane/disque.json ] && [ -S /run/barbacane/admin.sock ] && break; sleep 2; done
d "ETAT $(cat /run/barbacane/disque.json)"
d "CLAVIER $([ -e /sys/module/hid ] && echo pilote || echo aucun)"
d "PAQUETS $(dpkg-query -W -f='${db:Status-Abbrev}${Package}\n' dracut initramfs-tools 2>/dev/null | awk '/^ii/ {printf "%s ", $2}')"
dev=$(lsblk -slnpo NAME,FSTYPE "$(findmnt -no SOURCE /)" | awk '$2 == "crypto_LUKS" { print $1; exit }')
if [ -n "$dev" ]; then
    t() { cryptsetup open --test-passphrase --token-only --token-type systemd-tpm2 "$dev" >/dev/null 2>&1 && echo ouvre || echo refuse; }
    admin() { perl -MIO::Socket::UNIX -e '$s = IO::Socket::UNIX->new(Peer => "/run/barbacane/admin.sock") or die "socket : $!"; print $s "$ARGV[0]\n"; print scalar <$s>' "$1"; }
    jeton=$(admin '{"op":"login","pin":"482916"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    cle() { admin "{\"op\":\"disque_cle_secours\",\"token\":\"$jeton\"}" | sed -n 's/.*"cle":"\([a-z-]*\)".*/\1/p'; }
    d "TPM $(t)"
    if [ "$n" = 1 ]; then
        k1=$(cle); k2=$(cle)
        d "CLE1 $k1"; d "CLE2 $k2"
        printf '%s' "$k1" | cryptsetup open --disable-external-tokens --test-passphrase --key-file - "$dev" && d "CLE1 ouvre" || d "CLE1 refuse"
        printf '%s' "$k2" | cryptsetup open --disable-external-tokens --test-passphrase --key-file - "$dev" && d "CLE2 ouvre" || d "CLE2 refuse"
        d "ETAT_APRES $(cat /run/barbacane/disque.json)"
        d "JOURNAL $(journalctl --no-pager | grep -cF -e "${k2:-vide}" -e "${k1:-vide}")"
        d "FICHIERS $(grep -rlF --exclude=barbacane-travail.img -e "${k2:-vide}" -e "${k1:-vide}" /etc /var /run/barbacane /root 2>/dev/null | wc -l)"
        tpm2_pcrextend "7:sha256=$(head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n')" && d "PCR7 modifié"
        d "TPM_PCR7 $(t)"; d "CLE_PCR7 $(cle)"
    fi
    k=$(cat /sys/class/dmi/id/product_serial) # clé notée par l'opérateur, donnée par le banc (SMBIOS)
    if [ "${#k}" = 71 ]; then
        d "RESCELLER $(admin "{\"op\":\"disque_resceller\",\"token\":\"$jeton\",\"cle\":\"$k\"}")"
        d "TPM_RESCELLE $(t)"
        printf '%s' "$k" | cryptsetup open --disable-external-tokens --test-passphrase --key-file - "$dev" && d "CLE_RESCELLE ouvre"
    fi
fi
d FIN
systemctl poweroff
FIN
chmod 755 /usr/local/sbin/diag.sh
printf '[Unit]\nAfter=multi-user.target\n[Service]\nType=oneshot\nTimeoutStartSec=infinity\nExecStart=/usr/local/sbin/diag.sh\n[Install]\nWantedBy=multi-user.target\n' \
    > /etc/systemd/system/diag.service
systemctl enable diag.service
echo 482916 | barbacane-admind --set-pin
CONFIGURER
rm -f "$W/banc.iso"
xorriso -report_about SORRY -indev "$ISO" -outdev "$W/banc.iso" -map "$W/grub.cfg" /boot/grub/grub.cfg \
    -map "$W/configurer.sh" /barbacane/configurer.sh -boot_image any replay >/dev/null 2>&1

installer() { # JOURNAL [options QEMU…]
    local j=$1; shift
    rm -f "$W/disque.img"; truncate -s 16G "$W/disque.img"
    timeout $((40 * LENT))m qemu-system-x86_64 "${commun[@]}" "$@" -no-reboot -serial "file:$j" \
        -drive "if=none,id=cle,format=raw,readonly=on,file=$W/banc.iso" -device "usb-storage,drive=cle,bootindex=2" \
        -monitor "unix:$W/mon.sock,server,nowait" &
    VM=$!
    while kill -0 "$VM" 2>/dev/null; do
        sleep 20
        if lisible "$j" | grep -q 'Requesting system reboot'; then
            sleep $((10 * LENT)); echo quit | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null 2>&1 || true; sleep 5
        elif lisible "$j" | grep -q '\[!!\]'; then
            kill "$VM"; break
        fi
    done
    wait "$VM" 2>/dev/null || true
    VM=''
    lisible "$j" | grep -q 'Requesting system reboot' || { echec "installation interrompue ($j)"; lisible "$j" | tail -c 2000; exit 1; }
}
taper() { # CLÉ : au clavier USB AZERTY (« - » y est la touche que l'initramfs, en QWERTY, lit « 6 »)
    sleep $((3 * LENT))
    { fold -w1 <<< "${1//-/6}" | sed -n 's/^..*$/sendkey &/p'; echo 'sendkey ret'; } \
        | while read -r t; do echo "$t"; sleep 0.3; done | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null || true
}
demandee() { lisible "$1" | grep -qiaE 'please enter (passphrase|recovery)|clé de secours du disque'; }
demarrer() { # JOURNAL CLÉ [options] : si la clé est demandée, tape CLÉ avec une faute puis sans, attend l'arrêt par le diagnostic
    local j=$1 cle=$2 faute; shift 2
    faute=${cle%?}; [ -z "$cle" ] || case "$cle" in *c) faute+=b ;; *) faute+=c ;; esac
    rm -f "$W/serie.sock" "$j"
    qemu-system-x86_64 "${commun[@]}" "$@" -monitor "unix:$W/mon.sock,server,nowait" \
        -chardev "socket,id=s0,path=$W/serie.sock,server=on,wait=off,logfile=$j" -serial chardev:s0 &
    VM=$!
    for _ in $(seq $((300 * LENT))); do
        kill -0 "$VM" 2>/dev/null || break
        if [ -n "$faute" ] && demandee "$j"; then
            taper "$faute"; faute=''
        elif [ -z "$faute" ] && [ -n "$cle" ] && lisible "$j" | grep -q 'clé de secours refusée'; then
            taper "$cle"; cle=''
        fi
        sleep 3
    done
    kill "$VM" 2>/dev/null || true; wait "$VM" 2>/dev/null || true; VM=''
    lisible "$j" | grep -a '^DIAG ' | sed 's/^/  │ /' || true
}
vu() { lisible "$1" | grep -qaE "^DIAG $2"; }

if [ "${SANS_TPM:-0}" = 1 ]; then
    echo "== 0. poste sans TPM : disque en clair, comme en v1"
    installer "$W/installation-sans-tpm.log"
    [ -n "$(luks)" ] && echec "disque chiffré sans TPM" || ok "sans TPM : installation finie, disque en clair"
    demarrer "$W/demarrage-sans-tpm.log" ''
    vu "$W/demarrage-sans-tpm.log" 'ETAT .*"chiffre":false' && ok "état publié : non chiffré" || echec "état du disque sans TPM"
    vu "$W/demarrage-sans-tpm.log" 'PAQUETS initramfs-tools $' && ok "initramfs-tools gardé, dracut absent" || echec "initramfs de la v1 remplacé"
    echo "SANS TPM FIN $ko ($n OK)"
    exit "$ko"
fi

echo "== 1. poste avec TPM 2.0 : installation sans question"
rm -rf "$W/tpm-autre"
if [ "${REPRISE:-0}" = 1 ]; then
    rm -rf "$W/tpm"; cp -a "$W/tpm-installe" "$W/tpm"; cp --sparse=always "$W/disque-installe.img" "$W/disque.img"
else
    rm -rf "$W/tpm"; tpm "$W/tpm"
    installer "$W/installation.log" "${AVEC_TPM[@]}"
    rm -rf "$W/tpm-installe"; cp -a "$W/tpm" "$W/tpm-installe"; cp --sparse=always "$W/disque.img" "$W/disque-installe.img"
fi
LUKS=$(luks)
[ -n "$LUKS" ] || { echec "disque NON chiffré malgré le TPM"; exit 1; }
dd if="$W/disque.img" of="$W/entete.img" bs=512 skip="$LUKS" count=32768 status=none
cryptsetup luksDump "$W/entete.img" > "$W/luksdump.txt"
grep -q 'aes-xts-plain64' "$W/luksdump.txt" && grep -qE 'Cipher key:[[:space:]]*512 bits' "$W/luksdump.txt" && ok "LUKS2, AES-XTS 512 bits" || echec "en-tête LUKS inattendu"
[ "$(grep -cE '^  [0-9]+: luks2' "$W/luksdump.txt")" = 1 ] && grep -q systemd-tpm2 "$W/luksdump.txt" \
    && ok "un seul emplacement (TPM) : phrase d'installation effacée" || echec "emplacements de clé inattendus"

echo "== 2. démarrage par le TPM, clé de secours"
j="$W/demarrage-1.log"
tpm "$W/tpm"; demarrer "$j" '' "${AVEC_TPM[@]}"
demandee "$j" && echec "clé demandée au démarrage" || ok "aucune saisie au démarrage"
vu "$j" 'ETAT .*"chiffre":true,"tpm":true,"secours":false' && ok "état : chiffré, clé de secours à créer" || echec "état initial"
CLE=$(lisible "$j" | sed -n 's/^DIAG CLE2 \([a-z-]\{71\}\)$/\1/p' | head -1)
[ -n "$CLE" ] || { echec "aucune clé de secours remise par l'administration"; exit 1; }
vu "$j" 'CLE2 ouvre' && vu "$j" 'CLE1 refuse' && ok "la clé de secours ouvre le disque, la précédente est effacée" || echec "clés de secours"
vu "$j" 'ETAT_APRES .*"secours":true' && ok "état : clé de secours créée" || echec "état après création"
vu "$j" 'JOURNAL 0$' && vu "$j" 'FICHIERS 0$' && ok "clé absente du journal et des fichiers de la borne" || echec "clé de secours écrite sur la borne"
vu "$j" 'TPM_PCR7 refuse' && vu "$j" 'CLE_PCR7 $' && ok "PCR 7 modifié : le TPM refuse, aucune clé créée" || echec "PCR 7 modifié"

echo "== 3. autre TPM : clé de secours, puis nouveau scellement"
j="$W/demarrage-2.log"
tpm "$W/tpm-autre"; demarrer "$j" "$CLE" "${AVEC_TPM[@]}" -smbios "type=1,serial=$CLE"
demandee "$j" && vu "$j" 'DEMARRAGE 2' && ok "autre TPM : clé demandée, saisie, borne démarrée" || echec "démarrage par la clé de secours"
vu "$j" 'CLAVIER aucun' && ok "pilotes du clavier retirés avant le démarrage du système" || echec "pilote clavier resté chargé"
vu "$j" 'ETAT .*"tpm":false' && ok "état : à sceller de nouveau" || echec "état après récupération"
vu "$j" 'TPM_RESCELLE ouvre' && vu "$j" 'CLE_RESCELLE ouvre' && ok "disque scellé au nouveau TPM, clé du coffre toujours valable" || echec "rescellement"
j="$W/demarrage-3.log"
tpm "$W/tpm-autre"; demarrer "$j" '' "${AVEC_TPM[@]}"
! demandee "$j" && vu "$j" 'TPM ouvre' && ok "démarrage suivant par le TPM seul" || echec "démarrage après rescellement"
echo "BORNE HORS LIGNE CHIFFRÉE FIN $ko ($n OK)"
exit "$ko"
