#!/bin/bash
# shellcheck disable=SC2015,SC2054 # « test && ok || echec » : ok ne peut pas échouer ; virgules = options QEMU
# Banc v2.5.1 : mise à jour signée d'une borne EN LIGNE 2.5.0 (disque chiffré, TPM logiciel swtpm)
# vers la 2.5.1 (noyau usbsas 0.3.5), dans QEMU, face à la passerelle et au service des clés
# d'essai de la 2.5.1 :
#   A. borne 2.5.0 installée (ISO 2.5.0 personnalisée), déverrouillée par le TPM, enrôlée, clé de
#      secours déposée ; le banc ouvre le disque avec cette clé pour poser un diagnostic (ESSAI) ;
#   B. mise à jour signée 2.5.1 (.bcu) déposée et diffusée par le serveur, appliquée par
#      l'administration de la borne ; après redémarrage (TPM seul) : version 2.5.1, toujours
#      enrôlée et connectée, binaire /usr/libexec/usbsas (ex-usbsas-usbsas), service
#      usbsas-server actif avec la configuration locale complétée (max_disk_images = 0, aucune
#      option refusée), surcharge mémoire Barbacane appliquée, disque toujours chiffré.
# Usage : migration-v251.sh ISO_250 BCU DOSSIER PKI CIBLE CLE_MAJ.pub
#   ISO_250 : ISO en ligne 2.5.0 (même PKI) ; BCU : mise à jour 2.5.1 signée par la clé de TEST ;
#   CIBLE : binaires 2.5.1 (passerelle, registre, cles) ; PLANCHER=plancher.json (+ .minisig)
#   signé par la même clé (barbacane-plancher-prepare).
set -euo pipefail
[ $# -eq 6 ] || { echo "usage : $0 ISO_250 BCU DOSSIER PKI CIBLE CLE_MAJ.pub" >&2; exit 2; }
I250=$(realpath "$1") BCU=$(realpath "$2") W=$(realpath -m "$3") PKI=$(realpath "$4") CIBLE=$(realpath "$5") PUB=$(realpath "$6")
ICI="$(cd "$(dirname "$0")/../.." && pwd)"
P=$CIBLE/barbacane-passerelle R=$CIBLE/barbacane-registre C=$CIBLE/barbacane-cles
OUTIL=$ICI/serveur/iso-bornes/barbacane-iso-borne
PE=43118 PS=43117 PIN=24682468
for p in $PE $PS; do ! ss -Htln "sport = :$p" | grep -q . || { echo "port $p déjà utilisé" >&2; exit 1; }; done
mkdir -p "$W"
n=0 ko=0
ok() { n=$((n + 1)); echo "OK : $*"; }
echec() { ko=1; echo "ÉCHEC : $*" >&2; }
modprobe nbd max_part=16
NBD=''
for i in 9 8 7 6 5; do
    if [ "$(cat "/sys/block/nbd$i/size" 2>/dev/null || echo 1)" = 0 ]; then NBD=/dev/nbd$i; break; fi
done
[ -n "$NBD" ] || { echo "aucun nbd libre" >&2; exit 1; }
PIDS=()
# shellcheck disable=SC2317,SC2329  # appelée par trap
fin() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    umount "$W/rw" 2>/dev/null || true
    vgchange -an barbacane >/dev/null 2>&1 || true
    cryptsetup close banc-migr 2>/dev/null || true
    qemu-nbd -d "$NBD" >/dev/null 2>&1 || true
}
trap fin EXIT

echo "== serveur d'essai 2.5.1 (service des clés « fichiers », passerelle, dépôt des mises à jour)"
rm -rf "$W/cles" "$W/registre"; mkdir -p "$W/cles"
cat > "$W/cles.conf" <<CF
mode = test
moteur = fichiers
magasin = $W/cles/magasin
etat = $W/cles/etat
travail = $W/cles/run
sockets = $W/cles/sockets
uid_services = 0
uid_racine = 0
ca_bornes = $PKI/ca-bornes/cert.pem
CF
"$C" importer "$W/cles.conf" serveur "$PKI/serveur/cle.pem" --garder >/dev/null
"$C" importer "$W/cles.conf" ca-bornes "$PKI/ca-bornes/cle.pem" --garder >/dev/null
"$C" initialiser "$W/cles.conf" >/dev/null
"$C" servir "$W/cles.conf" 2> "$W/cles.log" & PIDS+=($!)
for _ in $(seq 50); do grep -qs prêt "$W/cles.log" && break; sleep 0.2; done
cp "$PKI/ca-bornes/crl.pem" "$W/crl-bornes.pem"
for r in passerelle console; do
    cat > "$W/$r.conf" <<CF
adresse = 127.0.0.1
port = $PS
port_enrolement = $PE
chaine_serveur = $PKI/serveur/chaine.pem
mode = test
ca_bornes = $PKI/ca-bornes/cert.pem
crl_bornes = $W/crl-bornes.pem
registre = $W/registre
cles = $W/cles/sockets/$r/socket
CF
done
"$P" "$W/passerelle.conf" > "$W/passerelle.log" 2>&1 & PIDS+=($!)
sleep 2
kill -0 "${PIDS[-1]}" 2>/dev/null || { echo "passerelle de test arrêtée : $(tail -n 3 "$W/passerelle.log")" >&2; exit 1; }
install -d -m 700 "$W/registre/maj"
install -m 444 "$PUB" "$W/registre/maj/cle-bornes.pub"

OVMF=/usr/share/ovmf/OVMF.fd
commun=(-enable-kvm -cpu host -m 4096 -smp 2 -bios "$OVMF" -vga std -display none
    -drive "file=$W/disque.qcow2,if=none,id=disque" -device "virtio-blk-pci,drive=disque,bootindex=1"
    -device qemu-xhci)
tpm() {
    rm -f "$W/swtpm.sock"; mkdir -p "$1"
    swtpm socket --tpm2 --tpmstate "dir=$1" --ctrl "type=unixio,path=$W/swtpm.sock" --terminate --log "file=$W/swtpm.log" &
    for _ in $(seq 50); do [ -S "$W/swtpm.sock" ] && return 0; sleep 0.1; done
    echo "swtpm n'a pas démarré" >&2; exit 1
}
AVEC_TPM=(-chardev "socket,id=chrtpm,path=$W/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0)
lisible() { tr -d '\r' < "$1" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'; }
demarrer() { # JOURNAL [options QEMU]
    local j=$1; shift
    qemu-system-x86_64 "${commun[@]}" "$@" -nic user,model=virtio-net-pci -serial "file:$j" \
        -monitor "unix:$W/mon.sock,server,nowait" &
    VM=$!; PIDS+=("$VM")
}
eteindre() {
    echo system_powerdown | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null 2>&1 || true
    for _ in $(seq 90); do kill -0 "$VM" 2>/dev/null || return 0; sleep 2; done
    kill "$VM" 2>/dev/null || true
}
ouvrir_secours() { # FICHE → clé de secours (sortie standard), par la socket « console » du service
    python3 - "$1" "$C" "$W/cles/sockets/console/socket" <<'PY'
import json, subprocess, sys
d = json.load(open(sys.argv[1]))["depot"]
req = json.dumps({"op": "ouvrir-secours", "luks_uuid": d["luks_uuid"], "cle": d["cle"]})
r = json.loads(subprocess.run([sys.argv[2], "appel", sys.argv[3], req], capture_output=True, text=True).stdout)
print(r.get("texte", ""))
PY
}
monter() { # [ro] : disque ouvert par la clé de secours, racine montée sur $W/rw
    if [ "${1:-}" = ro ]; then qemu-nbd -r -c "$NBD" "$W/disque.qcow2"; else qemu-nbd -c "$NBD" "$W/disque.qcow2"; fi
    sleep 2
    LUKS=$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "crypto_LUKS" { print $1; exit }')
    if [ "${1:-}" = ro ]; then
        printf '%s' "$CLE" | cryptsetup open --readonly --key-file - "$LUKS" banc-migr
    else
        printf '%s' "$CLE" | cryptsetup open --key-file - "$LUKS" banc-migr
    fi
    vgchange -ay barbacane >/dev/null
    mkdir -p "$W/rw"
    if [ "${1:-}" = ro ]; then mount -o ro,noload /dev/barbacane/racine "$W/rw"; else mount /dev/barbacane/racine "$W/rw"; fi
}
demonter() { umount "$W/rw"; vgchange -an barbacane >/dev/null; cryptsetup close banc-migr; qemu-nbd -d "$NBD" >/dev/null; sleep 1; }

echo "== A. borne 2.5.0 installée (disque chiffré, TPM), enrôlée, clé de secours déposée"
rm -f "$W/perso.iso" "$W/banc.iso" "$W/grub.cfg" "$W/mon-install.sock"
"$R" "$W/console.conf" jeton site-migr | grep -E '^[0-9]+-[A-Z2-7]{26}$' | "$OUTIL" personnaliser "$I250" "$W/perso.iso" site-migr >/dev/null
# ESSAI : console série pour l'installateur et le système installé (comme qemu-chiffrement.sh).
xorriso -osirrox on -indev "$W/perso.iso" -extract /boot/grub/grub.cfg "$W/grub.cfg" >/dev/null 2>&1
chmod u+w "$W/grub.cfg"
sed -i -e 's/locale=fr_FR.UTF-8/locale=en_US.UTF-8/' -e 's/ --- quiet/ console=ttyS0,115200 --- console=ttyS0,115200/' -e 's/^set timeout=.*/set timeout=1/' "$W/grub.cfg"
xorriso -report_about SORRY -indev "$W/perso.iso" -outdev "$W/banc.iso" -map "$W/grub.cfg" /boot/grub/grub.cfg \
    -boot_image any replay >/dev/null 2>&1
shred -u "$W/perso.iso"
rm -rf "$W/tpm"; tpm "$W/tpm"
qemu-img create -q -f qcow2 "$W/disque.qcow2" 16G
timeout 40m qemu-system-x86_64 "${commun[@]}" "${AVEC_TPM[@]}" -nic none -no-reboot -serial "file:$W/installation-250.log" \
    -drive "if=none,id=cle,format=raw,readonly=on,file=$W/banc.iso" -device "usb-storage,drive=cle,bootindex=2" \
    -monitor "unix:$W/mon-install.sock,server,nowait" &
q=$!
while kill -0 "$q" 2>/dev/null; do
    sleep 20
    if lisible "$W/installation-250.log" | grep -q 'Requesting system reboot'; then
        sleep 10; echo quit | socat - "UNIX-CONNECT:$W/mon-install.sock" >/dev/null 2>&1 || true; sleep 5
    fi
    if lisible "$W/installation-250.log" | grep -q '\[!!\]'; then
        sleep 5; echo quit | socat - "UNIX-CONNECT:$W/mon-install.sock" >/dev/null 2>&1 || true; break
    fi
done
wait "$q" 2>/dev/null || true
shred -u "$W/banc.iso"
lisible "$W/installation-250.log" | grep -q 'Requesting system reboot' || { echec "installation 2.5.0"; exit 1; }
tpm "$W/tpm"
demarrer "$W/demarrage-250.log" "${AVEC_TPM[@]}"
ID=''
for _ in $(seq 60); do
    "$R" "$W/console.conf" demandes > "$W/demandes.txt" 2>/dev/null || true
    ID=$(awk '/^demande /{print $2; exit}' "$W/demandes.txt")
    [ -z "$ID" ] || break
    sleep 10
done
[ -n "$ID" ] || { echec "aucune demande d'enrôlement en 10 min"; exit 1; }
"$R" "$W/console.conf" valider "$ID" "$(sed -n 's/^  empreinte  //p' "$W/demandes.txt" | tr -d ' ')" borne-migr > "$W/validation.txt"
UUID=$(grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' "$W/validation.txt" | head -1)
FICHE=$W/registre/secours/$UUID.json
for _ in $(seq 60); do grep -qs '"disque_chiffre": true' "$FICHE" && break; sleep 10; done
eteindre
grep -qs '"disque_chiffre": true' "$FICHE" && ok "borne 2.5.0 enrôlée ($UUID), disque chiffré, clé de secours déposée" \
    || { echec "borne 2.5.0 : pas de clé de secours"; exit 1; }
CLE=$(ouvrir_secours "$FICHE")
[ -n "$CLE" ] || { echec "clé de secours illisible"; exit 1; }
# Diagnostic (ESSAI SEULEMENT) : PIN posé, mise à jour appliquée par l'administration (comme la page
# Serveur → Vérifier et appliquer), puis contrôles de la 2.5.1 au démarrage suivant.
monter
cat > "$W/rw/usr/local/sbin/diag-migration.sh" <<FIN
#!/bin/bash
exec >> /var/log/diag-migration.txt 2>&1
echo "== démarrage \$(date -u +%T) version \$(dpkg-query -W -f='\${Version}' barbacane)"
[ -f /var/lib/barbacane/admin/pin ] || echo $PIN | barbacane-admind --set-pin
appel() { perl -MIO::Socket::UNIX -e '\$s = IO::Socket::UNIX->new(Peer => "/run/barbacane/admin.sock") or die "socket : \$!"; print \$s \$ARGV[0], "\\n"; print scalar <\$s>' "\$1"; }
if dpkg --compare-versions "\$(dpkg-query -W -f='\${Version}' barbacane)" lt 2.5.1; then
    echo "AVANT usbsas-server \$(dpkg-query -W -f='\${Version}' usbsas-server) usbsas-hid \$(dpkg-query -W -f='\${Version}' usbsas-hid)"
    for _ in \$(seq 120); do grep -q '"prete": true' /run/barbacane-agent/etat.json 2>/dev/null && break; sleep 10; done
    echo "MAJ_PRETE \$(grep -c '"prete": true' /run/barbacane-agent/etat.json)"
    tok=\$(appel '{"op":"login","pin":"$PIN"}' | sed -n 's/.*"token":"\\([0-9a-f]*\\)".*/\\1/p')
    appel "{\"op\":\"serveur_appliquer_maj\",\"token\":\"\$tok\"}" | cut -c1-400
    sleep 5; systemctl reboot
else
    sleep 30
    echo "APRES usbsas-server \$(dpkg-query -W -f='\${Version}' usbsas-server) usbsas-hid \$(dpkg-query -W -f='\${Version}' usbsas-hid)"
    echo "BINAIRE usbsas=\$(test -x /usr/libexec/usbsas && echo oui || echo non) usbsas-usbsas=\$(test -e /usr/libexec/usbsas-usbsas && echo present || echo absent)"
    echo "SERVICE \$(systemctl is-active usbsas-server) redemarrages=\$(systemctl show -p NRestarts --value usbsas-server)"
    echo "MEMOIRE \$(systemctl show -p MemoryHigh -p MemoryMax usbsas-server | tr '\\n' ' ')"
    echo "DURCI \$(systemctl show -p DevicePolicy -p MemoryDenyWriteExecute usbsas-server | tr '\\n' ' ')"
    echo "CONFIG \$(grep -E '^max_disk_images' /etc/usbsas/config.toml)"
    echo "REFUS \$(journalctl -b -u usbsas-server --no-pager | grep -ciE 'unknown (field|variant)|invalid conf')"
    echo "DISQUE \$(/usr/lib/barbacane/barbacane-disque etat 2>/dev/null | tr '\\n' ' ')"
    echo "AGENT \$(grep -o '"mode": "[a-z_]*"' /run/barbacane-agent/etat.json)"
    journalctl -b -u usbsas-server --no-pager | tail -n 5
    systemctl poweroff
fi
FIN
chmod 755 "$W/rw/usr/local/sbin/diag-migration.sh"
printf '[Unit]\nAfter=multi-user.target barbacane-admind.service barbacane-agent.service usbsas-server.service\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/diag-migration.sh\n[Install]\nWantedBy=multi-user.target\n' \
    > "$W/rw/etc/systemd/system/diag-migration.service"
ln -sf ../diag-migration.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-migration.service"
demonter

echo "== B. mise à jour signée 2.5.1 diffusée par le serveur et appliquée"
"$R" "$W/console.conf" maj-plancher "${PLANCHER:?PLANCHER=plancher.json signé exigé}" > "$W/plancher.txt"
"$R" "$W/console.conf" maj-deposer "$BCU" > "$W/depot-maj.txt"
V=$(sed -n 's/^Paquet \([0-9]*\) accepté.*/\1/p' "$W/depot-maj.txt")
[ -n "$V" ] && ok "mise à jour $V acceptée par le serveur (signature des bornes vérifiée)" || echec "dépôt de la mise à jour : $(cat "$W/depot-maj.txt")"
"$R" "$W/console.conf" maj-diffuser "$V" >/dev/null
tpm "$W/tpm"
demarrer "$W/demarrage-maj.log" "${AVEC_TPM[@]}"
# La borne télécharge, applique, redémarre (TPM seul), se contrôle puis s'éteint.
for _ in $(seq 240); do kill -0 "$VM" 2>/dev/null || break; sleep 5; done
eteindre
"$R" "$W/console.conf" maj-etat > "$W/maj-etat.txt" 2>&1 || true
lisible "$W/demarrage-maj.log" | grep -qiE 'please enter (passphrase|recovery)|clé de secours du disque' \
    && echec "phrase ou clé de secours demandée après la mise à jour" || ok "redémarrages après la mise à jour par le TPM seul (aucune saisie)"
monter ro
cp "$W/rw/var/log/diag-migration.txt" "$W/diag-migration.txt" || true
demonter
sed 's/^/  │ /' "$W/diag-migration.txt"
D=$W/diag-migration.txt
grep -qE '^AVANT usbsas-server 0\.3\.4' "$D" && grep -qE 'version 2\.5\.0' "$D" && ok "état de départ : barbacane 2.5.0, usbsas-server 0.3.4" || echec "état de départ inattendu"
grep -qE '^== démarrage .* version 2\.5\.1' "$D" && ok "version 2.5.1 installée par la mise à jour signée" || echec "version 2.5.1 non installée"
grep -qE '^APRES usbsas-server 2\.5\.1-[0-9]+ usbsas-hid 0\.5\.1-[0-9]+' "$D" && ok "paquets du noyau : usbsas-server 2.5.1, usbsas-hid 0.5.1" || echec "versions des paquets du noyau"
grep -q '^BINAIRE usbsas=oui usbsas-usbsas=absent' "$D" && ok "binaire renommé : /usr/libexec/usbsas présent, usbsas-usbsas retiré" || echec "binaire usbsas"
grep -q '^SERVICE active redemarrages=0' "$D" && ok "usbsas-server actif, sans redémarrage (configuration acceptée)" || echec "usbsas-server : $(grep '^SERVICE' "$D")"
grep -q '^REFUS 0' "$D" && ok "aucune option refusée par usbsas 0.3.5" || echec "configuration refusée : $(grep '^REFUS' "$D")"
grep -q '^CONFIG max_disk_images = 0' "$D" && ok "max_disk_images = 0 ajouté par le postinst à la configuration locale" || echec "max_disk_images absent"
grep -q 'MemoryHigh=7516192768 MemoryMax=8589934592' "$D" && ok "surcharge Barbacane : MemoryHigh 7 Gio, MemoryMax 8 Gio" || echec "mémoire : $(grep '^MEMOIRE' "$D")"
grep -q 'DevicePolicy=closed MemoryDenyWriteExecute=yes' "$D" && ok "service amont durci conservé (DevicePolicy=closed, MemoryDenyWriteExecute)" || echec "durcissement : $(grep '^DURCI' "$D")"
grep -q '"mode": "connectee"' "$D" && ok "borne toujours enrôlée et connectée après la mise à jour" || echec "borne déconnectée après la mise à jour"
grep -q '^DISQUE {"chiffre":true,"tpm":true,"secours":true' "$D" && ok "disque toujours chiffré, ouvert par le TPM, clé de secours présente" || echec "état du disque : $(grep '^DISQUE' "$D")"
echo "MIGRATION FIN $ko ($n OK)"
exit "$ko"
