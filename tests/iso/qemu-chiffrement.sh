#!/bin/bash
# shellcheck disable=SC2015,SC2054 # « test && ok || echec » : ok ne peut pas échouer ; virgules = options QEMU
# Banc v2.5.0 : borne EN LIGNE au disque chiffré, dans QEMU, avec un TPM 2.0 LOGICIEL (swtpm,
# marqué comme tel dans les preuves, D9), face à une passerelle de TEST et au service des clés
# d'essai (moteur « fichiers ») lancés sur la machine du banc. Vérifie :
#   0. (SANS_TPM=1) installation SANS TPM : refusée (message affiché), disque jamais installé ;
#   1. installation sans carte réseau (ISO personnalisée : jeton embarqué, aucune saisie), disque
#      LUKS2 AES-XTS 512 bits, jeton TPM2 lié au PCR 7, phrase d'installation effacée ;
#   2. premier démarrage déverrouillé par le TPM seul (aucune demande de phrase), enrôlement,
#      clé de secours créée par la borne, chiffrée pour le serveur, déposée (jamais en clair) ;
#   3. clé de secours obtenue du serveur (socket « console » du service des clés) : ouvre le
#      disque ; aucune copie en clair de la clé sur le disque ;
#   3 bis. scénario de la borne en ligne (scenario-en-ligne.sh : sorties réseau, passage, PIN) ;
#   4. dans la borne : le TPM ouvre le disque, REFUSE après modification du PCR 7 ; espace de
#      travail : un fichier « sain » de session est illisible sur le disque et disparaît à la fin
#      de session ; swap chiffrée par une clé éphémère ;
#   5. démarrage avec un AUTRE TPM (carte mère remplacée) : disque non déverrouillé, clé de
#      secours demandée sur la console, saisie → la borne démarre ; puis rescellement au TPM
#      (barbacane-disque resceller) → démarrage suivant par le TPM seul, nouvelle clé de secours
#      déposée et l'ancienne n'ouvre plus le disque.
# Usage : qemu-chiffrement.sh ISO_EN_LIGNE DOSSIER PKI CIBLE
#   ISO_EN_LIGNE : build-iso.sh --profil en-ligne --serveur 10.0.2.2 --port-enrolement 43118
#                  --port-service 43117 --ca-serveur PKI/ca-serveur/cert.pem
#   CIBLE : dossier des binaires (barbacane-passerelle, barbacane-registre, barbacane-cles).
#   PINS_ESSAI=exemple pins-essai ; PORT_ENROLEMENT, PORT_SERVICE : ports de l'ISO.
#   Root, KVM, qemu, ovmf, qemu-utils, swtpm, cryptsetup, lvm2, socat, xorriso, python3.
set -euo pipefail
[ $# -eq 4 ] || { echo "usage : $0 ISO DOSSIER PKI CIBLE" >&2; exit 2; }
ISO="$(realpath "$1")" W="$(realpath -m "$2")" PKI="$(realpath "$3")" CIBLE="$(realpath "$4")"
ICI="$(cd "$(dirname "$0")/../.." && pwd)"
P=$CIBLE/barbacane-passerelle R=$CIBLE/barbacane-registre C=$CIBLE/barbacane-cles
OUTIL=$ICI/serveur/iso-bornes/barbacane-iso-borne
PE=${PORT_ENROLEMENT:-43118} PS=${PORT_SERVICE:-43117}
for o in qemu-system-x86_64 qemu-img qemu-nbd swtpm cryptsetup vgchange socat xorriso python3; do
    command -v "$o" >/dev/null || { echo "prérequis absent : $o" >&2; exit 2; }
done
for p in $PE $PS; do ! ss -Htln "sport = :$p" | grep -q . || { echo "port $p déjà utilisé" >&2; exit 1; }; done
mkdir -p "$W"
n=0 ko=0
ok() { n=$((n + 1)); echo "OK : $*"; }
echec() { ko=1; echo "ÉCHEC : $*" >&2; }
[ -x "${PINS_ESSAI:-}" ] || { echo "PINS_ESSAI : exemple pins-essai attendu" >&2; exit 2; }
# shellcheck source=tests/iso/scenario-en-ligne.sh
. "$ICI/tests/iso/scenario-en-ligne.sh"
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
    cryptsetup close banc-borne 2>/dev/null || true
    qemu-nbd -d "$NBD" >/dev/null 2>&1 || true
}
trap fin EXIT

echo "== service des clés d'essai (moteur « fichiers », mode test) et passerelle de test"
rm -rf "$W/cles" "$W/registre"
mkdir -p "$W/cles"
cat > "$W/cles.conf" <<C
mode = test
moteur = fichiers
magasin = $W/cles/magasin
etat = $W/cles/etat
travail = $W/cles/run
sockets = $W/cles/sockets
uid_services = 0
uid_racine = 0
ca_bornes = $PKI/ca-bornes/cert.pem
C
"$C" importer "$W/cles.conf" serveur "$PKI/serveur/cle.pem" --garder >/dev/null
"$C" importer "$W/cles.conf" ca-bornes "$PKI/ca-bornes/cle.pem" --garder >/dev/null
"$C" initialiser "$W/cles.conf" > "$W/cles-init.txt"
"$C" servir "$W/cles.conf" 2> "$W/cles.log" & PIDS+=($!)
for _ in $(seq 50); do grep -qs prêt "$W/cles.log" && break; sleep 0.2; done
ecrire_conf() { # FICHIER SOCKET
    cat > "$1" <<C
adresse = 127.0.0.1
port = $PS
port_enrolement = $PE
chaine_serveur = $PKI/serveur/chaine.pem
mode = test
ca_bornes = $PKI/ca-bornes/cert.pem
crl_bornes = $W/crl-bornes.pem
registre = $W/registre
cles = $W/cles/sockets/$2/socket
C
}
cp "$PKI/ca-bornes/crl.pem" "$W/crl-bornes.pem"
ecrire_conf "$W/passerelle.conf" passerelle
ecrire_conf "$W/console.conf" console
"$P" "$W/passerelle.conf" > "$W/passerelle.log" 2>&1 & PIDS+=($!)
sleep 2
# Écoutes prises par un autre essai entre-temps : arrêt net plutôt que dix minutes d'attente.
kill -0 "${PIDS[-1]}" 2>/dev/null || { echo "passerelle de test arrêtée : $(tail -n 3 "$W/passerelle.log")" >&2; exit 1; }

OVMF=/usr/share/ovmf/OVMF.fd
tpm() { # ÉTAT : swtpm pour UNE exécution de QEMU (s'arrête à la déconnexion)
    rm -f "$W/swtpm.sock"
    mkdir -p "$1"
    swtpm socket --tpm2 --tpmstate "dir=$1" --ctrl "type=unixio,path=$W/swtpm.sock" --terminate \
        --log "file=$W/swtpm.log" &
    for _ in $(seq 50); do [ -S "$W/swtpm.sock" ] && return 0; sleep 0.1; done
    echo "swtpm n'a pas démarré" >&2; exit 1
}
AVEC_TPM=(-chardev "socket,id=chrtpm,path=$W/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0)
commun=(-enable-kvm -cpu host -m 4096 -smp 2 -bios "$OVMF" -vga std -display none
    -drive "file=$W/disque.qcow2,if=none,id=disque" -device "virtio-blk-pci,drive=disque,bootindex=1"
    -device qemu-xhci)
# Console série par une socket (pour saisir la clé de secours), copiée dans un journal.
serie() { # JOURNAL
    rm -f "$W/serie.sock"
    echo -chardev "socket,id=s0,path=$W/serie.sock,server=on,wait=off,logfile=$1" -serial chardev:s0
}
lisible() { tr -d '\r' < "$1" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'; }
eteindre() { # PID
    echo system_powerdown | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null 2>&1 || true
    for _ in $(seq 90); do kill -0 "$1" 2>/dev/null || return 0; sleep 2; done
    kill "$1" 2>/dev/null || true
}

echo "== jeton (registre) et ISO personnalisée (remaster) : aucune saisie sur la borne"
rm -f "$W/perso.iso"
"$R" "$W/console.conf" jeton site-chiffre | grep -E '^[0-9]+-[A-Z2-7]{26}$' | "$OUTIL" personnaliser "$ISO" "$W/perso.iso" site-chiffre >/dev/null
# Démarrage par le micrologiciel sur l'ISO (shim et GRUB de l'ISO), comme sur une vraie borne : le
# PCR 7 mesuré pendant l'installation (scellement) est celui des démarrages suivants (le shim y
# mesure SbatLevel ; un démarrage direct du noyau par QEMU le contourne et le TPM refuserait
# ensuite, comme le banc du serveur l'a montré). ESSAI SEULEMENT : le menu de l'ISO reçoit la
# console série, pour l'installateur ET le système installé (paramètres après « --- »), où la
# demande de clé de secours apparaît.
xorriso -osirrox on -indev "$W/perso.iso" -extract /boot/grub/grub.cfg "$W/grub.cfg" >/dev/null 2>&1
chmod u+w "$W/grub.cfg"
sed -i -e 's/locale=fr_FR.UTF-8/locale=en_US.UTF-8/' -e 's/ --- quiet/ console=ttyS0,115200 --- console=ttyS0,115200/' -e 's/^set timeout=.*/set timeout=1/' "$W/grub.cfg"
grep -q -- '--- console=ttyS0' "$W/grub.cfg" || { echo "menu de l'ISO inattendu" >&2; exit 2; }
rm -f "$W/banc.iso"
xorriso -report_about SORRY -indev "$W/perso.iso" -outdev "$W/banc.iso" -map "$W/grub.cfg" /boot/grub/grub.cfg \
    -boot_image any replay >/dev/null 2>&1
shred -u "$W/perso.iso"
installer() { # JOURNAL [options QEMU…] : installation depuis l'ISO (clé USB), arrêt au redémarrage final
    local j=$1; shift
    qemu-img create -q -f qcow2 "$W/disque.qcow2" 16G
    rm -f "$W/qemu-installation.pid" "$W/mon-install.sock"
    timeout 40m qemu-system-x86_64 "${commun[@]}" "$@" -nic none -no-reboot -serial "file:$j" -pidfile "$W/qemu-installation.pid" \
        -drive "if=none,id=cle,format=raw,readonly=on,file=$W/banc.iso" -device "usb-storage,drive=cle,bootindex=2" \
        -monitor "unix:$W/mon-install.sock,server,nowait" &
    local q=$!
    while kill -0 "$q" 2>/dev/null; do
        sleep 20
        # Avec le TPM émulé, QEMU ne s'arrête pas toujours seul au redémarrage final.
        if lisible "$j" | grep -q 'Requesting system reboot'; then
            sleep 10; echo quit | socat - "UNIX-CONNECT:$W/mon-install.sock" >/dev/null 2>&1 || true; sleep 5
        fi
        # Boîte « [!!] » (erreur) : l'installation attendrait sans fin.
        if lisible "$j" | grep -q '\[!!\]'; then
            sleep 5; [ ! -s "$W/qemu-installation.pid" ] || kill "$(cat "$W/qemu-installation.pid")" 2>/dev/null || true
            wait "$q" 2>/dev/null || true; return 1
        fi
    done
    wait "$q" 2>/dev/null || true
    lisible "$j" | grep -q 'Requesting system reboot'
}

if [ "${SANS_TPM:-0}" = 1 ]; then
    echo "== 0. installation SANS TPM : doit être refusée"
    installer "$W/installation-sans-tpm.log" && echec "installation SANS TPM menée à son terme"
    refus=0
    lisible "$W/installation-sans-tpm.log" | grep -q 'REFUS : aucun TPM 2.0' && refus=1
    [ "$refus" = 1 ] && ok "installation SANS TPM refusée : « $(lisible "$W/installation-sans-tpm.log" | grep -o 'REFUS : aucun TPM 2.0[^.]*' | head -1) »" \
        || echec "installation sans TPM : refus non vu"
fi

echo "== 1. installation (sans carte réseau), TPM logiciel swtpm"
rm -rf "$W/tpm" "$W/tpm-autre"
tpm "$W/tpm"
installer "$W/installation.log" "${AVEC_TPM[@]}" \
    || { echec "installation interrompue"; tail -c 3000 "$W/installation.log"; exit 1; }
lisible "$W/installation.log" | grep -q 'scellé au TPM (PCR 7), phrase d.installation effacée' \
    && ok "installation : disque scellé au TPM (PCR 7), phrase d'installation effacée" \
    || echec "installation : scellement au TPM non vu"
shred -u "$W/banc.iso"

echo "== 2. premier démarrage : TPM seul, enrôlement, clé de secours déposée"
tpm "$W/tpm"
# shellcheck disable=SC2046
qemu-system-x86_64 "${commun[@]}" "${AVEC_TPM[@]}" -nic user,model=virtio-net-pci $(serie "$W/demarrage-1.log") \
    -monitor "unix:$W/mon.sock,server,nowait" &
VM=$!; PIDS+=("$VM")
ID=''
for _ in $(seq 60); do
    "$R" "$W/console.conf" demandes > "$W/demandes.txt" 2>/dev/null || true
    ID=$(awk '/^demande /{print $2; exit}' "$W/demandes.txt")
    [ -z "$ID" ] || break
    sleep 10
done
UUID=''
if [ -z "$ID" ]; then
    echec "aucune demande d'enrôlement reçue en 10 min"
else
    EMPREINTE=$(sed -n 's/^  empreinte  //p' "$W/demandes.txt" | tr -d ' ')
    "$R" "$W/console.conf" valider "$ID" "$EMPREINTE" borne-chiffree > "$W/validation.txt"
    UUID=$(grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' "$W/validation.txt" | head -1)
    ok "borne enrôlée ($UUID), disque déverrouillé par le TPM (elle a démarré sans saisie)"
fi
FICHE="$W/registre/secours/$UUID.json"
for _ in $(seq 60); do [ -s "$FICHE" ] && break; sleep 10; done
if [ -s "$FICHE" ] && grep -q '"disque_chiffre": true' "$FICHE"; then
    ok "clé de secours déposée, chiffrée pour le serveur ($(python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["depot"]; print("LUKS", d["luks_uuid"], "clé serveur", d["cle"]["cle_serveur"][:16])' "$FICHE"))"
else
    echec "aucune clé de secours déposée en 10 min"
fi
lisible "$W/demarrage-1.log" | grep -qiE 'please enter (passphrase|recovery)|clé de secours du disque' \
    && echec "phrase ou clé de secours demandée au démarrage (le TPM aurait dû ouvrir le disque)" \
    || ok "aucune demande de phrase au démarrage : déverrouillage par le TPM seul"
eteindre "$VM"
grep -q "secours-deposee:$UUID" "$W/registre/audit.jsonl" && ok "dépôt inscrit au journal d'audit du serveur" || echec "dépôt absent de l'audit"

echo "== 3. clé de secours remise par le service des clés (socket « console ») ; disque inspecté"
ouvrir_secours() { # FICHE → clé de secours (sortie standard)
    python3 - "$1" "$C" "$W/cles/sockets/console/socket" <<'PY'
import json, subprocess, sys
d = json.load(open(sys.argv[1]))["depot"]
req = json.dumps({"op": "ouvrir-secours", "luks_uuid": d["luks_uuid"], "cle": d["cle"]})
r = json.loads(subprocess.run([sys.argv[2], "appel", sys.argv[3], req], capture_output=True, text=True).stdout)
print(r.get("texte", ""))
PY
}
CLE=$(ouvrir_secours "$FICHE")
[[ "$CLE" =~ ^[cbdefghijklnrtuv]{8}(-[cbdefghijklnrtuv]{8}){7}$ ]] && ok "clé de secours déchiffrée par le service des clés (format systemd)" || echec "clé de secours illisible"
grep -qF "$CLE" "$FICHE" "$W/registre/audit.jsonl" "$W/passerelle.log" && echec "clé de secours EN CLAIR côté serveur" || ok "aucune copie en clair de la clé de secours dans le registre, l'audit ni le journal de la passerelle"
qemu-nbd -c "$NBD" "$W/disque.qcow2"; sleep 2
LUKS=$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "crypto_LUKS" { print $1; exit }')
cryptsetup luksDump "$LUKS" > "$W/luksdump.txt"
grep -qE '^Version:[[:space:]]*2' "$W/luksdump.txt" && grep -q 'aes-xts-plain64' "$W/luksdump.txt" && grep -qE 'Cipher key:[[:space:]]*512 bits' "$W/luksdump.txt" \
    && ok "LUKS2, aes-xts-plain64, 512 bits" || echec "en-tête LUKS inattendu"
idt=$(awk '/^  [0-9]+: systemd-tpm2/ { sub(":", "", $1); print $1; exit }' "$W/luksdump.txt")
pcr=$( [ -n "$idt" ] && cryptsetup token export --token-id "$idt" "$LUKS" | grep -o '"tpm2-pcrs":\[[0-9,]*\]' || true)
[ "$pcr" = '"tpm2-pcrs":[7]' ] && ok "jeton systemd-tpm2 lié au PCR 7 ($pcr)" || echec "jeton TPM2 : PCR inattendus (${pcr:-aucun})"
grep -q 'systemd-recovery' "$W/luksdump.txt" && ok "jeton de clé de secours (systemd-recovery)" || echec "clé de secours absente de l'en-tête"
nb=$(grep -cE '^  [0-9]+: luks2' "$W/luksdump.txt" || true)
[ "$nb" = 2 ] && ok "2 emplacements de clé seulement (TPM + secours) : phrase d'installation effacée" || echec "$nb emplacements de clé (2 attendus)"
printf '%s' "$CLE" | cryptsetup open --key-file - "$LUKS" banc-borne && ok "la clé de secours ouvre le disque" || echec "la clé de secours n'ouvre pas le disque"
vgchange -ay barbacane >/dev/null
mkdir -p "$W/rw"; mount /dev/barbacane/racine "$W/rw"
grep -rlF "$CLE" "$W/rw/etc" "$W/rw/var" "$W/rw/root" "$W/rw/home" "$W/rw/boot" 2>/dev/null | head -3 > "$W/cle-en-clair.txt" || true
[ -s "$W/cle-en-clair.txt" ] && echec "clé de secours en clair sur le disque : $(cat "$W/cle-en-clair.txt")" || ok "aucune copie en clair de la clé de secours sur le disque de la borne"
grep -q 'tpm2-device=auto' "$W/rw/etc/crypttab" && ok "crypttab : déverrouillage par le TPM" || echec "crypttab sans TPM"
[ -f "$W/rw/etc/barbacane/swap.conf" ] && ok "swap à clé éphémère configurée ($(grep PERIPHERIQUE "$W/rw/etc/barbacane/swap.conf"))" || echec "swap non convertie"
awk '!/^[[:space:]]*#/ && $3 == "swap"' "$W/rw/etc/fstab" | grep -q . && echec "swap en clair encore dans fstab" || true
echo "== 3 bis. borne en ligne : sorties réseau, rapport de passage, PIN nominatifs"
poser_en_ligne
umount "$W/rw"; vgchange -an barbacane >/dev/null; cryptsetup close banc-borne; qemu-nbd -d "$NBD" >/dev/null; sleep 1
tpm "$W/tpm"
# shellcheck disable=SC2046
qemu-system-x86_64 "${commun[@]}" "${AVEC_TPM[@]}" -nic user,model=virtio-net-pci $(serie "$W/demarrage-en-ligne.log") \
    -monitor "unix:$W/mon.sock,server,nowait" &
VM=$!; PIDS+=("$VM")
jouer_en_ligne
sleep 30
echo "screendump $W/ecran.png -f png" | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null 2>&1 || true
lisible "$W/demarrage-en-ligne.log" | grep -qi 'Failed to activate swap' && echec "swap chiffrée activée en clair par systemd" || ok "aucun « Failed to activate swap » au démarrage"
eteindre "$VM"
qemu-nbd -c "$NBD" "$W/disque.qcow2"; sleep 2
LUKS=$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "crypto_LUKS" { print $1; exit }')
printf '%s' "$CLE" | cryptsetup open --key-file - "$LUKS" banc-borne
vgchange -ay barbacane >/dev/null; mount /dev/barbacane/racine "$W/rw"
inspecter_en_ligne
# Diagnostic exécuté par la borne à chaque démarrage (ESSAI SEULEMENT, posé par ce banc).
cat > "$W/rw/usr/local/sbin/diag-chiffrement.sh" <<'FIN'
#!/bin/bash
# Banc v2.5.0 (ESSAI) : contrôles du chiffrement dans la borne démarrée.
exec > /var/log/diag-chiffrement.tmp 2>&1
n=$(( $(cat /var/lib/diag-n 2>/dev/null || echo 0) + 1 )); echo "$n" > /var/lib/diag-n
echo "DEMARRAGE $n"
dev=$(lsblk -slnpo NAME,FSTYPE "$(findmnt -no SOURCE /)" | awk '$2 == "crypto_LUKS" { print $1; exit }')
echo "LUKS $dev"
t() { cryptsetup open --test-passphrase --token-only --token-type systemd-tpm2 "$dev" >/dev/null 2>&1 && echo ouvre || echo refuse; }
echo "TPM_AVANT $(t)"
for _ in $(seq 60); do [ -s /run/barbacane/disque.json ] && break; sleep 2; done
echo "ETAT_DISQUE $(cat /run/barbacane/disque.json 2>/dev/null)"
if [ -f /var/lib/diag-resceller ]; then
    /usr/lib/barbacane/barbacane-disque resceller < /var/lib/diag-resceller && echo "RESCELLE oui" || echo "RESCELLE non"
    shred -u /var/lib/diag-resceller
    echo "TPM_APRES_RESCELLEMENT $(t)"
fi
# Après un rescellement : attendre la NOUVELLE clé de secours (déposée par l'agent).
if [ -f /var/lib/diag-attendre-secours ]; then
    for _ in $(seq 90); do [ -s /var/lib/barbacane-agent/secours-depose ] && break; sleep 5; done
    echo "NOUVEAU_DEPOT $( [ -s /var/lib/barbacane-agent/secours-depose ] && echo oui || echo non)"
    rm -f /var/lib/diag-attendre-secours
fi
tpm2_pcrextend "7:sha256=$(head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n')" 2>/dev/null && echo "PCR7 modifié"
echo "TPM_PCR7_MODIFIE $(t)"
# S-08 : fichier « sain » de session dans l'espace de travail, puis fin de session.
m="MARQUEUR-S08-$(head -c 16 /dev/urandom | od -An -v -tx1 | tr -d ' \n')"
for _ in $(seq 60); do mountpoint -q /var/lib/barbacane/travail && break; sleep 2; done
echo "$m" > /var/lib/barbacane/travail/sortie/sain.txt
sync
echo "PENDANT_SESSION_FICHIER $( [ -f /var/lib/barbacane/travail/sortie/sain.txt ] && echo present || echo absent)"
echo "IMAGE_EN_CLAIR $(grep -c -a "$m" /var/lib/barbacane-travail.img || true)"
perl -MIO::Socket::UNIX -e '$s = IO::Socket::UNIX->new(Peer => "/run/barbacane/admin.sock") or die "socket : $!"; print $s "{\"op\":\"nouvelle_session\"}\n"; print scalar <$s>' > /var/log/diag-session.txt 2>&1
sleep 3
for _ in $(seq 60); do mountpoint -q /var/lib/barbacane/travail && break; sleep 2; done
echo "FIN_SESSION $(cat /var/log/diag-session.txt)"
echo "APRES_SESSION_FICHIER $( [ -f /var/lib/barbacane/travail/sortie/sain.txt ] && echo present || echo absent)"
echo "DISQUE_EN_CLAIR $(grep -c -a "$m" /dev/mapper/barbacane-racine || true)"
echo "SWAP_BRUTE_EN_CLAIR $(grep -c -a "$m" /dev/mapper/barbacane-swap || true)"
echo "SWAP $(swapon --show=NAME --noheadings | tr '\n' ' ') $(cryptsetup status swap-ephemere 2>/dev/null | grep -E 'type|cipher|keysize' | tr -s ' ' | tr '\n' ' ')"
echo "SWAP_ETAT $(/usr/lib/barbacane/barbacane-swap etat)"
echo "AGENT $(ls /var/lib/barbacane-agent | tr '\n' ' ')"
journalctl -b -u barbacane-secours -u barbacane-disque --no-pager | tail -n 8
mv /var/log/diag-chiffrement.tmp "/var/log/diag-chiffrement-$n.txt"
systemctl poweroff
FIN
chmod 755 "$W/rw/usr/local/sbin/diag-chiffrement.sh"
cat > "$W/rw/etc/systemd/system/diag-chiffrement.service" <<'FIN'
[Unit]
After=multi-user.target barbacane-disque.service barbacane-admind.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/diag-chiffrement.sh
[Install]
WantedBy=multi-user.target
FIN
ln -sf ../diag-chiffrement.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-chiffrement.service"
umount "$W/rw"; vgchange -an barbacane >/dev/null; cryptsetup close banc-borne; qemu-nbd -d "$NBD" >/dev/null; sleep 1

demarrer() { # JOURNAL [options] : démarrage (sans réseau sauf -nic donné), attend l'arrêt par le diagnostic
    local j=$1; shift
    local reseau=(-nic none)
    [[ " $* " == *" -nic "* ]] && reseau=()
    # shellcheck disable=SC2046
    qemu-system-x86_64 "${commun[@]}" "$@" "${reseau[@]}" $(serie "$j") -monitor "unix:$W/mon.sock,server,nowait" &
    VM=$!; PIDS+=("$VM")
}
attendre_fin() { for _ in $(seq 180); do kill -0 "$VM" 2>/dev/null || return 0; sleep 5; done; eteindre "$VM"; }
lire_diag() { # N → fichier
    qemu-nbd -r -c "$NBD" "$W/disque.qcow2"; sleep 2
    LUKS=$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "crypto_LUKS" { print $1; exit }')
    printf '%s' "$CLE" | cryptsetup open --readonly --key-file - "$LUKS" banc-borne
    vgchange -ay barbacane >/dev/null; mount -o ro,noload /dev/barbacane/racine "$W/rw"
    cp "$W/rw/var/log/diag-chiffrement-$1.txt" "$W/diag-$1.txt" 2>/dev/null || echo "diagnostic $1 absent" > "$W/diag-$1.txt"
    umount "$W/rw"; vgchange -an barbacane >/dev/null; cryptsetup close banc-borne; qemu-nbd -d "$NBD" >/dev/null; sleep 1
    sed 's/^/  │ /' "$W/diag-$1.txt"
}

echo "== 4. démarrage par le TPM : refus après modification du PCR 7, espace de travail (S-08)"
tpm "$W/tpm"
demarrer "$W/demarrage-2.log" "${AVEC_TPM[@]}"
attendre_fin
lire_diag 1
d="$W/diag-1.txt"
grep -q '^TPM_AVANT ouvre' "$d" && ok "le TPM ouvre le disque dans l'état de démarrage attendu" || echec "le TPM n'ouvre pas le disque"
grep -q '^TPM_PCR7_MODIFIE refuse' "$d" && ok "PCR 7 modifié : le TPM REFUSE d'ouvrir le disque" || echec "PCR 7 modifié : refus non vu"
grep -q '"chiffre":true,"tpm":true,"secours":true' "$d" && ok "état du disque pour l'administration : chiffré, TPM, clé de secours" || echec "état du disque inattendu"
grep -q '^PENDANT_SESSION_FICHIER present' "$d" && grep -q '^IMAGE_EN_CLAIR 0' "$d" \
    && ok "fichier sain de session présent dans l'espace de travail mais illisible sur son support (chiffré)" || echec "espace de travail : fichier de session lisible sur le support"
grep -q '^APRES_SESSION_FICHIER absent' "$d" && grep -q '^DISQUE_EN_CLAIR 0' "$d" && grep -q '^SWAP_BRUTE_EN_CLAIR 0' "$d" \
    && ok "fin de session : fichier sain disparu, introuvable en clair sur le disque et la swap" || echec "fin de session : fichier de session encore présent ou en clair"
grep -q '^SWAP_ETAT chiffrée' "$d" && grep -qE 'type:[[:space:]]*PLAIN' "$d" && grep -qE 'keysize:[[:space:]]*512 bits' "$d" \
    && ok "swap active, dm-crypt à clé éphémère (PLAIN, 512 bits)" || echec "swap non chiffrée"

echo "== 5. AUTRE TPM (carte mère remplacée) : clé de secours demandée, saisie, puis rescellement"
tpm "$W/tpm-autre"
demarrer "$W/demarrage-3.log" "${AVEC_TPM[@]}"
demande=0
for _ in $(seq 120); do
    if lisible "$W/demarrage-3.log" | grep -qiE 'please enter (passphrase|recovery)|clé de secours du disque'; then demande=1; break; fi
    sleep 2
done
if [ "$demande" = 1 ]; then
    ok "autre TPM : disque NON déverrouillé, clé de secours demandée sur la console"
    sleep 2
    printf '%s\r' "$CLE" | socat - "UNIX-CONNECT:$W/serie.sock" || true
else
    echec "autre TPM : aucune demande de clé de secours"
fi
attendre_fin
lire_diag 2
grep -q '^DEMARRAGE 2' "$W/diag-2.txt" && ok "démarrée avec la clé de secours" || echec "la borne n'a pas démarré avec la clé de secours"
grep -q '"chiffre":true,"tpm":false' "$W/diag-2.txt" && ok "état du disque : le TPM n'ouvre plus le disque (rescellement demandé à l'administration)" || echec "état du disque après récupération inattendu"
# Rescellement au TPM (ce que fait l'administrateur de la borne avec la clé de secours) :
# déposé pour le démarrage suivant du diagnostic.
qemu-nbd -c "$NBD" "$W/disque.qcow2"; sleep 2
LUKS=$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "crypto_LUKS" { print $1; exit }')
printf '%s' "$CLE" | cryptsetup open --key-file - "$LUKS" banc-borne
vgchange -ay barbacane >/dev/null; mount /dev/barbacane/racine "$W/rw"
(umask 077; printf '%s\n' "$CLE" > "$W/rw/var/lib/diag-resceller")
: > "$W/rw/var/lib/diag-attendre-secours"
umount "$W/rw"; vgchange -an barbacane >/dev/null; cryptsetup close banc-borne; qemu-nbd -d "$NBD" >/dev/null; sleep 1
AVANT=$(stat -c %Y "$FICHE")
tpm "$W/tpm-autre"
demarrer "$W/demarrage-4.log" "${AVEC_TPM[@]}" -nic user,model=virtio-net-pci
for _ in $(seq 120); do
    lisible "$W/demarrage-4.log" | grep -qiE 'please enter (passphrase|recovery)|clé de secours du disque' && break
    kill -0 "$VM" 2>/dev/null || break
    sleep 2
done
printf '%s\r' "$CLE" | socat - "UNIX-CONNECT:$W/serie.sock" 2>/dev/null || true
attendre_fin
NOUVELLE=0; [ "$(stat -c %Y "$FICHE")" -gt "$AVANT" ] && NOUVELLE=1
ANCIENNE=$CLE
CLE=$(ouvrir_secours "$FICHE")
qemu-nbd -r -c "$NBD" "$W/disque.qcow2"; sleep 2
LUKS=$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "crypto_LUKS" { print $1; exit }')
if printf '%s' "$ANCIENNE" | cryptsetup open --test-passphrase --key-file - "$LUKS" 2>/dev/null; then
    echec "l'ancienne clé de secours ouvre encore le disque"
else ok "l'ancienne clé de secours (saisie) n'ouvre plus le disque"; fi
printf '%s' "$CLE" | cryptsetup open --test-passphrase --key-file - "$LUKS" && [ "$CLE" != "$ANCIENNE" ] \
    && ok "la nouvelle clé de secours (remise par le serveur) ouvre le disque" || echec "nouvelle clé de secours"
qemu-nbd -d "$NBD" >/dev/null; sleep 1
lire_diag 3
grep -q '^RESCELLE oui' "$W/diag-3.txt" && grep -q '^TPM_APRES_RESCELLEMENT ouvre' "$W/diag-3.txt" \
    && ok "rescellement avec la clé de secours : le nouveau TPM ouvre le disque" || echec "rescellement en échec"
grep -q '^NOUVEAU_DEPOT oui' "$W/diag-3.txt" && [ "$NOUVELLE" = 1 ] \
    && ok "nouvelle clé de secours créée et déposée après le rescellement (la clé saisie a été vue)" || echec "pas de nouvelle clé de secours"
tpm "$W/tpm-autre"
demarrer "$W/demarrage-5.log" "${AVEC_TPM[@]}"
attendre_fin
lisible "$W/demarrage-5.log" | grep -qiE 'please enter (passphrase|recovery)|clé de secours du disque' \
    && echec "après rescellement : clé encore demandée" || ok "après rescellement : démarrage par le TPM seul"
lire_diag 4
grep -q '^TPM_AVANT ouvre' "$W/diag-4.txt" && ok "après rescellement : le TPM ouvre le disque" || echec "après rescellement : TPM"

echo "TPM : logiciel (swtpm $(swtpm --version 2>&1 | head -1 | awk '{ print $NF }')), banc de test uniquement"
echo "CHIFFREMENT FIN $ko ($n OK)"
exit "$ko"
