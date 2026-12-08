#!/bin/bash
# shellcheck disable=SC2015,SC2054 # « test && ok || echec » : ok ne peut pas échouer ; virgules = options QEMU
# Banc v2.5.0 : migration d'une borne EN LIGNE 2.4.0 vers la 2.5.0, SANS perte de l'enrôlement
# (docs/suite/chiffrement-bornes.md §7), dans QEMU, face à la passerelle et au service des clés
# d'essai de la 2.5.0 :
#   A. borne 2.4.0 installée (ISO 2.4.0 personnalisée), enrôlée ;
#   B. mise à jour signée 2.5.0 (.bcu) diffusée par le serveur, appliquée par l'administration de
#      la borne : version 2.5.0, toujours enrôlée, swap convertie (clé éphémère, S-08), disque
#      déclaré « NON chiffré » au serveur ;
#   C. réinstallation depuis l'ISO 2.5.0 (personnalisée, même site), validée EN REMPLACEMENT :
#      même identifiant, même nom, une seule borne au registre, ancien certificat révoqué
#      (« remplacé »), disque chiffré, clé de secours déposée.
# Usage : migration-v250.sh ISO_240 ISO_250 BCU DOSSIER PKI CIBLE CLE_MAJ.pub
#   ISO_240 : ISO en ligne 2.4.0 (même PKI, --cle-publique CLE_MAJ.pub) ; BCU : mise à jour 2.5.0
#   signée par la clé de TEST ; CIBLE : binaires 2.5.0 (passerelle, registre, cles) ;
#   PLANCHER=plancher.json (+ .minisig) signé par la même clé (barbacane-plancher-prepare).
set -euo pipefail
[ $# -eq 7 ] || { echo "usage : $0 ISO_240 ISO_250 BCU DOSSIER PKI CIBLE CLE_MAJ.pub" >&2; exit 2; }
I240=$(realpath "$1") I250=$(realpath "$2") BCU=$(realpath "$3") W=$(realpath -m "$4") PKI=$(realpath "$5") CIBLE=$(realpath "$6") PUB=$(realpath "$7")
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
    qemu-nbd -d "$NBD" >/dev/null 2>&1 || true
}
trap fin EXIT

echo "== serveur d'essai 2.5.0 (service des clés « fichiers », passerelle, dépôt des mises à jour)"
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
# Écoutes prises par un autre essai entre-temps : arrêt net plutôt que dix minutes d'attente.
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
installer() { # ISO SITE JOURNAL [options QEMU] : ISO personnalisée, démarrée par le micrologiciel
    # (shim de l'ISO : même PCR 7 qu'aux démarrages suivants), console série (ESSAI).
    local iso=$1 site=$2 j=$3; shift 3
    rm -f "$W/perso.iso" "$W/banc.iso" "$W/grub.cfg" "$W/mon-install.sock"
    "$R" "$W/console.conf" jeton "$site" | grep -E '^[0-9]+-[A-Z2-7]{26}$' | "$OUTIL" personnaliser "$iso" "$W/perso.iso" "$site" >/dev/null
    xorriso -osirrox on -indev "$W/perso.iso" -extract /boot/grub/grub.cfg "$W/grub.cfg" >/dev/null 2>&1
    chmod u+w "$W/grub.cfg"
    sed -i -e 's/locale=fr_FR.UTF-8/locale=en_US.UTF-8/' -e 's/ --- quiet/ console=ttyS0,115200 --- console=ttyS0,115200/' -e 's/^set timeout=.*/set timeout=1/' "$W/grub.cfg"
    xorriso -report_about SORRY -indev "$W/perso.iso" -outdev "$W/banc.iso" -map "$W/grub.cfg" /boot/grub/grub.cfg \
        -boot_image any replay >/dev/null 2>&1
    shred -u "$W/perso.iso"
    qemu-img create -q -f qcow2 "$W/disque.qcow2" 16G
    timeout 40m qemu-system-x86_64 "${commun[@]}" "$@" -nic none -no-reboot -serial "file:$j" \
        -drive "if=none,id=cle,format=raw,readonly=on,file=$W/banc.iso" -device "usb-storage,drive=cle,bootindex=2" \
        -monitor "unix:$W/mon-install.sock,server,nowait" &
    local q=$!
    while kill -0 "$q" 2>/dev/null; do
        sleep 20
        if lisible "$j" | grep -q 'Requesting system reboot'; then
            sleep 10; echo quit | socat - "UNIX-CONNECT:$W/mon-install.sock" >/dev/null 2>&1 || true; sleep 5
        fi
        if lisible "$j" | grep -q '\[!!\]'; then
            sleep 5; echo quit | socat - "UNIX-CONNECT:$W/mon-install.sock" >/dev/null 2>&1 || true; break
        fi
    done
    wait "$q" 2>/dev/null || true
    shred -u "$W/banc.iso"
    lisible "$j" | grep -q 'Requesting system reboot'
}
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
enroler() { # NOM [--remplace UUID] → uuid
    local id='' emp
    for _ in $(seq 60); do
        "$R" "$W/console.conf" demandes > "$W/demandes.txt" 2>/dev/null || true
        id=$(awk '/^demande /{print $2; exit}' "$W/demandes.txt")
        [ -z "$id" ] || break
        sleep 10
    done
    [ -n "$id" ] || return 1
    emp=$(sed -n 's/^  empreinte  //p' "$W/demandes.txt" | tr -d ' ')
    if [ "${2:-}" = --remplace ]; then
        "$R" "$W/console.conf" valider "$id" "$emp" --remplace "$3" > "$W/validation.txt"
    else
        "$R" "$W/console.conf" valider "$id" "$emp" "$1" > "$W/validation.txt"
    fi
    grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' "$W/validation.txt" | head -1
}

echo "== A. borne 2.4.0 installée et enrôlée"
tpm "$W/tpm"
installer "$I240" site-migr "$W/installation-240.log" "${AVEC_TPM[@]}" || { echec "installation 2.4.0"; exit 1; }
# Administration (ESSAI) : PIN posé puis mise à jour du serveur appliquée par le diagnostic,
# comme le ferait l'administrateur de la borne (page Serveur → Vérifier et appliquer).
qemu-nbd -c "$NBD" "$W/disque.qcow2"; sleep 2
mkdir -p "$W/rw"; mount "$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "ext4" { print $1 }' | tail -1)" "$W/rw"
[ -f "$W/rw/etc/barbacane/agent.toml" ] || { umount "$W/rw"; qemu-nbd -d "$NBD"; echec "racine 2.4.0 introuvable"; exit 1; }
cat > "$W/rw/usr/local/sbin/diag-migration.sh" <<FIN
#!/bin/bash
exec >> /var/log/diag-migration.txt 2>&1
echo "== démarrage \$(date -u +%T) version \$(dpkg-query -W -f='\${Version}' barbacane)"
[ -f /var/lib/barbacane/admin/pin ] || echo $PIN | barbacane-admind --set-pin
appel() { perl -MIO::Socket::UNIX -e '\$s = IO::Socket::UNIX->new(Peer => "/run/barbacane/admin.sock") or die "socket : \$!"; print \$s \$ARGV[0], "\\n"; print scalar <\$s>' "\$1"; }
if dpkg --compare-versions "\$(dpkg-query -W -f='\${Version}' barbacane)" lt 2.5.0; then
    for _ in \$(seq 120); do grep -q '"prete": true' /run/barbacane-agent/etat.json 2>/dev/null && break; sleep 10; done
    echo "MAJ_PRETE \$(grep -c '"prete": true' /run/barbacane-agent/etat.json)"
    tok=\$(appel '{"op":"login","pin":"$PIN"}' | sed -n 's/.*"token":"\\([0-9a-f]*\\)".*/\\1/p')
    appel "{\"op\":\"serveur_appliquer_maj\",\"token\":\"\$tok\"}" | cut -c1-400
    sleep 5; systemctl reboot
else
    for _ in \$(seq 60); do [ -s /var/lib/barbacane-agent/secours-depose ] && break; sleep 10; done
    echo "SECOURS_DEPOSE \$(cat /var/lib/barbacane-agent/secours-depose 2>/dev/null | cut -c1-16)"
    echo "SWAP \$(/usr/lib/barbacane/barbacane-swap etat) \$(swapon --show=NAME --noheadings | tr '\\n' ' ')"
    echo "AGENT \$(grep -o '"mode": "[a-z_]*"' /run/barbacane-agent/etat.json)"
    systemctl poweroff
fi
FIN
chmod 755 "$W/rw/usr/local/sbin/diag-migration.sh"
printf '[Unit]\nAfter=multi-user.target barbacane-admind.service barbacane-agent.service\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/diag-migration.sh\n[Install]\nWantedBy=multi-user.target\n' \
    > "$W/rw/etc/systemd/system/diag-migration.service"
ln -sf ../diag-migration.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-migration.service"
umount "$W/rw"; qemu-nbd -d "$NBD" >/dev/null; sleep 1
tpm "$W/tpm"
demarrer "$W/demarrage-240.log" "${AVEC_TPM[@]}"
UUID=$(enroler borne-migr) || true
[ -n "$UUID" ] && ok "borne 2.4.0 enrôlée ($UUID)" || { echec "borne 2.4.0 non enrôlée"; exit 1; }

echo "== B. mise à jour signée 2.5.0 diffusée par le serveur et appliquée"
# Plancher de version signé (exigé par le serveur avant tout dépôt), préparé hors ligne avec la
# même clé de TEST : PLANCHER=…/plancher.json (barbacane-plancher-prepare).
"$R" "$W/console.conf" maj-plancher "${PLANCHER:?PLANCHER=plancher.json signé exigé}" > "$W/plancher.txt"
"$R" "$W/console.conf" maj-deposer "$BCU" > "$W/depot-maj.txt"
V=$(sed -n 's/^Paquet \([0-9]*\) accepté.*/\1/p' "$W/depot-maj.txt")
[ -n "$V" ] && ok "mise à jour $V acceptée par le serveur (signature des bornes vérifiée)" || echec "dépôt de la mise à jour : $(cat "$W/depot-maj.txt")"
"$R" "$W/console.conf" maj-diffuser "$V" >/dev/null
# La borne télécharge, applique, redémarre (diagnostic), puis dépose l'état de son disque.
FICHE=$W/registre/secours/$UUID.json
for _ in $(seq 120); do [ -s "$FICHE" ] && break; sleep 10; done
for _ in $(seq 60); do kill -0 "$VM" 2>/dev/null || break; sleep 5; done
eteindre
"$R" "$W/console.conf" maj-etat > "$W/maj-etat.txt" 2>&1 || true
grep -q '"disque_chiffre": false' "$FICHE" 2>/dev/null \
    && ok "borne mise à jour en 2.5.0 : disque déclaré « NON chiffré » au serveur (Console : à réinstaller)" \
    || echec "aucune déclaration de l'état du disque"
qemu-nbd -r -c "$NBD" "$W/disque.qcow2"; sleep 2
mount -o ro,noload "$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "ext4" { print $1 }' | tail -1)" "$W/rw"
cp "$W/rw/var/log/diag-migration.txt" "$W/diag-migration.txt" || true
umount "$W/rw"; qemu-nbd -d "$NBD" >/dev/null; sleep 1
sed 's/^/  │ /' "$W/diag-migration.txt"
grep -qE 'version 2\.5\.0' "$W/diag-migration.txt" && ok "version 2.5.0 installée par la mise à jour signée" || echec "version 2.5.0 non installée"
grep -q '^SWAP chiffrée /dev/' "$W/diag-migration.txt" && ok "S-08 : swap en clair de la 2.4.0 convertie (clé éphémère), active" || echec "swap non convertie"
grep -q '"mode": "connectee"' "$W/diag-migration.txt" && ok "borne toujours enrôlée et connectée après la mise à jour" || echec "borne déconnectée après la mise à jour"

echo "== C. réinstallation depuis l'ISO 2.5.0, validée en remplacement"
SERIE_AVANT=$(python3 -c 'import json,sys; print([b["serie"] for b in json.load(open(sys.argv[1]))["bornes"] if b["uuid"]==sys.argv[2]][0])' "$W/registre/registre.json" "$UUID")
rm -rf "$W/tpm"; tpm "$W/tpm"
installer "$I250" site-migr "$W/installation-250.log" "${AVEC_TPM[@]}" || { echec "installation 2.5.0"; exit 1; }
tpm "$W/tpm"
demarrer "$W/demarrage-250.log" "${AVEC_TPM[@]}"
U2=$(enroler x --remplace "$UUID") || true
[ "$U2" = "$UUID" ] && ok "réinstallation validée en remplacement : même identifiant ($UUID)" || echec "remplacement : ${U2:-aucun}"
for _ in $(seq 60); do grep -qs '"disque_chiffre": true' "$FICHE" && break; sleep 10; done
eteindre
grep -q '"disque_chiffre": true' "$FICHE" && ok "disque de la borne réinstallée chiffré, clé de secours déposée" || echec "pas de clé de secours après réinstallation"
python3 - "$W/registre/registre.json" "$UUID" "$SERIE_AVANT" > "$W/registre-fin.txt" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
b = [x for x in r["bornes"]]
print("bornes", len(b), "nom", b[0]["nom"], "statut", json.dumps(b[0]["statut"]))
print("revoquee_remplace", any(v["serie"] == sys.argv[3] and v["motif"] == "remplace" for v in r["revocations"]))
PY
cat "$W/registre-fin.txt"
grep -q '^bornes 1 nom borne-migr statut "active"' "$W/registre-fin.txt" && ok "une seule borne au registre, même nom (borne-migr), active : enrôlement conservé" || echec "registre après réinstallation"
grep -q 'revoquee_remplace True' "$W/registre-fin.txt" && ok "certificat de l'installation 2.4.0 révoqué (« remplacé »)" || echec "ancien certificat non révoqué"
grep -q "reinstallation:$UUID" "$W/registre/audit.jsonl" && ok "réinstallation inscrite au journal d'audit" || echec "réinstallation absente de l'audit"
echo "MIGRATION FIN $ko ($n OK)"
exit "$ko"
