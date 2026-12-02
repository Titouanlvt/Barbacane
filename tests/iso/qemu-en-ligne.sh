#!/bin/bash
# Borne EN LIGNE dans QEMU, face à une passerelle de TEST lancée sur la machine hôte du test :
#   installation SANS carte réseau → jeton déposé sur le disque → premier démarrage avec réseau
#   QEMU « user » (la machine hôte est 10.0.2.2 vue de la borne, DHCP) → l'agent dépose sa
#   demande → validation par barbacane-registre → battement visible dans la supervision ;
#   depuis la borne, root lui-même ne peut joindre ni un autre port, ni le serveur hors agent ;
#   un rapport de passage (analyse factice, op « serveur_passage » d'admind) arrive au serveur.
#   v2.6.0, avec PINS_ESSAI=chemin de l'exemple `pins-essai` (serveur/passerelle/examples) : PIN
#   d'administration nominatifs (scénario de diag-admin.sh, sur la borne, op d'admind comme
#   l'interface) : transition (PIN partagé), PIN nominatifs publiés → ancien PIN refusé, PIN
#   nominatifs acceptés, action journalisée au nom de l'administrateur au serveur, PIN révoqué
#   refusé, verrouillage par administrateur ; aucun PIN en clair côté serveur.
# Usage : qemu-en-ligne.sh ISO_EN_LIGNE DOSSIER PKI PASSERELLE REGISTRE
#   ISO construite avec --serveur 10.0.2.2 --port-enrolement 43118 --port-service 43117 et la
#   CA serveur de PKI (serveur/pki/racine-test.sh). Root, KVM, qemu, ovmf, qemu-utils, socat.
set -euo pipefail
[ $# -eq 5 ] || { echo "usage : $0 ISO DOSSIER PKI PASSERELLE REGISTRE" >&2; exit 2; }
ISO="$(realpath "$1")" W="$(realpath -m "$2")" PKI="$(realpath "$3")" P="$(realpath "$4")" R="$(realpath "$5")"
# Ports de l'ISO (PORT_ENROLEMENT, PORT_SERVICE : bancs en parallèle sur la même machine).
PE=${PORT_ENROLEMENT:-43118} PS=${PORT_SERVICE:-43117}
mkdir -p "$W"
"$(dirname "$0")/en-ligne.sh" "$ISO" 10.0.2.2 "$PE" "$PS"
for p in "$PE" "$PS"; do ! ss -Htln "sport = :$p" | grep -q . || { echo "port $p déjà utilisé" >&2; exit 1; }; done
# Périphérique nbd libre (d'autres tests peuvent tourner en même temps)
modprobe nbd max_part=16
NBD=''
for n in 9 8 7 6 5; do
    if [ "$(cat "/sys/block/nbd$n/size" 2>/dev/null || echo 1)" = 0 ]; then NBD=/dev/nbd$n; break; fi
done
[ -n "$NBD" ] || { echo "aucun nbd libre" >&2; exit 1; }
PIDS=()
# shellcheck disable=SC2317,SC2329  # appelée par trap
fin() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; umount "$W/rw" 2>/dev/null || true; qemu-nbd -d "$NBD" >/dev/null 2>&1 || true; }
trap fin EXIT

cat > "$W/passerelle.conf" <<C
adresse = 127.0.0.1
port = $PS
port_enrolement = $PE
chaine_serveur = $PKI/serveur/chaine.pem
mode = test
cle_serveur = $PKI/serveur/cle.pem
ca_bornes = $PKI/ca-bornes/cert.pem
cle_ca_bornes = $PKI/ca-bornes/cle.pem
crl_bornes = $PKI/ca-bornes/crl.pem
registre = $W/registre
C
OVMF=/usr/share/ovmf/OVMF.fd
qemu-img create -q -f qcow2 "$W/disque.qcow2" 16G
commun=(-enable-kvm -cpu host -m 4096 -smp 2 -bios "$OVMF" -vga std -display none
    -drive "file=$W/disque.qcow2,if=none,id=disque" -device "virtio-blk-pci,drive=disque,bootindex=1"
    -device qemu-xhci)

echo "== installation (sans carte réseau)"
xorriso -osirrox on -indev "$ISO" -extract /install.amd/vmlinuz "$W/vmlinuz" \
    -extract /install.amd/initrd.gz "$W/initrd.gz" -extract /boot/grub/grub.cfg "$W/grub.cfg" >/dev/null 2>&1
params=$(awk '$1 == "linux" { $1 = ""; $2 = ""; print; exit }' "$W/grub.cfg")
params=${params/locale=fr_FR.UTF-8/locale=en_US.UTF-8}
timeout 20m qemu-system-x86_64 "${commun[@]}" -nic none -no-reboot -serial "file:$W/installation.log" \
    -kernel "$W/vmlinuz" -initrd "$W/initrd.gz" -append "${params/---/console=ttyS0,115200 ---}" \
    -drive "if=none,id=cle,format=raw,readonly=on,file=$ISO" -device "usb-storage,drive=cle" \
    || { echo "ÉCHEC : installation interrompue" >&2; tail -c 3000 "$W/installation.log"; exit 1; }

echo "== passerelle de test, jeton déposé sur le disque, sonde (test uniquement)"
"$P" "$W/passerelle.conf" > "$W/passerelle.log" 2>&1 & PIDS+=($!)
sleep 1
JETON=$("$R" "$W/passerelle.conf" jeton site-1 | grep -E '^[0-9]+-[A-Z2-7]{26}$')
qemu-nbd -c "$NBD" "$W/disque.qcow2"; sleep 2
mkdir -p "$W/rw"
mount "$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "ext4" { print $1; exit }')" "$W/rw"
uid=$(awk -F: '$1 == "barbacane-agent" { print $3 ":" $4 }' "$W/rw/etc/passwd")
[ -n "$uid" ] || { echo "ÉCHEC : compte barbacane-agent absent" >&2; exit 1; }
install -d -m 0700 -o "${uid%:*}" -g "${uid#*:}" "$W/rw/var/lib/barbacane-agent"
printf '%s\n' "$JETON" > "$W/rw/var/lib/barbacane-agent/jeton"
chown "$uid" "$W/rw/var/lib/barbacane-agent/jeton"; chmod 600 "$W/rw/var/lib/barbacane-agent/jeton"
cat > "$W/rw/etc/systemd/system/diag-en-ligne.service" <<'FIN'
[Service]
Type=simple
ExecStart=/bin/bash -c 'while :; do { date -u; systemctl is-active barbacane-agent nftables systemd-networkd; ip -4 -br addr; nft list ruleset; ss -tnp; cat /run/barbacane-agent/etat.json; ls -l /var/lib/barbacane-agent; systemctl show barbacane-agent -p IPAddressAllow -p IPAddressDeny -p User -p CapabilityBoundingSet; for c in "10.0.2.2/22" "10.0.2.2/43117" "10.0.2.3/53"; do if timeout 5 bash -c "echo > /dev/tcp/${c%%/*}/${c##*/}" 2>/dev/null; then echo "SORTIE root vers $c : OUVERTE"; else echo "SORTIE root vers $c : bloquée"; fi; done; journalctl -b -u barbacane-agent --no-pager | tail -n 20; } > /var/log/diag-en-ligne.tmp 2>&1; mv /var/log/diag-en-ligne.tmp /var/log/diag-en-ligne.txt; sleep 20; done'
[Install]
WantedBy=multi-user.target
FIN
sed -i "s|10.0.2.2/43117|10.0.2.2/$PS|" "$W/rw/etc/systemd/system/diag-en-ligne.service"
ln -sf ../diag-en-ligne.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-en-ligne.service"
# Rapport de passage (test uniquement) : une fois l'agent connecté, un rapport d'analyse
# factice (1 EICAR, 1 sain) est placé là où l'analyseur écrit, puis l'op « serveur_passage »
# est envoyée à admind comme le ferait l'interface (perl-base : pas de socat sur la borne).
PASSAGE=$(cat /proc/sys/kernel/random/uuid)
cat > "$W/rw/usr/local/sbin/diag-passage.sh" <<FIN
#!/bin/bash
id=$PASSAGE
until grep -q '"mode": "connectee"' /run/barbacane-agent/etat.json 2>/dev/null; do sleep 10; done
install -d -m 0750 /var/lib/barbacane/rapports
r=/var/lib/barbacane/rapports/20261121-\$id.json
printf '%s' '{"id":"'\$id'","status":"scanned","files":[{"size":68,"sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","verdict":"INFECTED","signature":"Eicar-Test-Signature"},{"size":6,"sha256":"e1f6f3b4a1f1e0b7a2d3b9f4a6b9b5f1a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5","verdict":"CLEAN","signature":null}]}' > "\$r"
req='{"op":"serveur_passage","id":"'\$id'","vendorid":1921,"productid":21889,"serial":"4C530001"}'
perl -MIO::Socket::UNIX -e '\$s = IO::Socket::UNIX->new(Peer => "/run/barbacane/admin.sock") or die "socket : \$!"; print \$s \$ARGV[0], "\\n"; print scalar <\$s>' "\$req" > /var/log/diag-passage.txt 2>&1
ls -l /var/lib/barbacane-agent >> /var/log/diag-passage.txt 2>&1
FIN
chmod 755 "$W/rw/usr/local/sbin/diag-passage.sh"
cat > "$W/rw/etc/systemd/system/diag-passage.service" <<'FIN'
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/diag-passage.sh
[Install]
WantedBy=multi-user.target
FIN
ln -sf ../diag-passage.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-passage.service"
if [ -n "${PINS_ESSAI:-}" ]; then
cat > "$W/rw/usr/local/sbin/diag-admin.sh" <<'FIN'
#!/bin/bash
# Scénario PIN nominatifs (test uniquement) : op d'admind comme l'interface, résultats dans
# /var/log/diag-admin.txt (jetons masqués, aucun PIN écrit).
exec > /var/log/diag-admin.txt 2>&1
op() { perl -MIO::Socket::UNIX -e '$s = IO::Socket::UNIX->new(Peer => "/run/barbacane/admin.sock") or die "socket : $!"; print $s $ARGV[0], "\n"; print scalar <$s>' "$1"; }
jeton() { sed -n 's/.*"token":"\([0-9a-f]*\)".*/\1/p' <<<"$1"; }
P=/var/lib/barbacane-agent/pins-administrateurs.json
attendre() { for _ in $(seq 240); do if eval "$1"; then return 0; fi; sleep 5; done; echo "DÉLAI : $1"; return 1; }
res() { if [ "$2" = 0 ]; then echo "RESULTAT $1 OK"; else echo "RESULTAT $1 KO"; fi; }
attendre 'grep -q "\"mode\": \"connectee\"" /run/barbacane-agent/etat.json'
# 1. Transition : aucun PIN nominatif reçu, PIN partagé (posé à la première saisie).
s=$(op '{"op":"status"}'); r=$(op '{"op":"login","pin":"135790"}'); t=$(jeton "$r")
grep -q '"pin_mode":"transition"' <<<"$s" && [ -n "$t" ]; res transition $?
op "{\"op\":\"logout\",\"token\":\"$t\"}" >/dev/null
# 2. PIN nominatifs publiés par le serveur : ancien PIN refusé.
attendre 'grep -q "\"bob\"" $P'
s=$(op '{"op":"status"}'); r=$(op '{"op":"login","pin":"135790"}')
grep -q '"pin_mode":"nominatif"' <<<"$s" && grep -q '"error"' <<<"$r" && [ ! -e /var/lib/barbacane/admin/pin ]; res partage_refuse $?
# 3. alice : mauvais PIN refusé, bon PIN accepté, action à son nom.
r1=$(op '{"op":"login","identifiant":"alice","pin":"502818"}')
r=$(op '{"op":"login","identifiant":"alice","pin":"502817"}'); t=$(jeton "$r")
r2=$(op "{\"op\":\"set_preferences\",\"token\":\"$t\",\"theme\":\"nuit\"}")
op "{\"op\":\"logout\",\"token\":\"$t\"}" >/dev/null
grep -q '"error"' <<<"$r1" && grep -q '"administrateur":"alice"' <<<"$r" && grep -q '"message"' <<<"$r2"; res alice $?
# 4. bob accepté, puis révoqué par le serveur : refusé.
r=$(op '{"op":"login","identifiant":"bob","pin":"730194"}'); t=$(jeton "$r")
[ -n "$t" ]; res bob $?
op "{\"op\":\"logout\",\"token\":\"$t\"}" >/dev/null
attendre '! grep -q "\"bob\"" $P'
r=$(op '{"op":"login","identifiant":"bob","pin":"730194"}')
grep -q '"error"' <<<"$r"; res revoque_refuse $?
# 5. Verrouillage d'alice après 5 échecs : même le bon PIN est refusé.
for _ in 1 2 3 4; do op '{"op":"login","identifiant":"alice","pin":"000000"}' >/dev/null; done
r1=$(op '{"op":"login","identifiant":"alice","pin":"000000"}'); r=$(op '{"op":"login","identifiant":"alice","pin":"502817"}')
echo "$r1"; echo "$r"
grep -q 'verrouill' <<<"$r1" && grep -q 'verrouill' <<<"$r"; res verrouillage $?
ls -l /var/lib/barbacane-agent
echo FIN-ADMIN
FIN
chmod 755 "$W/rw/usr/local/sbin/diag-admin.sh"
cat > "$W/rw/etc/systemd/system/diag-admin.service" <<'FIN'
[Service]
Type=simple
ExecStart=/usr/local/sbin/diag-admin.sh
[Install]
WantedBy=multi-user.target
FIN
ln -sf ../diag-admin.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-admin.service"
fi
umount "$W/rw"; qemu-nbd -d "$NBD" >/dev/null; sleep 1

echo "== premier démarrage (réseau QEMU user, DHCP)"
qemu-system-x86_64 "${commun[@]}" -nic user,model=virtio-net-pci -serial "file:$W/demarrage.log" \
    -monitor "unix:$W/mon.sock,server,nowait" &
VM=$!; PIDS+=("$VM")
ko=0
ID='' EMPREINTE=''
for _ in $(seq 60); do
    "$R" "$W/passerelle.conf" demandes > "$W/demandes.txt" || true
    ID=$(awk '/^demande /{print $2; exit}' "$W/demandes.txt")
    [ -z "$ID" ] || break
    sleep 10
done
if [ -z "$ID" ]; then
    echo "ÉCHEC : aucune demande reçue de la borne en 10 min" >&2; ko=1
else
    cat "$W/demandes.txt"
    EMPREINTE=$(sed -n 's/^  empreinte  //p' "$W/demandes.txt" | tr -d ' ')
    # Au lab, l'empreinte « affichée par la borne » est relue après coup dans etat.json (sonde).
    "$R" "$W/passerelle.conf" valider "$ID" "$EMPREINTE" borne-qemu | tee "$W/validation.txt"
    vu=0
    for _ in $(seq 30); do
        "$R" "$W/passerelle.conf" supervision > "$W/supervision.txt" || true
        if grep -q 'active' "$W/supervision.txt" && ! grep -q 'vue=jamais' "$W/supervision.txt"; then vu=1; break; fi
        sleep 10
    done
    cat "$W/supervision.txt"
    if [ "$vu" = 1 ]; then echo "OK : battement de la borne visible dans la supervision"
    else echo "ÉCHEC : aucun battement de la borne" >&2; ko=1; fi
    recu=0
    for _ in $(seq 30); do
        if grep -qs "$PASSAGE" "$W/registre/passages/index.jsonl"; then recu=1; break; fi
        sleep 10
    done
    if [ "$recu" = 1 ]; then
        grep "$PASSAGE" "$W/registre/passages/index.jsonl"
        echo "OK : rapport de passage $PASSAGE reçu par le serveur"
        if grep -rqs 'Eicar\|20261121-' "$W/registre/passages/"; then
            echo "ÉCHEC : nom de fichier ou signature transmis au serveur" >&2; ko=1
        else echo "OK : aucun nom de fichier ni nom de menace côté serveur"; fi
    else echo "ÉCHEC : aucun rapport de passage reçu" >&2; ko=1; fi
    if [ -n "${PINS_ESSAI:-}" ]; then
        A=$W/registre/audit.jsonl
        attendre_audit() { # MOTIF : 20 min au plus
            for _ in $(seq 120); do grep -qs -- "$1" "$A" && return 0; sleep 10; done
            echo "ÉCHEC : délai dépassé, absent du journal d'audit : $1" >&2; ko=1; return 1
        }
        echo "== PIN nominatifs (v2.6.0)"
        if attendre_audit '"administrateur":"pin-partage","action":"connexion","resultat":"reussite"'; then
            echo "OK : transition : connexion par le PIN partagé rapportée au serveur (« pin-partage »)"
            "$PINS_ESSAI" "$W/registre" 1 alice:502817 bob:730194 && echo "publication : alice, bob (version 1)"
        fi
        if attendre_audit '"administrateur":"bob","action":"connexion","resultat":"reussite"'; then
            "$PINS_ESSAI" "$W/registre" 2 alice:502817 && echo "publication : bob révoqué (version 2)"
        fi
        attendre_audit '"administrateur":"alice","action":"connexion_verrouillee","resultat":"echec"' || true
        sleep 70   # dernier battement : événements restants transmis
        for m in '"administrateur":"pin-partage","action":"pin_partage_retire","resultat":"reussite"' \
                 '"administrateur":"alice","action":"connexion","resultat":"echec"' \
                 '"administrateur":"alice","action":"connexion","resultat":"reussite"' \
                 '"administrateur":"alice","action":"set_preferences","resultat":"reussite"' \
                 '"administrateur":"alice","action":"logout","resultat":"reussite"' \
                 '"administrateur":"bob","action":"connexion","resultat":"reussite"' \
                 '"administrateur":"inconnu","action":"connexion","resultat":"echec"' \
                 '"administrateur":"alice","action":"connexion_verrouillee","resultat":"echec"'; do
            if grep -q -- "\"administration_borne\":{\"borne\":\"[0-9a-f-]*\",$m" "$A"; then echo "OK : journal d'audit du serveur : $m"
            else echo "ÉCHEC : journal d'audit du serveur : $m absent" >&2; ko=1; fi
        done
        if grep -rqs -e 502817 -e 730194 -e 135790 "$W/registre"; then echo "ÉCHEC : PIN en clair côté serveur" >&2; ko=1
        else echo "OK : aucun PIN en clair côté serveur (registre, journal)"; fi
    fi
fi
sleep 30
echo "screendump $W/ecran.png -f png" | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null || true
sleep 2
echo system_powerdown | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null || true
for _ in $(seq 60); do kill -0 "$VM" 2>/dev/null || break; sleep 2; done
kill "$VM" 2>/dev/null || true

echo "== inspection du disque installé"
qemu-nbd -r -c "$NBD" "$W/disque.qcow2"; sleep 2
mount -o ro,noload "$(lsblk -lnpo NAME,FSTYPE "$NBD" | awk '$2 == "ext4" { print $1; exit }')" "$W/rw"
cp "$W/rw/var/log/diag-en-ligne.txt" "$W/diag-en-ligne.txt" || true
cat "$W/diag-en-ligne.txt" || true
cp "$W/rw/var/log/diag-passage.txt" "$W/diag-passage.txt" || true
cat "$W/diag-passage.txt" || true
if [ -n "${PINS_ESSAI:-}" ]; then
    cp "$W/rw/var/log/diag-admin.txt" "$W/diag-admin.txt" || true
    cat "$W/diag-admin.txt" || true
    for e in transition partage_refuse alice bob revoque_refuse verrouillage; do
        if grep -q "^RESULTAT $e OK" "$W/diag-admin.txt"; then echo "OK : borne : $e"
        else echo "ÉCHEC : borne : $e" >&2; ko=1; fi
    done
    if grep -rqs -e 502817 -e 730194 -e 135790 "$W/rw/var/lib/barbacane" "$W/rw/var/lib/barbacane-agent"; then
        echo "ÉCHEC : PIN en clair sur la borne" >&2; ko=1
    else echo "OK : aucun PIN en clair sur la borne (état d'admind, dossier de l'agent)"; fi
fi
d="$W/diag-en-ligne.txt"
if grep -q '"mode": "connectee"' "$d"; then echo "OK : agent connecté (etat.json)"; else echo "ÉCHEC : agent non connecté" >&2; ko=1; fi
for c in "10.0.2.2/22" "10.0.2.2/$PS" "10.0.2.3/53"; do
    if grep -q "SORTIE root vers $c : bloquée" "$d"; then echo "OK : sortie root vers $c bloquée"
    else echo "ÉCHEC : sortie root vers $c non bloquée" >&2; ko=1; fi
done
if grep -q 'IPAddressAllow=10.0.2.2/32' "$d"; then echo "OK : service restreint à 10.0.2.2/32"; else echo "ÉCHEC : IPAddressAllow" >&2; ko=1; fi
if grep -qE '^-rw------- .* cle\.pem$' "$d"; then echo "OK : clé de la borne 0600"; else echo "ÉCHEC : clé de la borne" >&2; ko=1; fi
J=(journalctl -D "$W/rw/var/log/journal" --no-pager)
"${J[@]}" -o short -u barbacane-kiosk > "$W/kiosque.log" || true
n=$(grep -c "Started barbacane-kiosk.service" "$W/kiosque.log" || true)
if [ "$n" -ge 1 ] && [ "$n" -le 2 ]; then echo "OK : interface démarrée ($n)"; else echo "ÉCHEC : interface ($n démarrages)" >&2; ko=1; fi
exit $ko
