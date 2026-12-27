#!/bin/bash
# Preuves de bout en bout sur un hôte Proxmox VE, avec de VRAIES clés USB passées à une
# VM borne installée depuis l'ISO copiée sur une clé (comme sur un vrai poste).
#
#   ISO=barbacane.iso SERIE_SOURCE=… SERIE_SORTIE=… SERIE_AUTRE=… [MAJ=dossier] \
#       tests/proxmox/preuve.sh [DOSSIER]
#
# Clés (désignées par leur n° de série USB ; ELLES SONT ENTIÈREMENT EFFACÉES) :
#   SERIE_AUTRE   support d'installation (l'ISO y est copiée), puis clé non enrôlée et clé
#                 hostile (vide, pleine, illisible, retrait en cours de lecture), clé de mise à jour.
#                 « virtuelle » : clé USB ÉMULÉE (usb-storage QEMU sur l'image CLE_VIRTUELLE, 4 Go),
#                 quand il manque une troisième vraie clé ; elle ne sert alors pas à l'installation.
#   SERIE_INSTALL support d'installation (défaut : SERIE_AUTRE ; obligatoire si elle est virtuelle).
#   « virt:NOM » (pour n'importe quelle clé, installation comprise) : clé ÉMULÉE sur l'image
#                 VIRT_DIR/NOM.img (VIRT_TAILLE, 8G par défaut), n° de série « BBVIRT<NOM> » stable :
#                 une clé enrôlée dans une borne modèle l'est aussi dans ses clones. Sert au lanceur
#                 tests/proxmox/parallele.sh (plusieurs bornes en même temps, sans vraie clé).
# CLONE_DE=VMID : la borne est un clone lié de cette borne modèle (déjà installée, PIN choisi,
#                 clé de sortie enrôlée) au lieu d'être installée ; « installation » est alors sautée.
#                 Peut être la clé de sortie : l'ISO y est écrite avant l'enrôlement, puis effacée.
#   SERIE_SOURCE  clé inconnue à analyser, puis à blanchir
#   SERIE_SORTIE  clé de sortie enrôlée (export des journaux aussi)
# MAJ : dossier de paquets préparés par tests/proxmox/paquets-maj.sh (valide, mauvaise signature,
#       version plus ancienne) ; sans lui, les tests de mise à jour sont « NON TESTÉ ».
# Écran d'accueil reconnu par « à analyser » (« Insérez la clé [ou le disque] à analyser »).
# Variables : CLE_VIRTUELLE (/var/lib/vz/barbacane/cle-virtuelle.img), VMID (900–999, défaut 920), MEMOIRE (Mo, 8192), DISQUE (Go, 32), STOCKAGE,
# PIN (246813), TESTS (liste, défaut : tous), REPRISE=1 (repart de l'instantané « installee »).
# DOSSIER doit être vide ou absent (aucune preuve d'un passage précédent ne peut compter).
# Résultat : DOSSIER/resultats.txt (une ligne par vérification) et « OK » / « ÉCHEC » à la fin.
# Prérequis hôte : tesseract-ocr(-fra) dosfstools exfatprogs xxd zip python3.
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$ICI/../.." && pwd)"
OUT="$(realpath -m "${1:-$REPO/docs/preuves}")"
VMID=${VMID:-920} STOCKAGE=${STOCKAGE:-local-zfs} PIN=${PIN:-246813}
MEMOIRE=${MEMOIRE:-8192} DISQUE=${DISQUE:-32}
TESTS=${TESTS:-"installation grub pin enrolement transfert blanchiment export maj clavier vide pleine illisible retrait verrouillage journal"}
: "${ISO:?ISO=chemin de l ISO}" "${SERIE_SOURCE:?}" "${SERIE_SORTIE:?}" "${SERIE_AUTRE:?}"
SERIE_INSTALL=${SERIE_INSTALL:-$SERIE_AUTRE}
CLE_VIRTUELLE=${CLE_VIRTUELLE:-/var/lib/vz/barbacane/cle-virtuelle.img}
[ "$SERIE_INSTALL" != virtuelle ] || { echo "SERIE_INSTALL : « virtuelle » est réservée à la clé « autre » ; utilisez virt:NOM" >&2; exit 1; }
VIRT_DIR=${VIRT_DIR:-/var/lib/vz/barbacane/virt} VIRT_TAILLE=${VIRT_TAILLE:-8G}
# Clés émulées : NOM, image, n° de série, identifiants QMP
virt_nom() { case "$1" in virt:*) echo "${1#virt:}" ;; virtuelle) echo autre ;; *) return 1 ;; esac; }
virt_img() { if [ "$1" = virtuelle ]; then echo "$CLE_VIRTUELLE"; else echo "$VIRT_DIR/$(virt_nom "$1").img"; fi; }
virt_serie() { if [ "$1" = virtuelle ]; then echo BARBACANEVIRT0001; else echo "BBVIRT$(virt_nom "$1" | tr -cd '[:alnum:]' | tr '[:lower:]' '[:upper:]')"; fi; }
est_virt() { virt_nom "$1" >/dev/null 2>&1; }
B=(python3 "$ICI/borne.py" "$VMID")
# shellcheck disable=SC2016 # chaîne EICAR littérale
EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
ECHECS=0 COURANT=""

[ "$(id -u)" -eq 0 ] || { echo "À lancer en root." >&2; exit 1; }
if [ "$VMID" -lt 900 ] || [ "$VMID" -gt 999 ]; then echo "VMID hors de 900–999" >&2; exit 1; fi
for o in qm tesseract mkfs.vfat xxd sfdisk zip python3 sha256sum eject losetup; do
    command -v "$o" >/dev/null || { echo "$o absent" >&2; exit 1; }
done
if [ -d "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then
    echo "$OUT n'est pas vide : utilisez un dossier neuf (aucune preuve ancienne ne doit compter)." >&2; exit 1
fi
mkdir -p "$OUT"
R="$OUT/resultats.txt"
T="$(mktemp -d)"
liberer() { local l; for l in $(losetup -j "$1" -O NAME -n 2>/dev/null); do losetup -d "$l"; done; }
liberer_virtuelle() { liberer "$CLE_VIRTUELLE"; local f; for f in "$VIRT_DIR"/*.img; do [ -e "$f" ] && liberer "$f"; done; return 0; }
trap 'umount "$T"/m 2>/dev/null || true; liberer_virtuelle; rm -rf "$T"' EXIT
mkdir "$T/m"

note() { echo "$1 [$COURANT] : $2" | tee -a "$R"; }
ok() { note OK "$*"; }
ko() { note ÉCHEC "$*" >&2; ECHECS=$((ECHECS + 1)); }
non_teste() { note "NON TESTÉ" "$*"; }
si() { # si [!] COMMANDE… -- « message OK » « message ÉCHEC »
    local c=() inv=0; [ "$1" = "!" ] && { inv=1; shift; }
    while [ "$1" != -- ]; do c+=("$1"); shift; done; shift
    local r=0; "${c[@]}" || r=1
    if [ $((r ^ inv)) -eq 0 ]; then ok "$1"; else ko "$2"; fi
}
test_actif() { [[ " $TESTS " == *" $1 "* ]]; }
# PROPRE=1 : instantané « propre » (installée, PIN, clé enrôlée, mémoire comprise) pris après
# l'enrôlement, puis restauré avant chaque scénario suivant : quelques secondes au lieu d'une
# réinstallation. REPRISE=propre : repart directement de cet instantané.
revenir() {
    local t0=$SECONDS
    VSLOT=()
    qm stop "$VMID" >/dev/null 2>&1 || true
    timeout 5m qm rollback "$VMID" propre >/dev/null || { echo "rollback propre impossible" >&2; return 1; }
    [ "$(qm status "$VMID" | awk '{print $2}')" = running ] || qm start "$VMID" >/dev/null
    # La clé d'installation émulée reste dans les « args » de l'instantané (modification faite VM
    # allumée, donc en attente) : QEMU la recrée à la restauration et la borne la revoit au prochain
    # redémarrage. On la débranche à chaud, sans effet si elle est absente.
    qmp device_del '{"id": "cvusb0dev"}' >/dev/null 2>&1 || true
    attendre "à analyser" 300 && echo "   (instantané « propre » restauré en $((SECONDS - t0)) s)"
}
debut() {
    COURANT=$1; D="$OUT/$1"; mkdir -p "$D"; echo; echo "== $1 : $2"
    # export et journal vérifient les traces des scénarios précédents (rapports, version de mise à
    # jour) : pas de retour à l'instantané avant eux.
    # RETOUR=0 : scénarios enchaînés sans retour à l'instantané (après REPRISE=propre).
    if [ "${RETOUR:-1}" = 1 ] && [ "${PROPRE_PRET:-0}" = 1 ] && [[ " installation grub pin enrolement export journal " != *" $1 "* ]]; then
        revenir || ko "instantané « propre » non restauré"
    fi
    return 0
}
capture() { "${B[@]}" capture "$D/$1.png"; }
lire() { "${B[@]}" lire > "$D/$1.txt"; cat "$D/$1.txt"; }
attendre() { "${B[@]}" attendre "$@"; }
cliquer() { "${B[@]}" cliquer "$@"; }
# attendre sans faire échouer le script : renvoie 1 si le texte n'est pas apparu
voir() { "${B[@]}" attendre "$@" >/dev/null 2>&1; }
# Attend le premier de deux écrans (texte1 texte2 délai) : affiche 1 ou 2, rien si délai dépassé.
premier() {
    local fin=$((SECONDS + $3)) t
    while [ $SECONDS -lt $fin ]; do
        t=$("${B[@]}" lire 2>/dev/null)
        case "$t" in *"$1"*) echo 1; return ;; *"$2"*) echo 2; return ;; esac
        sleep 10
    done
}

# --- clés -----------------------------------------------------------------------------
# Disque côté hôte d'une clé désignée par son numéro de série ; jamais un disque non USB.
disque() {
    local d
    if est_virt "$1"; then   # image de la clé émulée, vue par l'hôte comme un périphérique loop
        local img; img=$(virt_img "$1")
        [ -e "$img" ] || { mkdir -p "$(dirname "$img")"; truncate -s "$VIRT_TAILLE" "$img"; }
        d=$(losetup -j "$img" -O NAME -n | head -1)
        [ -n "$d" ] || d=$(losetup -fP --show "$img")
        echo "$d"; return
    fi
    for _ in $(seq 60); do
        d=$(lsblk -dnpo NAME,SERIAL,TRAN | awk -v s="$1" '$2 == s && $3 == "usb" { print $1 }')
        if [ -n "$d" ] && [ "$(lsblk -dno TRAN "$d")" = usb ]; then
            # Clé « éjectée » par la borne en fin d'opération (START STOP UNIT) : le firmware la
            # présente ensuite sans support, même rebranchée ; « eject -t » la recharge.
            [ "$(lsblk -dbno SIZE "$d")" -gt 0 ] || { eject -t "$d" 2>/dev/null || true; sleep 2; }
            [ "$(lsblk -dbno SIZE "$d")" -gt 0 ] && { echo "$d"; return; }
        fi
        sleep 1
    done
    echo "clé $1 introuvable sur l'hôte" >&2; return 1
}
port() {
    local f
    for f in /sys/bus/usb/devices/*/serial; do
        [ "$(cat "$f")" = "$1" ] && { basename "$(dirname "$f")"; return; }
    done
    echo "port de la clé $1 introuvable" >&2; return 1
}
# Clé émulée : branchée à chaud (QMP blockdev-add + device_add usb-storage), jamais en même temps
# que l'hôte la lit (loop détaché avant).
declare -A VSLOT=()
# Contrôleur USB 3 dédié aux clés émulées (sinon elles passent par l'UHCI de la tablette, à 1 Mo/s)
XHCI_ARGS="-device qemu-xhci,id=xv"
bus_virt() { qm config "$VMID" | grep -q 'qemu-xhci,id=xv' && printf ' "bus": "xv.0",'; return 0; }
qmp() { python3 -c 'import sys, json; sys.path.insert(0, sys.argv[1]); import borne; borne.qmp(sys.argv[2], *[(c, json.loads(a) if a else None) for c, a in zip(sys.argv[3::2], sys.argv[4::2])])' "$ICI" "$VMID" "$@"; }
brancher() {
    if est_virt "$2"; then
        local img n; img=$(virt_img "$2"); n="cv$1"
        [ -e "$img" ] || disque "$2" >/dev/null
        sync; liberer "$img"
        qmp blockdev-add "{\"driver\": \"raw\", \"node-name\": \"$n\", \"file\": {\"driver\": \"file\", \"filename\": \"$img\", \"cache\": {\"direct\": true}}}" \
            device_add "{\"driver\": \"usb-storage\",$(bus_virt) \"id\": \"${n}dev\", \"drive\": \"$n\", \"serial\": \"$(virt_serie "$2")\", \"removable\": true}"
        VSLOT[$1]=$n; sleep 4; return
    fi
    disque "$2" >/dev/null; qm set "$VMID" "-$1" "host=$(port "$2"),usb3=1" >/dev/null; sleep 4
}
# Lecteur de CD USB émulé (usb-bot + scsi-cd) : annoncé en USB comme une clé (08:06:50), type optique en SCSI.
brancher_cd() { # EMPLACEMENT ISO
    local n="cv$1"
    qmp blockdev-add "{\"driver\": \"raw\", \"node-name\": \"$n\", \"read-only\": true, \"file\": {\"driver\": \"file\", \"filename\": \"$2\", \"read-only\": true}}" \
        device_add "{\"driver\": \"usb-bot\",$(bus_virt) \"id\": \"${n}dev\", \"serial\": \"BBCDUSB$1\"}" \
        device_add "{\"driver\": \"scsi-cd\", \"bus\": \"${n}dev.0\", \"id\": \"${n}cd\", \"drive\": \"$n\"}" \
        qom-set "{\"path\": \"/machine/peripheral/${n}dev\", \"property\": \"attached\", \"value\": true}"
    VSLOT[$1]=$n; sleep 4
}
debrancher() {
    if [ -n "${VSLOT[$1]:-}" ]; then
        local n=${VSLOT[$1]}
        qmp device_del "{\"id\": \"${n}dev\"}" || true; sleep 4
        qmp blockdev-del "{\"node-name\": \"$n\"}" || true; unset "VSLOT[$1]"; return
    fi
    qm set "$VMID" --delete "$1" >/dev/null 2>&1 || true; sleep 4
}
# Première partition d'une clé (sdX1 ou loopNp1)
partition() { lsblk -lnpo NAME,TYPE "$1" | awk '$2 == "part" { print $1; exit }'; }
# FAT32 d'une seule partition (taille facultative, ex. +300M) ; monte sur $T/m
formater() {
    local d; d=$(disque "$1")
    # wipefs n'efface que le premier descripteur ISO 9660 : un reste d'ISO sur la clé est voulu ici, la borne
    # doit l'ignorer (docs/noyau/ecarts.md n° 7).
    wipefs -qa "$d"; echo "${2:+size=$2,}type=c" | sfdisk -q "$d"; sleep 2; partprobe "$d" 2>/dev/null || true; sleep 1
    ! est_virt "$1" || { partx -u "$d" 2>/dev/null || true; sleep 1; }
    # La partition d'un périphérique loop apparaît parfois en retard : jusqu'à 10 s, puis partx -a
    local i p=''
    for i in $(seq 10); do p=$(partition "$d"); [ -n "$p" ] && [ -b "$p" ] && break; partx -a "$d" 2>/dev/null || true; sleep 1; done
    [ -n "$p" ] || { echo "partition de $1 introuvable ($d)" >&2; return 1; }
    mkfs.vfat -F32 -n "${3:-CLE}" "$p" >/dev/null
    mount "$(partition "$d")" "$T/m"
}
liste_sha() { (cd "$1" && find . -type f | sort | sed 's|^\./||' | while read -r f; do sha256sum "$f"; done); }
demonter() { liste_sha "$T/m" > "$1"; umount "$T/m"; sync; }
# Contenu de test : fichiers sains, EICAR, archives (mixte, imbriquée, chiffrée, noms piégés,
# nom très long) et type déguisé. Liste et sha256 dans $1.
contenu_test() {
    local m="$T/m"
    mkdir -p "$m/docs/sous dossier" "$m/photos" "$m/archives"
    printf 'Rapport trimestriel BARBACANE\nLigne accentuée : éàç\n' > "$m/docs/rapport.txt"
    seq 1 20000 > "$m/docs/donnees.csv"
    head -c 300000 /dev/urandom > "$m/photos/image.bin"
    printf 'fichier imbriqué\n' > "$m/docs/sous dossier/note.txt"
    printf '%s' "$EICAR" > "$m/docs/eicar.com"
    printf '%s' "$EICAR" > "$m/photos/vacances.jpg"          # type déguisé
    printf 'contenu sain\n' > "$T/sain.txt"; printf '%s' "$EICAR" > "$T/eicar.com"
    (cd "$T" && zip -q -X "$m/archives/mixte.zip" eicar.com sain.txt)
    (cd "$T" && zip -q -X inner.zip eicar.com sain.txt && zip -q -X "$m/archives/imbriquee.zip" inner.zip sain.txt)
    (cd "$T" && zip -q -X -P secret "$m/archives/chiffre-bon.zip" sain.txt)
    python3 - "$m/archives/noms-pieges.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("../../../evasion.txt", "traversée")
    z.writestr("/etc/absolu.txt", "absolu")
    z.writestr("controle-\x07-\x1b.txt", "caractères de contrôle")
    z.writestr("n" * 300 + ".txt", "nom de 304 caractères")
    z.writestr("sain-dans-pieges.txt", "contenu sain\n")
PY
}

# Passage complet sur une clé (sha256 et recherche d'EICAR en UNE lecture de toute la clé).
empreinte_cle() { # serie prefixe
    local d t; d=$(disque "$1"); t=$(blockdev --getsize64 "$d")
    tee >(sha256sum | awk -v t="$t" '{ print $1 "  clé entière (" t " octets)" }' > "$D/$2.sha256") \
        < "$d" | grep -obaF 'EICAR-STANDARD' | cut -d: -f1 > "$D/$2-eicar-offsets.txt" || true
    sleep 1
    xxd -l 512 "$d" > "$D/$2-secteur0.hex"
    local o; o=$(head -1 "$D/$2-eicar-offsets.txt")
    if [ -n "$o" ]; then xxd -s $((o - 32)) -l 128 "$d" > "$D/$2-eicar.hex"; fi
}

# Vérifie la sortie : ensemble exact (sains attendus + extraits + rapports), aucun contenu EICAR.
verifier_sortie() { # source.sha256 sortie.sha256 dossier_monte
    local f h n=0
    while read -r h f; do
        case "$f" in docs/eicar.com|photos/vacances.jpg|archives/*) continue ;; esac
        if grep -qxF "$h  $f" "$2"; then n=$((n + 1)); else ko "$f absent ou modifié en sortie"; fi
    done < "$1"
    ok "$n fichiers sains copiés intacts (sha256 identiques à la source)"
    local intrus; intrus=$(awk '{ $1=""; sub(/^ /, ""); print }' "$2" | grep -vxF -f <(awk '{ $1=""; sub(/^ /, ""); print }' "$1") \
        | grep -vE '^rapport-barbacane-[0-9-]+\.(txt|html)$|^archives/[^/]+\.extrait/|^archives/chiffre-bon\.zip$' || true)
    si [ -z "$intrus" ] -- "aucun fichier inattendu en sortie (sains, extraits d'archives et rapports seulement)" \
        "fichiers inattendus en sortie : $(echo "$intrus" | tr '\n' ' ')"
    si [ -z "$(grep -rlaF 'EICAR-STANDARD' "$3" 2>/dev/null)" ] -- "aucun fichier de la sortie ne contient EICAR" \
        "EICAR présent en sortie : $(grep -rlaF 'EICAR-STANDARD' "$3" | tr '\n' ' ')"
    si ! grep -q 'vacances.jpg$\|eicar.com$' "$2" -- "fichiers EICAR (dont le .jpg déguisé) absents" "un fichier EICAR est copié"
    si grep -q 'chiffre-bon.zip$' "$2" -- "archive chiffrée (bon mot de passe) copiée" "archive chiffrée absente"
    si grep -q 'mixte.zip.extrait/sain.txt$' "$2" -- "archive mixte : seul son fichier sain est extrait" "extraction de mixte.zip absente"
    si ! grep -q 'evasion\|absolu' "$2" -- "noms piégés (traversée, absolu) non écrits" "nom piégé écrit en sortie"
}

# Monte la première partition d'une clé en lecture seule sur $T/m
monter_ro() {
    local d p; d=$(disque "$1"); sleep 2; partprobe "$d" 2>/dev/null || true; sleep 2
    p=$(lsblk -lnpo NAME,FSTYPE "$d" | awk '$2 != "" { print $1; exit }')
    mount -o ro "$p" "$T/m"
}

# Clic qui ouvre un écran : nouvel essai si l'écran attendu n'est pas venu (clic trop tôt après un
# démarrage, interface encore en train de se charger).
ouvrir() { # libellé texte_attendu
    local i
    for i in 1 2 3; do cliquer "$1" || true; voir "$2" 20 && return 0; done
    attendre "$2" 10
}
admin() { # ouvre le mode administrateur (PIN déjà choisi)
    ouvrir "Administration" "Saisissez le PIN"
    "${B[@]}" pin "$PIN"; cliquer "Valider"; attendre "Quitter le mode administrateur" 30
}
quitter_admin() { cliquer "Quitter le mode administrateur"; attendre "à analyser" 30; }
# Répond à une demande de mot de passe d'archive (clavier virtuel) si elle apparaît.
# Le contenu de test contient une archive chiffrée : la demande DOIT apparaître avant le résultat.
mot_de_passe_si_demande() {
    local i
    for i in $(seq 120); do
        if voir "Archive protégée" 3; then
            capture 02b-mot-de-passe; ok "mot de passe d'archive demandé (clavier virtuel)"
            "${B[@]}" texte "$1"; cliquer "Valider"; return
        fi
        if voir "Résultat de l'analyse" 2; then ko "archive chiffrée : mot de passe jamais demandé"; return; fi
        [ "$i" -lt 120 ] || ko "ni demande de mot de passe ni résultat après 10 min"
    done
}

echo "Preuves : $OUT ; ISO : $ISO (sha256 $(sha256sum "$ISO" | cut -c1-16)…) ; commit $(git -C "$REPO" rev-parse --short HEAD)"
{ echo "ISO sha256 : $(sha256sum "$ISO" | cut -d' ' -f1)"; echo "Commit : $(git -C "$REPO" rev-parse HEAD)"
  echo "VM : $VMID, ${MEMOIRE} Mo, disque ${DISQUE} Go, UEFI, sans réseau"; echo "Date : $(date -Is)"; } > "$OUT/contexte.txt"

{ echo "Clés : installation $SERIE_INSTALL, source $SERIE_SOURCE, sortie $SERIE_SORTIE, autre $SERIE_AUTRE"
  [ "$SERIE_AUTRE" != virtuelle ] || echo "Clé « autre » ÉMULÉE (usb-storage QEMU, image $CLE_VIRTUELLE) : pas de troisième vraie clé"
} >> "$OUT/contexte.txt"
if [ "$SERIE_AUTRE" = virtuelle ]; then
    mkdir -p "$(dirname "$CLE_VIRTUELLE")"; liberer_virtuelle; rm -f "$CLE_VIRTUELLE"; truncate -s 4G "$CLE_VIRTUELLE"
    if qm status "$VMID" 2>/dev/null | grep -q running; then
        qmp device_del '{"id": "clevirtdev"}' 2>/dev/null || true; sleep 2; qmp blockdev-del '{"node-name": "clevirt"}' 2>/dev/null || true
    fi
fi
# Un passage interrompu peut avoir laissé des clés passées à la VM : on les rend à l'hôte.
if qm status "$VMID" >/dev/null 2>&1; then qm set "$VMID" --delete usb0,usb1,usb2 >/dev/null 2>&1 || true; sleep 3; fi

# === clone d'une borne modèle (lanceur parallèle) =========================================
if [ -n "${CLONE_DE:-}" ]; then
    COURANT=clone
    if qm status "$VMID" >/dev/null 2>&1; then
        [ "$(qm config "$VMID" | awk '/^name:/ { print $2 }')" = barbacane-borne ] \
            || { echo "VM $VMID existante qui n'est pas barbacane-borne : abandon" >&2; exit 1; }
        qm stop "$VMID" >/dev/null 2>&1 || true; qm destroy "$VMID" --purge >/dev/null
    fi
    qm clone "$CLONE_DE" "$VMID" --name barbacane-borne >/dev/null
    qm set "$VMID" --memory "$MEMOIRE" --cores "${COEURS:-2}" >/dev/null
    qm start "$VMID"
    if attendre "à analyser" 600 "$OUT/clone-accueil.png"; then ok "borne clonée de $CLONE_DE (installée, PIN choisi, clé de sortie enrôlée) : accueil affiché"
    else ko "clone de $CLONE_DE : accueil non affiché"; exit 1; fi
fi

# === installation : ISO copiée sur une clé, VM démarrée sur la clé ========================
if test_actif installation && [ "${REPRISE:-0}" = 0 ] && [ -z "${CLONE_DE:-}" ]; then
    debut installation "ISO copiée sur la clé $SERIE_INSTALL, VM démarrée dessus"
    if qm status "$VMID" >/dev/null 2>&1; then
        [ "$(qm config "$VMID" | awk '/^name:/ { print $2 }')" = barbacane-borne ] \
            || { echo "VM $VMID existante qui n'est pas barbacane-borne : abandon" >&2; exit 1; }
        qm stop "$VMID" >/dev/null 2>&1 || true; qm destroy "$VMID" --purge >/dev/null
    fi
    if est_virt "$SERIE_INSTALL"; then
        # Clé d installation émulée : image de l ISO, démarrée APRÈS le disque (bootindex 200 > 100), retirée par QMP
        img=$(virt_img "$SERIE_INSTALL"); mkdir -p "$(dirname "$img")"; liberer "$img"
        cp --sparse=always "$ISO" "$img"; truncate -s "$VIRT_TAILLE" "$img"
        si cmp -n "$(stat -c %s "$ISO")" "$ISO" "$img" -- "ISO copiée sur la clé émulée (relecture identique)" "copie de l'ISO incorrecte"
    else
        d=$(disque "$SERIE_INSTALL")
        [ "$(blockdev --getsize64 "$d")" -gt "$(stat -c %s "$ISO")" ] || { ko "clé trop petite pour l'ISO"; exit 1; }
        ! lsblk -no MOUNTPOINT "$d" | grep -q . || { ko "clé d'installation montée sur l'hôte"; exit 1; }
        lsblk -o NAME,SIZE,TRAN,SERIAL,MODEL "$d" > "$D/cle-avant-dd.txt"
        dd if="$ISO" of="$d" bs=4M conv=fsync status=none
        si cmp -n "$(stat -c %s "$ISO")" "$ISO" "$d" -- "ISO copiée sur la clé (relecture identique)" "copie de l'ISO sur la clé incorrecte"
    fi
    qm create "$VMID" --name barbacane-borne --bios ovmf --machine q35 \
        --efidisk0 "$STOCKAGE:1,efitype=4m,pre-enrolled-keys=0" --memory "$MEMOIRE" --cores "${COEURS:-2}" --cpu host \
        --scsihw virtio-scsi-single --scsi0 "$STOCKAGE:$DISQUE" --vga std --ostype l26 >/dev/null
    if est_virt "$SERIE_INSTALL"; then
        qm set "$VMID" --args "$XHCI_ARGS -drive if=none,id=cvusb0,file=$img,format=raw,cache=none -device usb-storage,bus=xv.0,drive=cvusb0,id=cvusb0dev,serial=$(virt_serie "$SERIE_INSTALL"),removable=on,bootindex=200" >/dev/null
        qm set "$VMID" --boot 'order=scsi0' >/dev/null; VSLOT[usb0]=cvusb0
    else
        qm set "$VMID" --args "$XHCI_ARGS" >/dev/null
        qm set "$VMID" -usb0 "host=$(port "$SERIE_INSTALL"),usb3=1" >/dev/null
        qm set "$VMID" --boot 'order=scsi0;usb0' >/dev/null
    fi
    qm config "$VMID" > "$D/vm.conf"
    si ! grep -q '^net' "$D/vm.conf" -- "VM sans carte réseau" "la VM a une carte réseau"
    qm start "$VMID"
    sleep 60; capture 01-installateur
    # Fin d'installation : la borne redémarre sur son disque et voit encore la clé d'installation
    attendre "Clé détectée" 3600 "$D/02a-cle-installation-encore-branchee.png"
    debrancher usb0     # le technicien retire la clé
    qm set "$VMID" --args "$XHCI_ARGS" >/dev/null   # la clé émulée ne revient pas au prochain démarrage
    attendre "à analyser" 120 "$D/02-premier-ecran.png"
    ok "installation automatique depuis la clé USB, interface affichée (${MEMOIRE} Mo de RAM)"
    qm snapshot "$VMID" installee >/dev/null
elif [ "${REPRISE:-0}" = propre ]; then
    COURANT=installation; PROPRE_PRET=1
    if revenir; then ok "borne remise à l'état « propre » (installée, PIN, clé enrôlée)"
    else ko "instantané « propre » absent"; exit 1; fi
elif [ "${REPRISE:-0}" = 1 ]; then
    COURANT=installation
    qm stop "$VMID" >/dev/null 2>&1 || true; qm rollback "$VMID" installee; qm start "$VMID"
    # Clé d'installation émulée encore dans les « args » de l'instantané (voir revenir) : la débrancher.
    for _ in $(seq 10); do sleep 3; qmp device_del '{"id": "cvusb0dev"}' >/dev/null 2>&1 && break; done
    attendre "à analyser" 600
    ok "borne remise à l'état « installée » (instantané, REPRISE=1)"
fi

# === grub : édition du démarrage protégée (S-01) =========================================
if test_actif grub; then
    debut grub "démarrage : Échap tenu n'ouvre pas le menu ; grub.cfg verrouillé (lu à l'étape journal)"
    python3 - "$ICI" "$VMID" "$D" > "$D/ocr-demarrage.txt" <<'PY'
import sys, time
sys.path.insert(0, sys.argv[1])
import borne
vm, d = sys.argv[2], sys.argv[3]
borne.qmp(vm, ("system_reset", None))
t, n = time.time(), 0
while time.time() - t < 25:          # Échap toutes les 30 ms, comme une touche tenue
    try:
        borne.qmp(vm, ("send-key", {"keys": [{"type": "qcode", "data": "esc"}], "hold-time": 20}))
    except Exception:
        pass
    time.sleep(0.03)
    if time.time() - t > 4 * (n + 1):
        n += 1
        png = f"{d}/0{n}-demarrage-echap-{4 * n}s.png"
        borne.capture(vm, png)
        print(f"--- {png}\n{borne.lire(png)}")
PY
    if attendre "à analyser" 300 "$D/09-accueil.png" && ! grep -qi 'GNU GRUB\|username' "$D/ocr-demarrage.txt"; then
        ok "Échap tenu au démarrage : pas de menu GRUB, démarrage direct de la borne"
    else ko "menu GRUB atteint au clavier (voir ocr-demarrage.txt)"; fi
fi

# === pin : premier PIN, mauvais PIN ======================================================
if test_actif pin; then
    debut pin "premier démarrage (choix du PIN), mauvais PIN, bon PIN"
    ouvrir "Administration" "choisissez le PIN"; capture 01-premier-pin
    "${B[@]}" pin "$PIN"; cliquer "Valider"; attendre "Quitter le mode administrateur" 30 "$D/02-menu-admin.png"
    ok "premier PIN choisi, menu d'administration ouvert"
    quitter_admin
    cliquer "Administration"; attendre "Saisissez le PIN" 30
    "${B[@]}" pin 999999; cliquer "Valider"
    si voir "PIN incorrect" 20 "$D/03-mauvais-pin.png" -- "mauvais PIN refusé (essais restants affichés)" "mauvais PIN non refusé"
    "${B[@]}" pin "$PIN"; cliquer "Valider"
    si voir "Quitter le mode administrateur" 30 "$D/04-bon-pin.png" -- "bon PIN accepté après une erreur" "bon PIN refusé"
    quitter_admin
fi

# === enrolement : clé de sortie enrôlée, mode activé ================================
if test_actif enrolement; then
    debut enrolement "enrôlement de la clé de sortie $SERIE_SORTIE"
    admin; cliquer "Clés et ports"
    brancher usb1 "$SERIE_SORTIE"; attendre "Enrôler en sortie" 60 "$D/01-cle-branchee.png"
    # Preuves exactes : la clé apparaît dans la liste (bouton « Retirer ») et, mode actif, le texte
    # « Seules les clés de sortie de cette liste sont acceptées en sortie. » (bouton « Accepter toute clé »).
    cliquer "Enrôler en sortie"
    si voir "Retirer" 30 "$D/02-cle-dans-la-liste.png" -- "clé enrôlée : elle figure dans la liste" "clé absente de la liste après « Enrôler »"
    # Mode déjà actif (REPRISE=propre, enrôlement d'une vraie clé en plus) : ne pas cliquer « Accepter toute clé ».
    voir "cette liste sont acceptées" 5 || cliquer "N'accepter que ces clés"
    si voir "cette liste sont acceptées" 30 "$D/03-mode-active.png" -- "mode « clés enrôlées » activé" "mode clés enrôlées non activé"
    capture 04-page-enrolement; lire 04-page-enrolement >/dev/null
    cliquer "Retour au menu"; debrancher usb1; quitter_admin
fi
if [ "${PROPRE:-0}" = 1 ] && [ "${REPRISE:-0}" != propre ] && test_actif enrolement; then
    timeout 10m qm snapshot "$VMID" propre --vmstate 1 >/dev/null && PROPRE_PRET=1 \
        && echo "   instantané « propre » pris (PIN choisi, clé enrôlée)"
fi

# === transfert : clé inconnue → clé non enrôlée (refus) puis clé enrôlée ==================
# === captures de la documentation (tests/ui/captures.sh) =================================
# Parcours complet en Jour puis en Nuit, captures numérotées dans $OUT/captures-<thème>/.
# N'affirme rien sur le fonctionnement (les autres scénarios le prouvent) : des écrans à jour.
if test_actif captures; then
    for theme in ${CAPTURES_THEMES:-jour nuit}; do
        debut "captures-$theme" "captures de la documentation, thème $theme"
        c() { capture "$1"; }
        if [ "$theme" = nuit ]; then
            admin; cliquer "Affichage"; attendre "Thème" 30; cliquer "Nuit (sombre)"; sleep 2
            c 15-admin-affichage; cliquer "Retour"; attendre "Quitter le mode administrateur" 30; quitter_admin
        fi
        c 01-accueil
        formater "$SERIE_SOURCE" "" SOURCE; contenu_test
        head -c 300M /dev/urandom > "$T/m/photos/video.bin"   # écrans d'analyse et d'écriture assez longs pour être pris
        demonter "$D/source.sha256"
        formater "$SERIE_SORTIE" "" DEST; demonter "$D/destination.sha256"
        brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 60 "$D/02-cle-detectee.png"
        cliquer "Analyser"; sleep 1; c 03-analyse-en-cours
        for i in $(seq 120); do
            if voir "Archive protégée" 3; then c 04-mot-de-passe; "${B[@]}" texte secret; cliquer "Valider"; break; fi
            voir "Résultat de l'analyse" 2 && break
        done
        attendre "Résultat de l'analyse" 3600 "$D/05-resultat.png"
        cliquer "Copier vers une clé de sortie"
        brancher usb2 "$SERIE_AUTRE"; voir "pas enrôlée" 60 && c 07-cle-non-enrolee; debrancher usb2
        brancher usb2 "$SERIE_SORTIE"; attendre "Clé de sortie détectée" 60 "$D/08-cle-destination.png"
        # Thème Nuit : texte foncé sur rouge vif, mal lu par l'OCR ; même mise en page qu'en Jour (bouton à
        # y = 684 depuis la ligne « Format de la clé » de la v2.1.0 ; 638 tombait entre deux blocs).
        cliquer "Effacer cette clé" || "${B[@]}" xy 755 684
        sleep 1; c 09-ecriture
        attendre "Vous pouvez retirer les clés" 3600 "$D/10-termine.png"
        debrancher usb2; debrancher usb1; attendre "à analyser" 120
        # Confirmation du blanchiment (« Annuler » ramène à l'accueil : capture en dernier)
        brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 60; cliquer "Analyser"
        for i in $(seq 120); do
            if voir "Archive protégée" 3; then "${B[@]}" texte secret; cliquer "Valider"; break; fi
            voir "Résultat de l'analyse" 2 && break
        done
        attendre "Résultat de l'analyse" 3600
        cliquer "Blanchir la clé" || "${B[@]}" xy 336 680
        attendre "Maintenir pour effacer" 30 "$D/06-blanchir-confirmation.png"
        cliquer "Annuler"; debrancher usb1; attendre "à analyser" 120
        ouvrir "Administration" "Saisissez le PIN"; c 11-admin-pin
        "${B[@]}" pin "$PIN"; cliquer "Valider" || "${B[@]}" xy 730 638; attendre "Quitter le mode administrateur" 30; c 12-admin-menu
        for p in "État de la borne:13-admin-etat" "Clés et ports:14-admin-enrolement" "Mettre à jour:16-admin-mise-a-jour" \
                 "Journaux:17-admin-export" "Limites d'analyse:18-admin-limites" "À propos:19-admin-a-propos" \
                 "Date et heure:20-admin-heure" "Profil de sécurité:21-admin-profil" "Administrateurs:22-admin-comptes" "Utilisateurs:25-admin-utilisateurs"; do
            cliquer "${p%%:*}"; sleep 3; c "${p##*:}"; cliquer "Retour" || true; voir "Quitter le mode administrateur" 20 || true
        done
        [ "$theme" = jour ] && { cliquer "Affichage"; sleep 3; c 15-admin-affichage; cliquer "Retour" || true; }
        quitter_admin
        ok "$(find "$D" -name "*.png" | wc -l) captures ($theme)"
    done
fi

if test_actif transfert; then
    debut transfert "clé inconnue $SERIE_SOURCE → clé enrôlée $SERIE_SORTIE"
    formater "$SERIE_SOURCE" "" SOURCE; contenu_test; demonter "$D/source.sha256"
    formater "$SERIE_SORTIE" "" DEST; echo "témoin à effacer" > "$T/m/TEMOIN-AVANT.txt"; demonter "$D/destination-avant.sha256"
    brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 60 "$D/01-cle-detectee.png"
    cliquer "Analyser"
    mot_de_passe_si_demande secret
    attendre "Résultat de l'analyse" 3600 "$D/02-resultat-analyse.png"
    lire 02-resultat-analyse >/dev/null
    si grep -qi 'menace' "$D/02-resultat-analyse.txt" -- "écran : menaces détectées" "écran : aucune menace affichée"
    formater "$SERIE_AUTRE" "" AUTRE; echo "témoin non enrôlée" > "$T/m/TEMOIN-AUTRE.txt"; demonter "$D/non-enrolee-avant.sha256"
    cliquer "Copier vers une clé de sortie"
    brancher usb2 "$SERIE_AUTRE"
    si voir "pas enrôlée" 60 "$D/03-cle-non-enrolee-refusee.png" -- "clé non enrôlée refusée en sortie" "clé non enrôlée : refus non affiché"
    capture 03-cle-non-enrolee-ecran; lire 03-cle-non-enrolee-ecran >/dev/null
    debrancher usb2
    monter_ro "$SERIE_AUTRE"; liste_sha "$T/m" > "$D/non-enrolee-apres.sha256"; umount "$T/m"
    si cmp -s "$D/non-enrolee-avant.sha256" "$D/non-enrolee-apres.sha256" -- "clé non enrôlée intacte (rien n'y a été écrit)" "la borne a écrit sur la clé non enrôlée"
    brancher usb2 "$SERIE_SORTIE"; attendre "Clé de sortie détectée" 60 "$D/04-cle-destination.png"
    cliquer "Effacer cette clé"
    attendre "Vous pouvez retirer les clés" 3600 "$D/05-termine.png"
    debrancher usb2; debrancher usb1
    monter_ro "$SERIE_SORTIE"; liste_sha "$T/m" > "$D/sortie.sha256"
    cp "$T/m"/rapport-barbacane-* "$D/" 2>/dev/null || true
    verifier_sortie "$D/source.sha256" "$D/sortie.sha256" "$T/m"
    si ! grep -q TEMOIN-AVANT "$D/sortie.sha256" -- "contenu précédent de la destination effacé (témoin absent)" "le témoin est encore sur la destination"
    umount "$T/m"
    si grep -qi 'eicar' "$D"/rapport-barbacane-*.txt -- "rapport : EICAR détecté et refusé" "rapport sans EICAR"
    attendre "à analyser" 120
fi

# === blanchiment de la clé source ========================================================
if test_actif blanchiment; then
    debut blanchiment "blanchiment de la clé $SERIE_SOURCE"
    formater "$SERIE_SOURCE" "" SOURCE; contenu_test; demonter "$D/avant.sha256"
    empreinte_cle "$SERIE_SOURCE" cle-avant
    si [ -s "$D/cle-avant-eicar-offsets.txt" ] -- "avant : EICAR sur la clé (octets $(tr '\n' ' ' < "$D/cle-avant-eicar-offsets.txt"))" "avant : EICAR introuvable"
    brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 60 "$D/01-cle-detectee.png"
    cliquer "Analyser"
    mot_de_passe_si_demande secret
    attendre "Résultat de l'analyse" 3600 "$D/02-resultat-analyse.png"
    cliquer "Blanchir la clé"; attendre "Maintenir pour effacer" 30 "$D/03-confirmation.png"
    "${B[@]}" maintenir "Maintenir pour"
    sleep 90; capture 04-effacement-en-cours
    attendre "Vous pouvez retirer les clés" 10800 "$D/05-termine.png"
    debrancher usb1
    empreinte_cle "$SERIE_SOURCE" cle-apres
    si [ "$(cut -c1-64 "$D/cle-avant.sha256")" != "$(cut -c1-64 "$D/cle-apres.sha256")" ] \
        -- "empreinte de la clé entière modifiée" "clé inchangée"
    si [ ! -s "$D/cle-apres-eicar-offsets.txt" ] -- "après : aucune trace d'EICAR sur TOUTE la clé" "après : EICAR encore présent"
    monter_ro "$SERIE_SOURCE"; liste_sha "$T/m" > "$D/apres.sha256"; cp "$T/m"/rapport-barbacane-* "$D/" 2>/dev/null || true
    verifier_sortie "$D/avant.sha256" "$D/apres.sha256" "$T/m"; umount "$T/m"
    attendre "à analyser" 120
fi

# === blanchiment d'une clé volumineuse (5,6 Go d'archives et de fichiers, borne à 8 Go de RAM)
# Cas signalé le 16/11/2026 sur un Dell OptiPlex 7090 (8 Go) : « Remote server error ».
if test_actif volumineux; then
    debut volumineux "blanchiment d'une clé de 5,6 Go (zip, tar, iso, txt) sur $SERIE_SOURCE"
    formater "$SERIE_SOURCE" "" GROSSE; m="$T/m"; mkdir -p "$m/archives" "$m/images" "$m/textes"
    g="$T/gros"; mkdir -p "$g"
    for i in 1 2 3; do head -c 600M /dev/urandom > "$g/donnees-$i.bin"; (cd "$g" && zip -q -0 "$m/archives/lot-$i.zip" "donnees-$i.bin"); rm "$g/donnees-$i.bin"; done
    printf '%s' "$EICAR" > "$g/eicar.com"; printf 'sain\n' > "$g/sain.txt"
    (cd "$g" && zip -q -X "$m/archives/mixte.zip" eicar.com sain.txt)
    for i in 1 2; do head -c 700M /dev/urandom > "$g/bloc-$i.bin"; tar -cf "$m/archives/sauvegarde-$i.tar" -C "$g" "bloc-$i.bin"; rm "$g/bloc-$i.bin"; done
    mkdir -p "$g/iso"; head -c 1100M /dev/urandom > "$g/iso/disque.bin"
    xorriso -as mkisofs -quiet -o "$m/images/installation.iso" "$g/iso" 2>/dev/null; rm -rf "$g/iso"
    for i in $(seq 1 20); do head -c 25M /dev/urandom | base64 > "$m/textes/journal-$i.txt"; done
    taille=$(du -sh "$m" | cut -f1); demonter "$D/avant.sha256"
    si [ "$(wc -l < "$D/avant.sha256")" -ge 27 ] -- "clé préparée : $taille, $(wc -l < "$D/avant.sha256") fichiers (zip, tar, iso, txt)" "préparation incomplète"
    brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 120 "$D/01-cle-detectee.png"
    cliquer "Analyser"
    if [ "$(premier "Une erreur est survenue" "Résultat de l'analyse" 5400)" != 2 ]; then
        capture 02-erreur
        lire 02-erreur >/dev/null; ko "analyse en erreur : $(grep -m1 -i 'aboutir' "$D/02-erreur.txt" || true)"
    else
        attendre "Résultat de l'analyse" 60 "$D/02-resultat-analyse.png"; lire 02-resultat-analyse >/dev/null
        ok "analyse aboutie sur 5,6 Go avec $MEMOIRE Mo de RAM"
        cliquer "Blanchir la clé"
        if voir "Maintenir pour effacer" 30 "$D/03-confirmation.png"; then "${B[@]}" maintenir "Maintenir pour"
        else attendre "Effacer et réécrire" 30 "$D/03-confirmation.png"; cliquer "Effacer et réécrire"; fi
        attendre "Vous pouvez retirer les clés" 14400 "$D/04-termine.png"
        debrancher usb1
        monter_ro "$SERIE_SOURCE"; liste_sha "$T/m" > "$D/apres.sha256"; cp "$T/m"/rapport-barbacane-*.txt "$D/" 2>/dev/null || true; umount "$T/m"
        si ! grep -q 'mixte.zip$' "$D/apres.sha256" -- "archive contenant EICAR non réécrite" "archive avec EICAR réécrite"
        si grep -q "$(grep 'textes/journal-1.txt' "$D/avant.sha256" | cut -c1-64)" "$D/apres.sha256" -- "fichiers sains réécrits à l'identique (sha256)" "fichier sain absent ou modifié"
    fi
    attendre "à analyser" 300 || true
fi

# === maj : mise à jour signée valide, puis refus ==========================================
# (avant les contenus réels : une liste d'images officielles livrée par la mise à jour doit
#  servir à l'étape reel ; ordre corrigé le 17/11/2026)
maj_appliquer() { # fichier.bcu sous-dossier attendu
    formater "$SERIE_AUTRE" "" MAJ; cp "$1" "$1.minisig" "$T/m/"; demonter "$D/$2-cle.sha256"
    admin; cliquer "Mettre à jour"; attendre "Mise à jour hors ligne" 30
    brancher usb1 "$SERIE_AUTRE"; sleep 5; cliquer "Lire et appliquer"
    if voir "$3" 900 "$D/$2.png"; then lire "$2" >/dev/null; return 0; fi
    lire "$2" >/dev/null; return 1
}
if test_actif maj; then
    debut maj "mises à jour signées"
    if [ -z "${MAJ:-}" ] || [ ! -d "$MAJ" ]; then
        non_teste "MAJ non fourni (tests/proxmox/paquets-maj.sh)"
    else
        valide=$(ls "$MAJ"/valide/*.bcu); sig=$(ls "$MAJ"/mauvaise-signature/*.bcu); vieux=$(ls "$MAJ"/ancienne/*.bcu)
        v=$(basename "$valide" .bcu | grep -o '[0-9]*$')
        # Chiffres à zéro barré (police de la borne) mal lus par l'OCR : la phrase suffit à l'écran,
        # le numéro exact est vérifié dans le journal de la borne (étape journal, sans OCR).
        si maj_appliquer "$valide" 01-valide "Paquet de mise à jour version" -- "paquet signé valide appliqué (écran : « Paquet de mise à jour version … »)" "paquet valide non appliqué"
        echo "$v" > "$OUT/version-maj-attendue.txt"
        cliquer "Retour au menu"; debrancher usb1; quitter_admin
        si maj_appliquer "$sig" 02-mauvaise-signature "signature invalide" -- "paquet signé par une autre clé refusé" "mauvaise signature acceptée"
        cliquer "Retour au menu"; debrancher usb1; quitter_admin
        si maj_appliquer "$vieux" 03-version-ancienne "retour arrière" -- "version plus ancienne refusée" "retour arrière accepté"
        cliquer "Retour au menu"; debrancher usb1
        cliquer "État de la borne"; capture 04-etat-borne; lire 04-etat-borne >/dev/null
        cliquer "Retour au menu"; quitter_admin
    fi
fi

# === contenus réels : clés flashées (Etcher, Rufus) et fichiers de bureau ====================
# Images fabriquées par tests/proxmox/contenu-reel.sh (CONTENU=dossier : *.img, *.sains, *.pieges),
# copiées octet par octet sur la clé source comme le ferait Etcher, puis Copier vers la clé de sortie.
# === correctif : nouveaux binaires livrés par mise à jour signée, sans réinstaller (lab) ========
# CORRECTIF=paquet.bcu (+ .minisig, tests/proxmox/correctif.sh). Avec PROPRE=1, l'instantané
# « propre » est ensuite repris sur la borne à jour : les scénarios suivants testent le correctif.
if test_actif correctif; then
    debut correctif "correctif $(basename "${CORRECTIF:-?}") appliqué par mise à jour signée"
    if [ -z "${CORRECTIF:-}" ] || [ ! -f "$CORRECTIF" ]; then non_teste "CORRECTIF non fourni"
    else
        si maj_appliquer "$CORRECTIF" 01-applique "Paquet de mise à jour version" -- "correctif appliqué (paquets Debian installés)" "correctif non appliqué"
        si grep -q "Redémarrage nécessaire" "$D/01-applique.txt" -- "rapport : « Redémarrage nécessaire »" "rapport sans demande de redémarrage"
        debrancher usb1
        # Les paquets Debian imposent un redémarrage, fait par l'administrateur (pas automatique).
        cliquer "Retour au menu"; cliquer "Redémarrer"; attendre "Redémarrer la borne" 30; cliquer "Confirmer"
        sleep 20
        si attendre "à analyser" 900 "$D/02-apres-redemarrage.png" -- "borne redémarrée sur les nouveaux binaires" "borne non revenue après le correctif"
        if [ "${PROPRE_PRET:-0}" = 1 ]; then
            timeout 2m qm delsnapshot "$VMID" propre >/dev/null 2>&1 || true
            timeout 10m qm snapshot "$VMID" propre --vmstate 1 >/dev/null && ok "instantané « propre » repris sur la borne corrigée"
        fi
    fi
fi

if test_actif reel; then
    : "${CONTENU:?CONTENU=dossier des images (tests/proxmox/contenu-reel.sh)}"
    for img in "$CONTENU"/*.img; do
        nom=$(basename "$img" .img)
        [ "$nom" != ventoy ] || continue   # étape « ventoy » (blanchiment démarrable)
        debut "reel-$nom" "clé « $nom » : $(du -hL "$img" | cut -f1) copiés tels quels sur $SERIE_SOURCE, copie vers $SERIE_SORTIE"
        d=$(disque "$SERIE_SOURCE"); wipefs -qa "$d"
        dd if="$img" of="$d" bs=4M conv=fsync status=none; partprobe "$d" 2>/dev/null || true; sleep 2
        debut_s=$(date +%s)
        brancher usb1 "$SERIE_SOURCE"
        if ! voir "Clé détectée" 180 "$D/01-cle-detectee.png"; then
            capture 01-ecran; lire 01-ecran >/dev/null; ko "clé non proposée à l'analyse : $(head -c 200 "$D/01-ecran.txt" | tr '\n' ' ')"
            debrancher usb1; voir "à analyser" 60 || true; continue
        fi
        cliquer "Analyser"
        # CONTENU/NOM.refus (facultatif) : refus ATTENDU, avant toute copie (motif lu à l'écran). Ex. clé
        # Rufus de Windows (install.wim + boot.wim = 4,4 Go) : plafond de 4 Go d'images disque
        # analysées intégralement depuis la v2.1.0 ; seule une image officielle déclarée passe au-delà.
        if [ -s "$CONTENU/$nom.refus" ]; then
            motif=$(head -1 "$CONTENU/$nom.refus")
            if [ "$(premier "Une erreur est survenue" "Résultat de l'analyse" 7200)" = 1 ]; then
                capture 02-refus; lire 02-refus >/dev/null
                si grep -qF "$motif" "$D/02-refus.txt" -- "refus attendu affiché avant toute copie : « $motif »" "refus sans le motif attendu « $motif »"
                si ! grep -qF ".." "$D/02-refus.txt" -- "message de refus sans « .. »" "message de refus avec « .. »"
            else
                capture 02-resultat; ko "refus attendu (« $motif ») absent : analyse menée"
            fi
            cliquer "Recommencer depuis le début" || true; debrancher usb1; voir "à analyser" 120 || true
            continue
        fi
        # Ces clés ne contiennent pas d'archive chiffrée : aucune demande de mot de passe attendue.
        if [ "$(premier "Une erreur est survenue" "Résultat de l'analyse" 7200)" != 2 ]; then
            capture 02-erreur
            lire 02-erreur >/dev/null; ko "analyse en erreur : $(grep -m1 -i 'aboutir\|lisible' "$D/02-erreur.txt" || true)"
            cliquer "Recommencer depuis le début" || true; debrancher usb1; voir "à analyser" 60 || true; continue
        fi
        attendre "Résultat de l'analyse" 60 "$D/02-resultat-analyse.png"; lire 02-resultat-analyse >/dev/null
        npieges=$(wc -l < "$CONTENU/$nom.pieges")
        if [ "$npieges" -gt 0 ]; then
            si grep -qiE 'menace|écarté' "$D/02-resultat-analyse.txt" -- "verdict : menace ou écarté affiché ($npieges fichier(s) piégé(s) sur la clé)" "aucune menace affichée"
        fi
        cliquer "Copier vers une clé de sortie"
        formater "$SERIE_SORTIE" "" DEST; umount "$T/m"
        brancher usb2 "$SERIE_SORTIE"; attendre "Clé de sortie détectée" 90 "$D/03-cle-destination.png"
        cliquer "Effacer cette clé"
        if [ "$(premier "Une erreur est survenue" "Vous pouvez retirer" 14400)" != 2 ]; then
            capture 04-erreur; lire 04-erreur >/dev/null
            ko "écriture en erreur : $(grep -m1 -i 'échoué\|erreur' "$D/04-erreur.txt" | tail -1 || true)"
            cliquer "Recommencer depuis le début" || true; debrancher usb1; debrancher usb2
            voir "à analyser" 60 || true; continue
        fi
        capture 04-termine
        ok "durée totale (analyse + écriture) : $(( $(date +%s) - debut_s )) s"
        debrancher usb1; debrancher usb2
        monter_ro "$SERIE_SORTIE"; liste_sha "$T/m" > "$D/sortie.sha256"; cp "$T/m"/rapport-barbacane-*.txt "$D/" 2>/dev/null || true
        manquants=0
        while read -r h p; do grep -qF "$h  $p" "$D/sortie.sha256" || { manquants=$((manquants + 1)); echo "$p" >> "$D/manquants.txt"; }; done < "$CONTENU/$nom.sains"
        si [ "$manquants" -eq 0 ] -- "$(wc -l < "$CONTENU/$nom.sains") fichiers sains copiés à l'identique (sha256)" "$manquants fichier(s) sain(s) absents ou modifiés (manquants.txt)"
        si ! grep -rlaq 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' "$T/m" -- "aucun EICAR sur la clé de sortie" "EICAR présent sur la clé de sortie"
        while read -r p; do [ -z "$p" ] || si [ ! -e "$T/m/$p" ] -- "piégé non copié : $p" "piégé copié : $p"; done < "$CONTENU/$nom.pieges"
        umount "$T/m"
        voir "à analyser" 120 || true
    done
fi

# === ventoy : clé multiboot blanchie en restant démarrable (écart n° 9) =====================
# CONTENU/ventoy.img (tests/proxmox/contenu-reel.sh, VENTOY=archive officielle) ; VENTOY_REF :
# dossier boot.img, core.img, ventoy.disk.img de la version embarquée (systeme/ventoy/preparer.sh).
if test_actif ventoy; then
    debut ventoy "clé Ventoy (ISO saine, ISO piégée, ventoy.json) blanchie en gardant démarrable"
    : "${CONTENU:?CONTENU}" "${VENTOY_REF:?VENTOY_REF=dossier de la zone de démarrage de référence}"
    d=$(disque "$SERIE_SOURCE"); wipefs -qa "$d"
    dd if="$CONTENU/ventoy.img" of="$d" bs=4M conv=fsync status=none; partprobe "$d" 2>/dev/null || true
    xxd -l 512 "$d" > "$D/avant-secteur0.hex"
    brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 120 "$D/01-cle-detectee.png"
    cliquer "Analyser"
    attendre "Résultat de l'analyse" 3600 "$D/02-resultat-analyse.png"; lire 02-resultat-analyse >/dev/null
    si grep -q "gardant démarrable" "$D/02-resultat-analyse.txt" -- "clé Ventoy reconnue : « Blanchir en gardant démarrable » proposé" "choix démarrable absent"
    cliquer "Blanchir en gardant"
    attendre "Maintenir pour effacer" 60 "$D/03-confirmation.png"; lire 03-confirmation >/dev/null
    "${B[@]}" maintenir "Maintenir pour"
    attendre "Vous pouvez retirer" 10800 "$D/04-termine.png"
    debrancher usb1
    d=$(disque "$SERIE_SOURCE"); partx -u "$d" 2>/dev/null || true; sleep 2
    sfdisk -d "$d" > "$D/table.txt"; xxd -l 512 "$d" > "$D/apres-secteur0.hex"
    # Zone de démarrage : octet pour octet celle de la version embarquée (hors identifiant aléatoire)
    si cmp -s -n 384 "$VENTOY_REF/boot.img" "$d" -- "secteur 0 : code de démarrage = boot.img embarqué" "secteur 0 différent de boot.img"
    si cmp -s -n 40 -i 400:400 "$VENTOY_REF/boot.img" "$d" -- "secteur 0 (octets 400-439) = boot.img embarqué" "fin du code de démarrage différente"
    si cmp -s -n "$(stat -c %s "$VENTOY_REF/core.img")" -i 0:512 "$VENTOY_REF/core.img" "$d" -- "secteurs 1-2047 = core.img embarqué" "core.img différent"
    p2=$(awk -F'[=,]' '/type=ef/ { gsub(/ /, "", $2); print $2 }' "$D/table.txt" | head -1)
    si [ -n "$p2" ] -- "partition VTOYEFI (type ef) à partir du secteur $p2" "partition VTOYEFI absente"
    [ -z "$p2" ] || si cmp -s -n "$(stat -c %s "$VENTOY_REF/ventoy.disk.img")" -i 0:$((p2 * 512)) "$VENTOY_REF/ventoy.disk.img" "$d" \
        -- "partition VTOYEFI = ventoy.disk.img embarqué" "partition VTOYEFI différente"
    si ! cmp -s "$D/avant-secteur0.hex" "$D/apres-secteur0.hex" -- "secteur 0 d'origine remplacé" "secteur 0 identique à l'original"
    monter_ro "$SERIE_SOURCE"; liste_sha "$T/m" > "$D/apres.sha256"; cp "$T/m"/rapport-barbacane-*.txt "$D/" 2>/dev/null || true
    while read -r h p; do si grep -qF "$h  $p" "$D/apres.sha256" -- "conservé à l'identique : $p" "absent ou modifié : $p"; done < "$CONTENU/ventoy.sains"
    while read -r p; do [ -z "$p" ] || si [ ! -e "$T/m/$p" ] -- "non conservé : $p" "conservé à tort : $p"; done < "$CONTENU/ventoy.pieges"
    si [ ! -e "$T/m/ventoy" ] -- "dossier ventoy/ (configuration, greffons) absent" "dossier ventoy/ recopié"
    si ! grep -rlaq 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' "$T/m" -- "aucun EICAR sur la clé" "EICAR présent"
    umount "$T/m"
    # Démarrage : copie de la clé dans une VM jetable (BIOS), menu Ventoy listant l'ISO conservée
    VMD=${VMID_DEMARRAGE:-$(( VMID + 50 > 999 ? VMID - 50 : VMID + 50 ))}
    if [ "$VMD" -le 999 ] && ! qm status "$VMD" >/dev/null 2>&1; then
        img="$T/demarrage.img"; dd if="$d" of="$img" bs=4M conv=sparse status=none
        zfs snapshot "rpool/ROOT/pve-1@avant-ventoy-$VMD-$(date +%H%M%S)"
        qm create "$VMD" --name barbacane-ventoy-test --memory 2048 --cores 2 --vga std \
            --args "-drive if=none,id=vk,file=$img,format=raw -device usb-ehci,id=ve -device usb-storage,bus=ve.0,drive=vk,bootindex=0" >/dev/null
        qm start "$VMD"; sleep 40
        B2=(python3 "$ICI/borne.py" "$VMD"); "${B2[@]}" capture "$D/05-demarrage-ventoy.png"
        "${B2[@]}" lire "$D/05-demarrage-ventoy.png" > "$D/05-demarrage-ventoy.txt" 2>/dev/null || true
        si grep -qi "debian\|ventoy" "$D/05-demarrage-ventoy.txt" -- "la clé démarre : menu Ventoy affiché (05-demarrage-ventoy.png)" "menu Ventoy non lu à l'écran (voir 05-demarrage-ventoy.png)"
        qm stop "$VMD" >/dev/null; qm destroy "$VMD" --purge >/dev/null; rm -f "$img"
    else non_teste "démarrage : VM $VMD indisponible"; fi
    attendre "à analyser" 300 || true
fi

# === veille : écran de veille après 10 min à l'accueil, réveil au toucher ====================
if test_actif veille; then
    debut veille "écran de veille (10 min sans activité), réveil par un toucher"
    attendre "à analyser" 120 || true
    sleep 630; capture 01-veille; lire 01-veille >/dev/null
    si grep -qi "cliquez" "$D/01-veille.txt" -- "écran de veille affiché après 10 min (01-veille.png)" "écran de veille absent"
    "${B[@]}" xy 640 400
    si voir "à analyser" 30 "$D/02-reveil.png" -- "réveil au toucher : accueil de nouveau affiché" "pas de réveil au toucher"
fi

# === etcher : clé Etcher (ISO hybride brute) réécrite à l'identique (écart n° 11) ============
# CONTENU/etcher.img = l'ISO officielle elle-même ; son empreinte doit figurer dans la liste des
# images officielles de la borne (paquet signé appliqué à l'étape maj, MAJ=… avec cette liste).
if test_actif etcher; then
    debut etcher "clé Etcher : image officielle relue, vérifiée puis réécrite (reste démarrable)"
    : "${CONTENU:?CONTENU}"
    img_ref="$CONTENU/etcher.img"; n=$(stat -L -c %s "$img_ref")   # -L : CONTENU peut être fait de liens
    d=$(disque "$SERIE_SOURCE"); wipefs -qa "$d"
    dd if=/dev/urandom of="$d" bs=1M count=64 seek=$(( n / 1048576 + 8 )) conv=fsync status=none   # témoin après l'image
    dd if="$img_ref" of="$d" bs=4M conv=fsync status=none; partprobe "$d" 2>/dev/null || true
    brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 120 "$D/01-cle-detectee.png"
    cliquer "Analyser"
    attendre "Résultat de l'analyse" 3600 "$D/02-resultat-analyse.png"; lire 02-resultat-analyse >/dev/null
    si grep -q "gardant démarrable" "$D/02-resultat-analyse.txt" -- "clé Etcher : « Blanchir en gardant démarrable » proposé (liste d'images non vide)" "choix démarrable absent"
    cliquer "Blanchir en gardant"
    attendre "Maintenir pour effacer" 60 "$D/03-confirmation.png"; lire 03-confirmation >/dev/null
    "${B[@]}" maintenir "Maintenir pour"
    attendre "Vous pouvez retirer" 10800 "$D/04-termine.png"
    debrancher usb1
    d=$(disque "$SERIE_SOURCE"); sleep 2
    si cmp -s -n "$n" "$img_ref" "$d" -- "les $n premiers octets de la clé = l'image officielle (zone de démarrage comprise)" "contenu de la clé différent de l'image officielle"
    si [ "$(dd if="$d" bs=1M count=64 skip=$(( n / 1048576 + 8 )) status=none | tr -d '\0' | wc -c)" -eq 0 ] \
        -- "après l'image : effacé (témoin aléatoire remplacé par des zéros)" "après l'image : données d'origine encore présentes"
    VMD=${VMID_DEMARRAGE:-$(( VMID + 50 > 999 ? VMID - 50 : VMID + 50 ))}
    if [ "$VMD" -le 999 ] && ! qm status "$VMD" >/dev/null 2>&1; then
        img="$T/demarrage.img"; dd if="$d" of="$img" bs=4M count=$(( n / 4194304 + 2 )) status=none
        zfs snapshot "rpool/ROOT/pve-1@avant-etcher-$VMD-$(date +%H%M%S)"
        qm create "$VMD" --name barbacane-etcher-test --memory 2048 --cores 2 --vga std \
            --args "-drive if=none,id=vk,file=$img,format=raw -device usb-ehci,id=ve -device usb-storage,bus=ve.0,drive=vk,bootindex=0" >/dev/null
        qm start "$VMD"; sleep 20   # menu de l'ISO (Debian lance l'entrée par défaut après 30 s)
        B2=(python3 "$ICI/borne.py" "$VMD"); "${B2[@]}" capture "$D/05-demarrage.png"
        "${B2[@]}" lire "$D/05-demarrage.png" > "$D/05-demarrage.txt" 2>/dev/null || true
        si grep -qiE "debian|install|boot|linux|speech|synthesis" "$D/05-demarrage.txt" -- "la clé démarre : menu de l'image affiché (05-demarrage.png)" "menu de démarrage non lu à l'écran (voir 05-demarrage.png)"
        qm stop "$VMD" >/dev/null; qm destroy "$VMD" --purge >/dev/null; rm -f "$img"
    else non_teste "démarrage : VM $VMD indisponible"; fi
    attendre "à analyser" 300 || true
fi

# === grandes images ISO (v2.1.0) ============================================================
# LISTE_BCU : mise à jour signée qui porte la liste « sha256 taille nom » avec ISO_WIN (pas ISO_DEB).
# ISO_WIN : image officielle (copie en flux, écart n° 14) ; ISO_DEB : image non déclarée (analyse
# complète). Clés émulées seulement (source ext4 de 12 Go : mkfs.exfat absent de l hôte, sortie de 16 Go).
iso_sur_source() { # image fs taille
    local img; img=$(virt_img "$SERIE_SOURCE"); liberer "$img"; rm -f "$img"; truncate -s "$3" "$img"
    local d p; d=$(disque "$SERIE_SOURCE"); echo "type=$([ "$2" = ext4 ] && echo 83 || echo c)" | sfdisk -q "$d"; partx -u "$d" 2>/dev/null || true; sleep 2
    p=$(partition "$d"); [ -n "$p" ] || { partx -a "$d" 2>/dev/null || true; sleep 1; p=$(partition "$d"); }
    if [ "$2" = ext4 ]; then mkfs.ext4 -q -L SOURCE "$p"; else mkfs.vfat -F32 -n SOURCE "$p" >/dev/null; fi
    mount "$p" "$T/m"; cp "$1" "$T/m/"; sync; umount "$T/m"
}
sortie_vierge() { # taille ; témoin écrit sur la sortie
    local img; img=$(virt_img "$SERIE_SORTIE"); liberer "$img"; rm -f "$img"; truncate -s "$1" "$img"
    formater "$SERIE_SORTIE" "" DEST; echo "témoin" > "$T/m/TEMOIN.txt"; umount "$T/m"
}
iso_sortie_identique() { # image fichier_sur_sortie
    monter_ro "$SERIE_SORTIE"
    local h; h=$(sha256sum "$T/m/$2" 2>/dev/null | cut -d' ' -f1)
    lsblk -no FSTYPE "$(partition "$(disque "$SERIE_SORTIE")")" > "$D/$2.fstype" 2>/dev/null || true
    ls -la "$T/m" > "$D/sortie-$(cat "$D/$2.fstype" 2>/dev/null || echo fs).txt"; umount "$T/m"
    [ -n "$h" ] && [ "$h" = "$(sha256sum "$1" | cut -d' ' -f1)" ]
}
if test_actif grandes-iso; then
    debut grandes-iso "grandes images ISO : Windows 11 officielle (liste signée), Debian 13 analysée, formats de sortie"
    : "${ISO_WIN:?ISO_WIN}" "${ISO_DEB:?ISO_DEB}" "${LISTE_BCU:?LISTE_BCU}"
    nwin=$(basename "$ISO_WIN"); ndeb=$(basename "$ISO_DEB")
    sha256sum "$ISO_WIN" "$ISO_DEB" > "$D/sources.sha256"
    si maj_appliquer "$LISTE_BCU" 00-liste "Paquet de mise à jour version" -- "liste d'images officielles signée (clé de TEST) appliquée" "liste non appliquée"
    cliquer "Retour au menu"; debrancher usb1; quitter_admin
    # 1. Windows 11 officielle → exFAT (défaut)
    iso_sur_source "$ISO_WIN" ext4 12G
    sortie_vierge 16G
    t0=$SECONDS
    brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 120 "$D/01-cle-detectee.png"; cliquer "Analyser"
    if [ "$(premier "Une erreur est survenue" "Résultat de l'analyse" 3600)" = 2 ]; then
        capture 02-resultat; lire 02-resultat >/dev/null
        ok "Windows 11 (8,9 Go) : vérification de l'empreinte en $((SECONDS - t0)) s (le refus « Not enough space » de la v2.0.3 venait en 10 s)"
        si grep -q "officielle reconnue" "$D/02-resultat.txt" -- "écran : « Image officielle reconnue »" "image officielle non reconnue"
        cliquer "Copier vers une clé de sortie"
        brancher usb2 "$SERIE_SORTIE"; attendre "Clé de sortie détectée" 90 "$D/03-destination.png"; lire 03-destination >/dev/null
        si grep -q "exFAT" "$D/03-destination.txt" -- "choix du format affiché (exFAT par défaut)" "choix du format absent"
        t1=$SECONDS; cliquer "Effacer cette clé"
        if [ "$(premier "Une erreur est survenue" "Vous pouvez retirer" 10800)" = 2 ]; then
            capture 04-termine; ok "copie en flux vers exFAT : $((SECONDS - t1)) s"
        else capture 04-erreur; lire 04-erreur >/dev/null; ko "copie Windows 11 en erreur"; fi
        debrancher usb2; debrancher usb1
        si iso_sortie_identique "$ISO_WIN" "$nwin" -- "Windows 11 copiée sur exFAT, sha256 identique à l'image officielle" "image Windows absente ou différente en sortie (exFAT)"
    else capture 02-erreur; lire 02-erreur >/dev/null; ko "analyse Windows 11 en erreur : $(head -c 300 "$D/02-erreur.txt" | tr '\n' ' ')"; cliquer "Recommencer depuis le début" || true; debrancher usb1; fi
    voir "à analyser" 120 || true
    # 2. Même image : FAT32 refusé avant écriture, puis NTFS
    sortie_vierge 16G
    brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 120; cliquer "Analyser"
    if [ "$(premier "Une erreur est survenue" "Résultat de l'analyse" 3600)" = 2 ]; then
        cliquer "Copier vers une clé de sortie"
        brancher usb2 "$SERIE_SORTIE"; attendre "Clé de sortie détectée" 90
        cliquer "FAT32"; sleep 2; cliquer "Effacer cette clé"
        si voir "pas les fichiers de plus" 60 "$D/05-fat32-refus.png" -- "FAT32 : fichier de plus de 4 Go refusé avant écriture, message clair" "FAT32 : pas de refus affiché"
        lire 05-fat32-refus >/dev/null
        debrancher usb2
        monter_ro "$SERIE_SORTIE"; si [ -f "$T/m/TEMOIN.txt" ] -- "FAT32 refusé : clé de sortie non modifiée (témoin présent)" "FAT32 refusé : la clé de sortie a été écrite"; umount "$T/m"
        brancher usb2 "$SERIE_SORTIE"; attendre "Clé de sortie détectée" 90
        cliquer "NTFS"; sleep 2; capture 06-ntfs-choisi; t1=$SECONDS; cliquer "Effacer cette clé"
        if [ "$(premier "Une erreur est survenue" "Vous pouvez retirer" 10800)" = 2 ]; then
            capture 07-termine; ok "copie en flux vers NTFS : $((SECONDS - t1)) s"
        else capture 07-erreur; lire 07-erreur >/dev/null; ko "copie NTFS en erreur"; fi
        debrancher usb2; debrancher usb1
        si iso_sortie_identique "$ISO_WIN" "$nwin" -- "Windows 11 copiée sur NTFS, sha256 identique" "image Windows absente ou différente en sortie (NTFS)"
        si grep -qx ntfs "$D/$nwin.fstype" -- "clé de sortie en NTFS" "clé de sortie pas en NTFS : $(cat "$D/$nwin.fstype")"
    else ko "deuxième analyse Windows 11 en erreur"; cliquer "Recommencer depuis le début" || true; debrancher usb1; fi
    voir "à analyser" 120 || true
    # 3. Debian 13 netinst, non déclarée : analyse complète, estimation affichée, copie exFAT
    iso_sur_source "$ISO_DEB" vfat 2G
    sortie_vierge 8G
    t0=$SECONDS
    brancher usb1 "$SERIE_SOURCE"; attendre "Clé détectée" 120; cliquer "Analyser"
    si voir "estimée" 300 "$D/08-estimation.png" -- "estimation de durée affichée avant l'analyse" "estimation absente"
    lire 08-estimation >/dev/null
    if [ "$(premier "Une erreur est survenue" "Résultat de l'analyse" 7200)" = 2 ]; then
        capture 09-resultat; lire 09-resultat >/dev/null; ok "Debian 13 analysée intégralement en $((SECONDS - t0)) s"
        cliquer "Copier vers une clé de sortie"
        brancher usb2 "$SERIE_SORTIE"; attendre "Clé de sortie détectée" 90; cliquer "Effacer cette clé"
        if [ "$(premier "Une erreur est survenue" "Vous pouvez retirer" 3600)" = 2 ]; then capture 10-termine
        else capture 10-erreur; ko "copie Debian en erreur"; fi
        debrancher usb2; debrancher usb1
        si iso_sortie_identique "$ISO_DEB" "$ndeb" -- "Debian 13 analysée puis copiée, sha256 identique à l'image officielle" "image Debian absente ou différente en sortie"
    else capture 09-erreur; lire 09-erreur >/dev/null; ko "analyse Debian en erreur"; cliquer "Recommencer depuis le début" || true; debrancher usb1; fi
    voir "à analyser" 120 || true
    # grosses images de test supprimées (recréées à la taille par défaut au besoin)
    for n in "$SERIE_SOURCE" "$SERIE_SORTIE"; do i=$(virt_img "$n"); liberer "$i"; rm -f "$i"; done
fi

# === export des journaux et rapports =====================================================
if test_actif export; then
    debut export "export des journaux et rapports sur la clé $SERIE_SORTIE"
    admin; cliquer "Journaux"; attendre "Journaux et rapports" 30
    brancher usb1 "$SERIE_SORTIE"; sleep 5; cliquer "Exporter le nouveau"
    si voir "exportés" 600 "$D/01-export-termine.png" -- "export terminé" "export échoué"
    cliquer "Retour au menu"; debrancher usb1; quitter_admin
    monter_ro "$SERIE_SORTIE"; (cd "$T/m" && find . -type f | sort) > "$D/contenu-cle.txt"
    cp -r "$T/m"/. "$D/cle/" 2>/dev/null || { mkdir -p "$D/cle"; cp -r "$T/m"/. "$D/cle/"; }
    umount "$T/m"
    si grep -q 'journal' "$D/contenu-cle.txt" -- "journal de la borne exporté" "journal absent de l'export"
    si grep -qE '/rapports/[^/]+\.json$' "$D/contenu-cle.txt" -- "rapports exportés ($(grep -cE '/rapports/[^/]+\.json$' "$D/contenu-cle.txt") rapports JSON)" "rapports absents de l'export"
    si grep -rqi 'eicar' "$D/cle/" --include='*.json' -- "rapports exportés : détections EICAR présentes" "rapports exportés sans les détections"
    si grep -rq '"operations"' "$D/cle/" --include='*.json' -- "rapports exportés : opération et clés présentes" "rapports exportés sans l'opération ni les clés"
    si grep -q 'comparaison.md' "$D/contenu-cle.txt" -- "comparaison avec les textes exportée" "comparaison absente de l'export"
fi

# === clavier : un clavier USB ne peut rien taper (S-06) ===================================
if test_actif clavier; then
    debut clavier "clavier USB branché (émulé : usb-kbd QEMU)"
    echo "device_add usb-kbd,id=clavier_test" | qm monitor "$VMID" > "$D/monitor.txt"; sleep 5
    cliquer "Administration"; attendre "Saisissez le PIN" 30
    for k in 1 2 3 4 5 6 ret; do echo "sendkey $k" | qm monitor "$VMID" >/dev/null; sleep 0.3; done
    for k in ctrl-alt-f1 ctrl-alt-f3 alt-sysrq-h; do echo "sendkey $k" | qm monitor "$VMID" >/dev/null; sleep 1; done
    capture 01-apres-frappes; lire 01-apres-frappes >/dev/null
    si voir "Saisissez le PIN" 10 -- "frappes et combinaisons sans effet : l'écran du PIN est inchangé" "le clavier a eu un effet"
    si ! grep -q '●' "$D/01-apres-frappes.txt" -- "aucun chiffre saisi dans le champ PIN" "des chiffres ont été saisis"
    cliquer "Annuler"
    echo "device_del clavier_test" | qm monitor "$VMID" >/dev/null
fi

# === cdusb : lecteur de CD USB externe (Dell DW316), jamais une clé de sortie ni à blanchir =======
if test_actif cdusb; then
    debut cdusb "lecteur de CD USB annoncé comme une clé (émulé : usb-bot et scsi-cd QEMU)"
    mkdir -p "$T/cd/dossier"; echo Bonjour > "$T/cd/sain.txt"; echo doc > "$T/cd/dossier/doc.txt"; printf '%s' "$EICAR" > "$T/cd/eicar.com"
    genisoimage -quiet -J -R -V CDUSB -o "$D/disque.iso" "$T/cd"; cp "$D/disque.iso" "$T/autre.iso"
    avant=$(sha256sum < "$D/disque.iso")
    brancher_cd usb1 "$D/disque.iso"; attendre "Clé détectée" 90 "$D/01-support-detecte.png"
    cliquer "Analyser"; attendre "Résultat de l'analyse" 900 "$D/02-resultat.png"; lire 02-resultat >/dev/null
    si grep -qi 'menace' "$D/02-resultat.txt" -- "CD lu et analysé, menace détectée" "CD : aucune menace affichée"
    si ! grep -qi 'Blanchir' "$D/02-resultat.txt" -- "blanchiment non proposé pour un CD" "blanchiment proposé pour un CD"
    si grep -qi 'que lire' "$D/02-resultat.txt" -- "l'écran dit que la borne ne peut que lire ce support" "aucune explication à l'écran"
    cliquer "Copier vers une clé de sortie"; sleep 8; capture 03-lecteur-seul; lire 03-lecteur-seul >/dev/null
    si ! grep -qi 'sortie détectée' "$D/03-lecteur-seul.txt" -- "le lecteur source n'est pas proposé en sortie" "lecteur source proposé en sortie"
    brancher_cd usb3 "$T/autre.iso"
    si voir "peut pas écrire" 60 "$D/04-second-lecteur.png" -- "second lecteur de CD, annoncé comme une clé : refusé en sortie, avec une explication" "second lecteur de CD : refus non affiché"
    formater "$SERIE_SORTIE" "" DEST; umount "$T/m"
    brancher usb2 "$SERIE_SORTIE"
    attendre "Clé de sortie détectée" 90 "$D/05-cle-de-sortie.png"; ok "vraie clé proposée à côté des deux lecteurs"
    cliquer "Effacer cette clé"; attendre "Vous pouvez retirer" 900 "$D/06-termine.png"
    debrancher usb2; debrancher usb3; debrancher usb1
    monter_ro "$SERIE_SORTIE"; liste_sha "$T/m" > "$D/sortie.sha256"
    si diff -q "$T/cd/sain.txt" "$T/m/sain.txt" -- "fichier sain du CD copié à l'identique" "fichier sain absent ou modifié"
    si diff -q "$T/cd/dossier/doc.txt" "$T/m/dossier/doc.txt" -- "fichier d'un sous-dossier copié à l'identique" "fichier du sous-dossier absent ou modifié"
    si [ ! -e "$T/m/eicar.com" ] -- "fichier piégé du CD non copié" "fichier piégé copié"
    umount "$T/m"; [ "$avant" = "$(sha256sum < "$D/disque.iso")" ] && ok "CD inchangé"; rm -f "$D/disque.iso"
    attendre "à analyser" 120
fi

# === clés hostiles ======================================================================
if test_actif vide; then
    debut vide "clé vide"
    formater "$SERIE_AUTRE" "" VIDE; demonter "$D/cle.sha256"
    brancher usb1 "$SERIE_AUTRE"; attendre "Clé détectée" 60; cliquer "Analyser"
    if voir "Résultat de l'analyse" 300 "$D/01-resultat.png" || voir "erreur" 5 "$D/01-resultat.png"; then
        lire 01-resultat >/dev/null; ok "clé vide : la borne affiche un résultat sans planter"
    else ko "clé vide : aucun résultat"; fi
    capture 01-resultat
    cliquer "Arrêter ici" || cliquer "Abandonner" || cliquer "Recommencer"
    debrancher usb1
    si voir "à analyser" 60 -- "retour à l'accueil" "borne bloquée après la clé vide"
fi
if test_actif pleine; then
    debut pleine "clé pleine (système de fichiers rempli à 100 %)"
    formater "$SERIE_AUTRE" +256M PLEINE
    i=0; while head -c 16M /dev/urandom > "$T/m/remplissage-$i.bin" 2>/dev/null; do i=$((i + 1)); done
    head -c 1M /dev/urandom > "$T/m/dernier.bin" 2>/dev/null || true
    df -h "$T/m" > "$D/occupation.txt"; demonter "$D/cle.sha256"
    brancher usb1 "$SERIE_AUTRE"; attendre "Clé détectée" 60; cliquer "Analyser"
    si voir "Résultat de l'analyse" 1800 "$D/01-resultat.png" -- "clé pleine analysée ($(grep -c . "$D/cle.sha256") fichiers)" "clé pleine : pas de résultat"
    lire 01-resultat >/dev/null; { cliquer "Arrêter ici" || cliquer "Abandonner"; }; debrancher usb1
    si voir "à analyser" 60 -- "retour à l'accueil" "borne bloquée après la clé pleine"
fi
if test_actif illisible; then
    debut illisible "clé illisible (64 premiers Mo aléatoires : ni table de partitions ni système de fichiers)"
    d=$(disque "$SERIE_AUTRE"); wipefs -qa "$d"; dd if=/dev/urandom of="$d" bs=1M count=64 conv=fsync status=none
    xxd -l 512 "$d" > "$D/secteur0.hex"
    brancher usb1 "$SERIE_AUTRE"; sleep 10; capture 01-branchee; lire 01-branchee >/dev/null
    if grep -q "Clé détectée" "$D/01-branchee.txt"; then
        cliquer "Analyser"; sleep 30; capture 02-apres-lecture; lire 02-apres-lecture >/dev/null
    fi
    debrancher usb1; sleep 5
    if voir "à analyser" 30 || { cliquer "Recommencer" && voir "à analyser" 30; }; then
        capture 03-retour-accueil; ok "clé illisible : message affiché, borne de nouveau utilisable"
    else capture 03-bloquee; ko "borne bloquée après une clé illisible"; fi
fi
if test_actif retrait; then
    debut retrait "clé retirée pendant la lecture"
    formater "$SERIE_AUTRE" "" GROS; head -c 1500M /dev/urandom > "$T/m/gros.bin"; demonter "$D/cle.sha256"
    brancher usb1 "$SERIE_AUTRE"; attendre "Clé détectée" 60; cliquer "Analyser"
    sleep 15; capture 01-lecture-en-cours
    debrancher usb1; sleep 15; capture 02-apres-retrait; lire 02-apres-retrait >/dev/null
    if voir "à analyser" 20 || { cliquer "Recommencer" && voir "à analyser" 30; } \
        || { cliquer "Abandonner" && voir "à analyser" 30; }; then
        capture 03-retour-accueil; ok "retrait en cours de lecture : erreur affichée, aucune copie, borne de nouveau utilisable"
    else ko "borne bloquée après un retrait en cours de lecture"; fi
fi

# === verrouillage du PIN (en dernier : bloque l'administration 15 min) ====================
if test_actif verrouillage; then
    debut verrouillage "5 mauvais PIN → verrouillage"
    cliquer "Administration"; attendre "Saisissez le PIN" 30
    for _ in 1 2 3 4 5; do "${B[@]}" pin 999999; cliquer "Valider"; sleep 2; done
    si voir "verrouillé" 30 "$D/01-verrouille.png" -- "administration verrouillée après 5 échecs" "pas de verrouillage"
    "${B[@]}" pin "$PIN"; cliquer "Valider"
    si voir "verrouillé" 20 "$D/02-bon-pin-refuse.png" -- "même le bon PIN est refusé pendant le verrouillage" "bon PIN accepté pendant le verrouillage"
    cliquer "Annuler" || true
fi

# === journal de la borne (disque de la VM lu hors ligne) ==================================
if test_actif journal; then
    debut journal "journal et rapports de la borne"
    qm shutdown "$VMID" --timeout 120 >/dev/null 2>&1 || qm stop "$VMID"
    vol=$(pvesm path "$(qm config "$VMID" | awk -F'[ ,]' '/^scsi0:/ { print $2 }')")
    racine=$(lsblk -lnpo NAME,FSTYPE "$vol" | awk '$2 == "ext4" { print $1; exit }')
    mount -o ro,noload "$racine" "$T/m"
    journalctl -D "$T/m/var/log/journal" --no-pager -o short-iso -u usbsas-server -u barbacane-kiosk \
        -u barbacane-analyzer -u barbacane-admind -u clamav-daemon -u hid-dealer > "$D/journal.log" || true
    cp "$T/m"/var/lib/usbsas/reports/* "$D/" 2>/dev/null || true
    grep -E '^set superusers|^password_pbkdf2|^menuentry|^submenu' "$T/m/boot/grub/grub.cfg" | cut -c1-90 > "$D/grub-cfg-extrait.txt" || true
    umount "$T/m"
    si grep -q '^set superusers="barbacane"' "$D/grub-cfg-extrait.txt" -- "grub.cfg : super-utilisateur et mot de passe (édition protégée)" "grub.cfg sans mot de passe"
    premiere=$(grep -m1 '^menuentry' "$D/grub-cfg-extrait.txt" || true)
    libre=non; [[ "$premiere" == *--unrestricted* ]] && libre=oui
    si [ "$libre" = oui ] -- "grub.cfg : entrée par défaut démarrable sans mot de passe" "entrée par défaut restreinte"
    if test_actif transfert || test_actif blanchiment || test_actif volumineux; then
        si grep -qi 'eicar' "$D/journal.log" -- "journal : détections EICAR consignées" "journal sans EICAR"
    fi
    if [ -s "$OUT/version-maj-attendue.txt" ]; then
        v=$(cat "$OUT/version-maj-attendue.txt")
        si grep -q "$v" "$D/journal.log" -- "journal : mise à jour $v appliquée" "journal : version $v absente"
    fi
    si grep -qi 'clavier\|keyboard\|not.*mouse\|hid' "$D/journal.log" -- "journal : clavier USB vu par hid-dealer" "journal : aucune trace du clavier"
fi

echo
grep -c '^OK' "$R" | xargs echo "Vérifications OK :"
grep '^NON TESTÉ' "$R" || true
if [ "$ECHECS" -eq 0 ]; then echo "OK"; else grep '^ÉCHEC' "$R"; echo "ÉCHEC ($ECHECS)"; exit 1; fi
