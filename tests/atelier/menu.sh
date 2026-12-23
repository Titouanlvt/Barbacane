#!/bin/bash
# Atelier (systeme/atelier.sh) et kit sans Internet (systeme/kit/installer.sh), conduits au clavier dans
# tmux : clé de signature, ISO, copie sur une clé USB (disque loop), préparation du kit, installation du
# kit, puis ISO du serveur sur le poste installé. Constructions, apt et réseau sont simulés : ce banc
# vérifie le menu et les options transmises, pas les ISO (tests/iso/). Rien n'est modifié sur la machine :
# espace de montage privé, dossiers système masqués.
# Usage : tests/atelier/menu.sh [DOSSIER_CAPTURES]   root ; tmux dialog python3 openssl minisign xorriso
set -Eeuo pipefail
[ "$(id -u)" -eq 0 ] || { echo "à lancer en root" >&2; exit 2; }
if [ "${ATELIER_BANC:-}" != 1 ]; then ATELIER_BANC=1 exec unshare -m --propagation private "$0" "$@"; fi
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
CAPTURES=${1:-}
W=$(mktemp -d); X=(tmux -f /dev/null -S "$W/tmux")
CLE=''
# shellcheck disable=SC2317,SC2329  # appelée par trap
fin() { "${X[@]}" kill-server 2>/dev/null || true; [ -z "$CLE" ] || losetup -d "$CLE" || true; cd /; umount "$W/usb" 2>/dev/null || true; umount -R /opt /run/barbacane-atelier /usr/local/sbin /usr/local/bin /etc/os-release 2>/dev/null || true; rm -rf --one-file-system "${W:?}"; }
trap fin EXIT
trap 'echo "ÉCHEC ligne $LINENO" >&2; "${X[@]}" capture-pane -p -t a >&2 || true' ERR

# ------------------------------------------------------------------ machine simulée
mkdir -p "$W"/{bin,commande,opt,run,depot,maison,suivi}
truncate -s 64M "$W/cle.img"; mkfs.ext4 -q "$W/cle.img"; CLE=$(losetup -f --show "$W/cle.img")
printf 'PRETTY_NAME="Debian 13"\nVERSION_CODENAME=trixie\n' > "$W/os-release"
cat > "$W/bin/lsblk" <<FIN
#!/bin/bash
case "\$*" in
    -dJo*) echo '{"blockdevices":[{"path":"$CLE","size":"64M","model":"Cle de test","tran":"usb","type":"disk"},
        {"path":"/dev/sda","size":"500G","model":"Interne","tran":"sata","type":"disk"}]}' ;;
    *PATH,FSTYPE*) echo "$CLE ext4" ;; # sans udev (conteneur), lsblk ne voit pas le format
    *) exec /usr/bin/lsblk "\$@" ;;
esac
FIN
# apt et dpkg-query : tout est « installé », rien n'est touché.
printf '#!/bin/bash\necho "apt-get $*" >> %q\n' "$W/apt" > "$W/bin/apt-get"
printf '#!/bin/bash\necho "install ok installed"\n' > "$W/bin/dpkg-query"
# shellcheck disable=SC2016  # développé par le script simulé
printf '#!/bin/bash\nmkdir -p "$3/var/cache/apt/archives"; echo x > "$3/var/cache/apt/archives/dialog_1_amd64.deb"\n' > "$W/bin/debootstrap"
printf '#!/bin/bash\nexit 0\n' > "$W/bin/chroot"
printf '#!/bin/bash\necho "Package: dialog"\n' > "$W/bin/dpkg-scanpackages"
cat > "$W/bin/wget" <<'FIN'
#!/bin/bash
case "$3" in
    */SHA256SUMS) printf '%s  debian-13.9.0-amd64-netinst.iso\n' "$(echo netinst | sha256sum | cut -d' ' -f1)" > "$3" ;;
    *) echo netinst > "$3" ;;
esac
FIN
# Dépôt minimal : vrais menu et installeur, scripts de construction simulés qui notent leurs options.
mkdir -p "$W"/depot/{systeme/{iso,kit,mkosi/paquets},serveur/iso,borne/update,target/release}
cp "$SRC/systeme/atelier.sh" "$W/depot/systeme/"; cp "$SRC/systeme/kit/installer.sh" "$W/depot/systeme/kit/"
cp "$SRC"/borne/update/barbacane-update-{keygen,prepare} "$W/depot/borne/update/"
for b in passerelle registre syslog web audit cles maj-serveur; do echo "$b" > "$W/depot/target/release/barbacane-$b"; done
cat > "$W/depot/systeme/iso/build-iso.sh" <<FIN
#!/bin/bash
echo "\$(basename "\$0") \$*" >> "$W/options"
while [ \$# -gt 0 ]; do [ "\$1" = --sortie ] && S=\$2; shift; done
for i in 1 2 3 4 5 6; do echo "[\$i/6] Étape \$i"; sleep "\$(cat "$W/lenteur")"; done
t=\$(mktemp -d); mkdir -p "\$t/barbacane/debs"
for p in usbsas-server usbsas-hid barbacane; do echo p > "\$t/barbacane/debs/\${p}_1_amd64.deb"; done
xorriso -as mkisofs -quiet -R -o "\$S" -graft-points /barbacane="\$t/barbacane" 2>/dev/null
echo "ISO simulée prête"; echo "  fichier  : \$S"
FIN
cp "$W/depot/systeme/iso/build-iso.sh" "$W/depot/serveur/iso/build-iso-serveur.sh"
# shellcheck disable=SC2016  # développé par le script simulé
printf '#!/bin/bash\nmkdir -p "$1"; echo base > "$1/main.cvd"\n' > "$W/depot/systeme/iso/base-clamav.sh"
echo 'echo "  compte   : barbadmin, mot de passe initial SECRET-TEST"' >> "$W/depot/serveur/iso/build-iso-serveur.sh"
echo 0 > "$W/lenteur"
chmod +x "$W"/bin/* "$W"/depot/{systeme,serveur}/iso/*.sh
printf 'target/\n' > "$W/depot/.gitignore"
git -C "$W/depot" init -q; git -C "$W/depot" add .
git -C "$W/depot" -c user.name=t -c user.email=t@t commit -qm t
mkdir -p /run/barbacane-atelier
mount --bind "$W/bin" /usr/local/sbin; mount --bind "$W/commande" /usr/local/bin; mount --bind "$W/opt" /opt; mount --bind "$W/suivi" /run/barbacane-atelier
mount --bind "$W/os-release" /etc/os-release

# ------------------------------------------------------------------ conduite du menu
voir() { # attend un texte à l'écran, puis capture
    for _ in $(seq 75); do
        if "${X[@]}" capture-pane -p -t a | grep -qF -- "$1"; then
            N=$((N + 1))
            [ -z "$CAPTURES" ] || "${X[@]}" capture-pane -ep -t a > "$CAPTURES/$N.ansi"
            return 0
        fi
        sleep 0.2
    done
    echo "jamais affiché : $1" >&2; return 1
}
absent() { if "${X[@]}" capture-pane -p -t a | grep -qF -- "$1"; then echo "affiché à tort : $1" >&2; return 1; fi; }
N=100
touches() { "${X[@]}" send-keys -t a "$@"; }
options() { grep -F -- "$1" "$W/options" | tail -1; }
[ -z "$CAPTURES" ] || mkdir -p "$CAPTURES"
"${X[@]}" new-session -d -s a -x 100 -y 30 "env HOME=$W/maison LANG=C.UTF-8 bash --norc --noprofile"
touches "$W/depot/systeme/atelier.sh" Enter
voir "à créer"

echo "- explications"
touches Enter; voir "Par où commencer ?"; voir "La première fois"; touches Enter; voir "à créer"

echo "- clé de signature"
touches 2 Enter; voir "Cette clé prouve"; touches Enter
voir "12 caractères au moins"; touches trop Enter; voir "Trop courte"; touches Enter
voir "12 caractères au moins"; touches "phrase de passe" Enter; voir "Encore une fois"; touches "phrase de passe" Enter
voir "Clé créée"; voir "Et maintenant"; touches Enter; voir "Étape suivante : créer une ISO"
[ -s "$W/maison/cles-barbacane/barbacane-maj.key" ]

echo "- ISO de la borne autonome, puis copie sur la clé USB"
echo 0.3 > "$W/lenteur"
touches 3 Enter; voir "Que voulez-vous installer"; touches 1 Enter
voir "Étape 1 sur 6"; voir "C'est prêt"; echo 0 > "$W/lenteur"; touches Enter
voir "Et maintenant"; touches Enter; voir "Quelle ISO"; touches Enter
voir "sera effacé"; absent /dev/sda; touches Enter
voir "Effacer et copier"; touches Left Enter; voir "identique à l'ISO"; voir "choisissez le PIN"; touches Enter
iso="$W/maison/iso-barbacane/barbacane-borne-autonome.iso"
cmp -n "$(stat -c %s "$iso")" "$iso" "$CLE"
options --cle-publique | grep -q "maj.pub"
voir "Que voulez-vous faire"

echo "- clé pour le poste sans Internet"
mkfs.ext4 -qF "$CLE"
touches 6 Enter; voir "Durée : 1 h"; touches Enter
voir "Son contenu est conservé"; touches Enter; voir "bash installer.sh"; touches Enter
voir "Que voulez-vous faire"; touches Escape; sleep 1
mkdir "$W/usb"; mount "$CLE" "$W/usb"

echo "- installation sur le poste sans Internet (mêmes clés de signature recopiées)"
cp "$W/usb/barbacane-kit.tar" "$W/sauve.tar"; echo abime >> "$W/usb/barbacane-kit.tar"
if bash "$W/usb/installer.sh" > "$W/refus" 2>&1; then echo "kit abîmé accepté" >&2; false; fi
grep -q "incomplète ou abîmée" "$W/refus"; [ ! -e /opt/barbacane ]
cp "$W/sauve.tar" "$W/usb/barbacane-kit.tar"
: > "$W/apt"; : > "$W/options"
touches "clear; bash $W/usb/installer.sh" Enter
voir "sans Internet   Antivirus"
grep -q "SourceParts=/nonexistent.*install" "$W/apt"
absent "Poste sans Internet  "

echo "- serveur et ses bornes, sans Internet"
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out "$W/maison/cles-barbacane/ca-serveur.pem" \
    -days 1 -subj /CN=TEST -addext basicConstraints=critical,CA:TRUE 2>/dev/null
: > "$W/apt"; echo pub > "$W/maison/cles-barbacane/maj-serveur.pub"
touches 3 Enter; voir "quelques minutes"; touches 2 Enter; voir "deux cartes réseau"; touches Enter; voir "Réglages du serveur"; touches Enter
voir "SECRET-TEST"; touches Enter; voir "Et maintenant"; touches Tab Enter; voir "Que voulez-vous faire"
options "--profil en-ligne" | grep -q -- "--debs /opt/barbacane/kit/borne-connectee --paquets /opt/barbacane/kit/borne-connectee --netinst /opt/barbacane/kit/netinst.iso --clamav /opt/barbacane/kit/clamav"
options borne-autonome.iso | grep -q -- "--paquets /opt/barbacane/kit/"
options build-iso-serveur | grep -q -- "--paquets /opt/barbacane/kit/serveur --passerelle /opt/barbacane/kit/programmes/barbacane-passerelle"
options build-iso-serveur | grep -q -- "--cle-maj-serveur .*/maj-serveur.pub"
[ ! -s "$W/apt" ]                                       # aucun recours à apt, donc au réseau
[ -s /opt/barbacane/kit/clamav/main.cvd ]
[ ! -e /run/barbacane-atelier/sortie ]                  # le mot de passe initial n'est pas conservé
echo "OK : Atelier et poste sans Internet"
