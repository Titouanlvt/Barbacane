#!/bin/bash
# Mise à jour d'une borne 2.16.0 avec les vrais paquets de cette version : la commande apt est celle de la
# 2.16.0, déjà installée sur la borne. Corriger l'admind de cette version ne peut donc rien y changer.
# Aucune source de paquets, comme sur la borne : une dépendance nouvelle et absente ferait tout refuser.
#   tests/maj/depuis-2.16.sh DEBS [BADGE]
#     DEBS   paquets de build-debs.sh (AVEC_AGENT=1 ou non)
#     BADGE  composants Debian du badge (systeme/badge/paquets.txt) : essaie aussi leur ajout ensuite
#   IMAGE=… : image Debian 13 déjà prête (sinon construite)
# Avec Docker, dans une VM ou un conteneur jetable, jamais sur un hôte Proxmox.
set -euo pipefail
[ ! -e /etc/pve ] || { echo "REFUS : hôte Proxmox VE" >&2; exit 1; }
command -v docker >/dev/null || { echo "outil manquant : docker" >&2; exit 1; }
cd "$(dirname "$0")/../.."
DEBS=$(realpath "$1"); BADGE=${2:+$(realpath "$2")}
# Dépendances de la 2.16.0 (dont celles que cargo-deb trouve seul), figées.
D216="7zip, bubblewrap, ca-certificates, cage, clamav-daemon, cryptsetup-bin, e2fsprogs, fonts-dejavu-core, libc6 (>= 2.39), libegl-mesa0, libgbm1, libgl1-mesa-dri, libpam-systemd, libwayland-egl1, nftables, usbsas-server"
if [ -z "${IMAGE:-}" ]; then
    IMAGE=barbacane-borne-2.16
    # Ce que l'ISO de la 2.16.0 installe, sans les micrologiciels (gros, sans effet sur les dépendances) ni ses propres paquets.
    LISTE=$(git show v2.16.0:systeme/iso/paquets.txt) || { echo "étiquette v2.16.0 absente : git fetch origin tag v2.16.0" >&2; exit 1; }
    LISTE=$(grep -vE '^\s*(#|$)|^(barbacane|usbsas-|firmware-)|-microcode$' <<< "$LISTE" | tr '\n' ' ')
    docker build -q -t "$IMAGE" - >/dev/null <<FIN2
FROM debian:trixie
RUN sed -i 's/^Components: main$/Components: main non-free/' /etc/apt/sources.list.d/debian.sources
RUN apt-get update -q && apt-get install -y -q --no-install-recommends $LISTE $(sed 's/([^)]*)//g; s/usbsas-server//; s/,/ /g' <<< "$D216") libseccomp2 libudev1 libssl3t64 adduser
FIN2
fi
docker run --rm -i --network none -v "$DEBS:/debs:ro" ${BADGE:+-v "$BADGE:/badge:ro"} -v "$PWD/systeme/badge:/liste:ro" -e "D216=$D216" "$IMAGE" bash -euo pipefail <<'FIN2'
ok() { echo "OK    $*"; }
echec() { echo "ÉCHEC $*" >&2; exit 1; }
version() { dpkg-query -W -f '${db:Status-Abbrev}${Version}' "$1" 2>/dev/null || true; }
# Pas de systemd ici : les scripts des paquets tournent, sans agir sur des services.
for x in systemctl udevadm sysctl modprobe; do printf '#!/bin/sh\nexit 0\n' > "/usr/bin/$x"; chmod +x "/usr/bin/$x"; done
ancien() { # nom, champs de contrôle : paquet 2.16.0 vide, mêmes relations
    mkdir -p "/tmp/$1/DEBIAN"; chmod 755 "/tmp/$1/DEBIAN"
    printf 'Package: %s\nArchitecture: amd64\nMaintainer: x <x@x>\nDescription: x\n%b\n' "$1" "$2" > "/tmp/$1/DEBIAN/control"
    dpkg-deb -b "/tmp/$1" "/tmp/$1.deb" >/dev/null
}
ancien usbsas-server 'Version: 2.16.0-1'
ancien barbacane "Version: 2.16.0-1\nDepends: $D216\nRecommends: usbsas-hid, 7zip-rar\nProvides: usbsas-kiosk"
ancien usbsas-hid 'Version: 0.5.0-1\nDepends: usbsas-kiosk'
dpkg -i /tmp/usbsas-server.deb /tmp/barbacane.deb /tmp/usbsas-hid.deb >/dev/null
dpkg-query -W -f '${Package}\n' | sort > /tmp/avant

# borne/admind/src/update.rs de la 2.16.0, format 2, sans systemd-run. Ne pas suivre les versions suivantes.
apt216() {
    DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
        -o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/dev/null --only-upgrade --no-install-recommends "$@" > /tmp/journal 2>&1 \
        || { cat /tmp/journal >&2; return 1; }
}
# Comme sur la borne : apt ne connaît que les paquets fournis.
rm -rf /var/lib/apt/lists/*
# Mise à jour refusée (le défaut de la première 2.17.0) : rien d'installé à moitié, un paquet corrigé passe ensuite.
mkdir /tmp/fautif
ancien barbacane "Version: 2.16.9-1\nDepends: $D216, inexistant\nProvides: usbsas-kiosk"; mv /tmp/barbacane.deb /tmp/fautif/
if apt216 /tmp/fautif/barbacane.deb 2>/dev/null; then echec "dépendance absente acceptée"; fi
[ -z "$(dpkg --audit)" ] && [ "$(version barbacane)" = "ii 2.16.0-1" ] || echec "borne abîmée par une mise à jour refusée"
ok "mise à jour refusée : borne intacte, toujours en 2.16.0"
VOULUE=$(dpkg-deb -f /debs/barbacane_*.deb Version)
apt216 /debs/*.deb || echec "une borne 2.16.0 refuse cette version"
[ "$(version barbacane)" = "ii $VOULUE" ] || echec "barbacane : $(version barbacane) au lieu de $VOULUE"
[ -z "$(dpkg --audit)" ] || echec "paquets à moitié installés"
dpkg-query -W -f '${Package}\n' | sort > /tmp/apres
cmp -s /tmp/avant /tmp/apres || echec "paquets ajoutés : $(comm -13 /tmp/avant /tmp/apres | tr '\n' ' ')"
ok "borne 2.16.0 passée en $VOULUE par sa propre commande, aucun paquet ajouté"

[ -d /badge ] || exit 0
apt216 /debs/*.deb /badge/*.deb || echec "composants du badge joints : refus"
[ -z "$(version pcscd)" ] || echec "la commande de la 2.16.0 a ajouté pcscd"
ok "composants du badge joints : ignorés sans erreur"
# borne/admind/src/update.rs, « installer_badge »
if apt-get install -y -o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/dev/null /debs/barbacane-badge_*.deb > /tmp/journal 2>&1; then
    echec "badge installé sans pcscd"
fi
[ -z "$(dpkg --audit)" ] && [ "$(version barbacane)" = "ii $VOULUE" ] || echec "borne abîmée par un badge incomplet"
ok "badge incomplet : refusé, borne intacte"
apt-get install -y -o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/dev/null /debs/barbacane-badge_*.deb /badge/*.deb > /tmp/journal 2>&1 \
    || { cat /tmp/journal >&2; echec "composants du badge"; }
dpkg-query -W -f '${Package}\n' | sort | comm -13 /tmp/avant - | grep -vx barbacane-badge > /tmp/ajoutes
grep -vE '^\s*(#|$)' /liste/paquets.txt | sort | cmp -s - /tmp/ajoutes || echec "liste du badge à revoir, ajoutés : $(tr '\n' ' ' < /tmp/ajoutes)"
[ -z "$(dpkg --audit)" ] || echec "paquets à moitié installés"
ok "badge ajouté ensuite : exactement la liste fermée"
FIN2
