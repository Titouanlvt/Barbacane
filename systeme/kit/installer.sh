#!/bin/bash
# Installe l'Atelier Barbacane sur un poste Debian 13 SANS Internet, depuis la clé USB préparée par
# l'Atelier (« Préparer la clé pour un poste sans Internet »). En root, une seule commande :
#   bash /chemin/de/la/cle/installer.sh
# Ensuite, la commande « barbacane » ouvre le menu. Relancer avec une clé plus récente met à jour ;
# les ISO et la clé de signature (dossier personnel de root) ne sont jamais touchées.
set -Eeuo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH" DEBIAN_FRONTEND=noninteractive
trap 'echo "L'\''installation a échoué (ligne $LINENO). Rien n'\''est à réparer : corrigez puis relancez." >&2' ERR
refus() { echo "REFUS : $*" >&2; exit 1; }
ICI="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" -eq 0 ] || refus "à lancer en root : « su - » (avec le tiret), puis la même commande."
[ ! -e /etc/pve ] || refus "hôte Proxmox VE détecté (/etc/pve). Utilisez une VM Debian 13."
# shellcheck disable=SC1091
. /etc/os-release
# Les programmes du serveur embarquent les bibliothèques de ce poste : même version de Debian exigée.
[ "${VERSION_CODENAME:-}" = trixie ] || refus "Debian 13 nécessaire, ce poste est sous ${PRETTY_NAME:-un autre système}."
[ "$(dpkg --print-architecture)" = amd64 ] || refus "poste 64 bits (amd64) nécessaire."
[ "$(df -Pk /opt | awk 'NR == 2 { print int($4 / 1048576) }')" -ge 10 ] || refus "il faut 10 Go libres dans /opt."

echo "[1/3] Vérification de la clé USB"
(cd "$ICI" && sha256sum --quiet -c barbacane-kit.sha256) || refus "la clé est incomplète ou abîmée : préparez-la de nouveau."

echo "[2/3] Copie (quelques minutes)"
rm -rf /opt/barbacane.nouveau
mkdir -p /opt/barbacane.nouveau
tar -xf "$ICI/barbacane-kit.tar" -C /opt/barbacane.nouveau --no-same-owner
rm -rf /opt/barbacane
mv /opt/barbacane.nouveau /opt/barbacane

echo "[3/3] Outils nécessaires"
# Dépôt local de la clé, seul utilisé : aucune source réseau, aucune modification des sources du poste.
L=$(mktemp -d); trap 'rm -rf "${L:?}"' EXIT
chmod 755 "$L"; mkdir -p "$L/listes/partial"
echo "deb [trusted=yes] file:/opt/barbacane/kit/outils ./" > "$L/kit.list"
APT=(apt-get -q -y -o "Dir::Etc::SourceList=$L/kit.list" -o Dir::Etc::SourceParts=/nonexistent
    -o "Dir::State::Lists=$L/listes" -o APT::Sandbox::User=root)
if ! { "${APT[@]}" update && "${APT[@]}" install --no-install-recommends \
    dialog python3 openssl xorriso minisign zstd; } > "$L/journal" 2>&1; then tail -n 20 "$L/journal" >&2; false; fi
ln -sf /opt/barbacane/systeme/atelier.sh /usr/local/sbin/barbacane

echo
echo "C'est installé. La commande « barbacane » ouvre le menu."
if [ -t 0 ] && [ -t 1 ]; then rm -rf "${L:?}"; exec /usr/local/sbin/barbacane; fi
