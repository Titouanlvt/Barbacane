#!/bin/bash
# Lecture des badges (v2.17.0, docs/suite/utilisateurs-borne-autonome.md) avec un lecteur SIMULÉ : vrais
# pcscd et polkitd de Debian 13, unités systemd et règle polkit du dépôt, dans un conteneur. Ne prouve rien
# sur un vrai ACR122U ou ACR1252U (radio, USB, délais).
#   tests/suite/badge.sh        IMAGE=… : image Debian 13 déjà prête (sinon construite)
# Root, dans une VM ou un conteneur jetable avec Docker, jamais sur un hôte Proxmox. Avant :
#   cargo build -p barbacane-admind -p barbacane-badge
set -euo pipefail
[ ! -e /etc/pve ] || { echo "REFUS : hôte Proxmox VE" >&2; exit 1; }
command -v docker >/dev/null || { echo "outil manquant : docker" >&2; exit 1; }
cd "$(dirname "$0")/../.."
BINS=$(realpath "${CARGO_TARGET_DIR:-target}/debug")
if [ -z "${IMAGE:-}" ]; then
    IMAGE=barbacane-essai-badge
    docker build -q -t "$IMAGE" - >/dev/null <<'FIN'
FROM debian:trixie
RUN apt-get update -q && apt-get install -y -q --no-install-recommends pcscd libccid vsmartcard-vpcd systemd-sysv dbus python3 python3-pyscard adduser
FIN
fi
C=$(docker run -d --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp \
    -v "$PWD:/depot:ro" -v "$BINS:/bins:ro" "$IMAGE" /sbin/init)
trap 'docker rm -f "$C" >/dev/null' EXIT
docker exec "$C" bash -euc '
    cp /bins/barbacane-admind /bins/barbacane-badge /usr/bin/
    U=/usr/lib/systemd/system
    cp /depot/systeme/systemd/barbacane-{admind,badge}.service $U/
    cp -r /depot/systeme/systemd/pcscd.{socket,service}.d $U/
    cp /depot/systeme/polkit/00-barbacane.rules /usr/share/polkit-1/rules.d/
    addgroup --system barbacane-kiosk >/dev/null
    for c in kiosk badge; do adduser --system --home /nonexistent --no-create-home barbacane-$c >/dev/null; done
    mkdir -p /etc/barbacane /var/lib/barbacane/{yara,listes,rapports,import} /var/lib/clamav
    cp /depot/systeme/etc/{admind,analyzer}.toml /etc/barbacane/
    # Pour le lecteur simulé seulement : il parle en TCP local, et porte un autre nom
    printf "[Service]\nRestrictAddressFamilies=AF_INET AF_INET6\nIPAddressAllow=localhost\n" > $U/pcscd.service.d/essai.conf
    mkdir $U/barbacane-badge.service.d
    printf "[Service]\nExecStart=\nExecStart=/usr/bin/barbacane-badge --lecteur \"Virtual PCD\"\n" > $U/barbacane-badge.service.d/essai.conf
    for _ in $(seq 50); do systemctl is-system-running 2>/dev/null | grep -Eq "running|degraded" && break; sleep 0.2; done
    systemctl daemon-reload
    systemctl stop pcscd.socket pcscd.service
    systemctl enable -q barbacane-badge.service
    echo 246813 | barbacane-admind -c /etc/barbacane/admind.toml --set-pin
    systemctl start barbacane-admind.service
    sleep 1'
if docker exec "$C" python3 -I /depot/tests/suite/badge_simule.py; then
    echo "badge : tout est bon (lecteur simulé)"
else
    docker exec "$C" journalctl --no-pager -n 60 -u 'barbacane-*' -u pcscd -u polkit
    exit 1
fi
