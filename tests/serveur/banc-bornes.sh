# shellcheck shell=bash disable=SC2015,SC2016,SC2034 # sourcé ; textes développés dans les conteneurs
# Banc du réseau des bornes, sourcé par dhcp.sh et installation.sh : trois conteneurs sans réseau extérieur
# (serveur avec les fichiers de l'ISO et la vraie commande « barbacane », réseau des bornes, une borne).
#   $1 : dossier des binaires (défaut : target/debug) ; GARDER=1 garde les conteneurs
set -euo pipefail
export LC_ALL=C.UTF-8
[ ! -e /etc/pve ] || { echo "REFUS : hôte Proxmox VE" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "root exigé" >&2; exit 1; }
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
BIN=${1:-target/debug} IMAGE=${IMAGE:-banc-bornes-barbacane} N=banc-bornes-$$
F=serveur/iso/fichiers
ko=0 n=0
ok() { echo "ok    $*"; n=$((n + 1)); }
echec() { echo "ÉCHEC $*"; ko=1; }
fin() { [ -n "${GARDER:-}" ] || docker rm -f "$N-srv" "$N-res" "$N-borne" >/dev/null 2>&1 || true; }
trap fin EXIT
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" - <<'D' >/dev/null
FROM debian:trixie
RUN apt-get update -q && apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus nftables iproute2 iputils-ping dnsmasq-base util-linux python3 stunnel4 openssl curl >/dev/null && systemctl mask systemd-resolved getty.target console-getty
CMD ["/lib/systemd/systemd"]
D
for c in srv res borne; do docker run -d --name "$N-$c" --privileged --network none "$IMAGE" >/dev/null; done
srv() { docker exec -i "$N-srv" "$@"; }
res() { docker exec -i "$N-res" "$@"; }
pid() { docker inspect -f '{{.State.Pid}}' "$N-$1"; }
S=$(pid srv) R=$(pid res) B=$(pid borne)
# « ip » du conteneur : l'hôte n'a pas à l'avoir, et aucune interface n'y apparaît.
docker run --rm -i --privileged --network none --pid host "$IMAGE" sh -es <<D
ip link add brn netns "$S" type veth peer name p-srv netns "$R"
ip link add adm netns "$S" type veth peer name p-adm netns "$R"
ip link add eth0 netns "$B" address 02:00:00:00:00:0b type veth peer name p-borne netns "$R"
D
res sh -c 'ip link add br0 type bridge; for i in p-srv p-borne; do ip link set $i master br0 up; done; ip link set br0 up; ip link set p-adm up'
docker cp -q tests/serveur/dhcp-client.py "$N-res:/client.py"
for _ in $(seq 40); do srv systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 0.25; done

# Serveur : fichiers de l'ISO, réglages d'essai, registre vide.
docker cp -q "$BIN/barbacane-serveur" "$N-srv:/usr/local/sbin/barbacane"
srv mkdir -p /usr/local/lib/barbacane-serveur /etc/barbacane-serveur
docker cp -q "$BIN/barbacane-registre" "$N-srv:/usr/local/lib/barbacane-serveur/barbacane-registre"
for u in "$F"/etc/systemd/system/barbacane-{reseau,installation}*; do
    docker cp -q "$u" "$N-srv:/etc/systemd/system/${u##*/}"
done
sed -e 's/@IF_BORNES@/brn/g; s/@IF_ADMIN@/adm/g; s/@IP_BORNES@/10.20.0.5/g; s/@IP_ADMIN@/10.99.0.5/g; s/@PORT@/43117/g; s/@PORT_ENROLEMENT@/43118/g; s/@PORT_ADMIN@/443/g; s/@SORTIE_HEURE@/#/' \
    "$F/usr/share/barbacane-serveur/nftables.conf.modele" | srv sh -c 'cat > /etc/nftables.conf'
srv bash -s <<'D'
set -e
useradd --system --create-home --home-dir /var/lib/barbacane-serveur/svc barbacane-svc
echo test > /etc/barbacane-serveur/mode
cat > /etc/barbacane-serveur/serveur.conf <<C
IF_BORNES='brn'
IP_BORNES='10.20.0.5/24'
IF_ADMIN='adm'
IP_ADMIN='10.99.0.5/24'
C
H=/var/lib/barbacane-serveur/svc
echo 'mode = test
adresse = 10.20.0.5
port = 43117
port_enrolement = 43118
chaine_serveur = /x
cle_serveur = /x
ca_bornes = /x
cle_ca_bornes = /x
crl_bornes = /x
registre = /var/lib/barbacane-serveur/svc/etat/registre' > $H/registre.conf
install -d -o barbacane-svc -g barbacane-svc -m 750 $H/etat $H/etat/registre
chown barbacane-svc $H/registre.conf
for x in "10-bornes brn 10.20.0.5/24" "20-admin adm 10.99.0.5/24"; do set -- $x
printf '[Match]\nName=%s\n\n[Network]\nAddress=%s\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nLLMNR=no\nMulticastDNS=no\n' $2 $3 > /etc/systemd/network/$1.network; done
chmod 644 /etc/systemd/network/*
mount -o remount,ro /sys # networkd n'attend pas udev, absent d'un conteneur
mount --make-rshared / # comme sur une vraie machine : sinon systemd ne peut pas donner un secret à un service
systemctl daemon-reload
systemctl restart nftables systemd-networkd
systemctl enable -q barbacane-reseau.service barbacane-reseau.path
systemctl start barbacane-reseau.service barbacane-reseau.path
D
