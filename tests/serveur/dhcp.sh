#!/bin/bash
# shellcheck disable=SC2015,SC2016 # ok ne peut pas échouer ; textes développés dans les conteneurs
# Adresses des bornes (v2.15.0, docs/suite/reseau-bornes.md) : le VRAI serveur DHCP de Debian 13
# (systemd-networkd), le vrai pare-feu et la commande « barbacane », entre trois conteneurs sans réseau
# extérieur : serveur, réseau des bornes (clients d'essai, faux serveur DHCP) et une borne (networkd, client).
#   tests/serveur/dhcp.sh [DOSSIER_DES_BINAIRES]        (défaut : target/debug)   code 0 si tout est bon
# Root et Docker, dans une VM ou un poste jetable, jamais sur un hôte Proxmox. Une minute environ.
set -euo pipefail
export LC_ALL=C.UTF-8
[ ! -e /etc/pve ] || { echo "REFUS : hôte Proxmox VE" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "root exigé" >&2; exit 1; }
cd "$(dirname "$0")/../.."
BIN=${1:-target/debug} IMAGE=${IMAGE:-banc-dhcp-barbacane} N=banc-dhcp-$$
F=serveur/iso/fichiers
ko=0 n=0
ok() { echo "ok    $*"; n=$((n + 1)); }
echec() { echo "ÉCHEC $*"; ko=1; }
fin() { [ -n "${GARDER:-}" ] || docker rm -f "$N-srv" "$N-res" "$N-borne" >/dev/null 2>&1 || true; }
trap fin EXIT
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" - <<'D' >/dev/null
FROM debian:trixie
RUN apt-get update -q && apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus nftables iproute2 iputils-ping dnsmasq-base util-linux python3 >/dev/null && systemctl mask systemd-resolved getty.target console-getty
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
for u in barbacane-reseau.service barbacane-reseau.path barbacane-reseau-suivi.service barbacane-reseau-suivi.timer; do
    docker cp -q "$F/etc/systemd/system/$u" "$N-srv:/etc/systemd/system/$u"
done
sed -e 's/@IF_BORNES@/brn/g; s/@IF_ADMIN@/adm/g; s/@IP_BORNES@/10.20.0.5/g; s/@IP_ADMIN@/10.99.0.5/g; s/@PORT@/43117/g; s/@PORT_ENROLEMENT@/43118/g; s/@PORT_ADMIN@/443/g; s/@SORTIE_HEURE@/#/' \
    "$F/usr/share/barbacane-serveur/nftables.conf.modele" | srv sh -c 'cat > /etc/nftables.conf'
srv bash -s <<'D'
set -e
useradd --system --create-home --home-dir /var/lib/barbacane-serveur/svc barbacane-svc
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
systemctl daemon-reload
systemctl restart nftables systemd-networkd
systemctl enable -q barbacane-reseau.service barbacane-reseau.path
systemctl start barbacane-reseau.service barbacane-reseau.path
D
R=/var/lib/barbacane-serveur/svc/etat/registre
bb() { srv barbacane executer "$@" 2>&1; }
etat() { srv barbacane executer reseau.etat --json; }
port67() { srv grep -q ':0043 ' /proc/net/udp; }
suivi() { srv systemctl start barbacane-reseau-suivi.service; }
client() { res python3 /client.py br0 "$@"; }
recoit() { # MAC ADRESSE TEXTE [OPTIONS…]
    local m=$1 a=$2 t=$3 r; shift 3
    r=$(client "$m" --demander "$@"); [[ "$r" == "$a"* ]] && ok "$t : $r" || echec "$t : $r (attendu : $a)"
}
rien() { local m=$1 t=$2 r; shift 2; r=$(client "$m" "$@"); [ "$r" = rien ] && ok "$t" || echec "$t : $r"; }
contient() { grep -qF -- "$2" <<<"$1" && ok "$3" || { echec "$3"; echo "$1" | head -20; }; }
nombre() { srv grep -c "$1" "$R/audit.jsonl" || true; }
faux() { docker exec -d "$N-res" sh -c 'ip addr replace 10.20.0.1/24 dev br0; exec dnsmasq -k --port=0 --conf-file=/dev/null --interface=br0 --bind-interfaces --dhcp-range=10.20.0.200,10.20.0.210,2m --dhcp-leasefile=/tmp/baux --pid-file=/tmp/dnsmasq.pid'; sleep 1; }
faux_fin() { res sh -c 'kill $(cat /tmp/dnsmasq.pid); ip addr flush dev br0'; sleep 0.3; }
M=02:00:00:00:00

echo "== 1. par défaut : le SI donne les adresses"
contient "$(etat)" '"mode": "si"' "mode SI sans rien régler"
port67 && echec "port DHCP ouvert par défaut" || ok "aucun service DHCP"
rien $M:01 "aucune réponse du serveur"

echo "== 2. un autre serveur DHCP répond déjà"
faux
r=$(bb reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 3 --simuler) && echec "simulation acceptée" || contient "$r" "10.20.0.1)" "simulation : autre serveur annoncé"
r=$(bb reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 3) && echec "activé malgré un autre serveur" || contient "$r" "10.20.0.1)" "activation refusée"
port67 && echec "port DHCP ouvert après un refus" || ok "aucun service DHCP après le refus"
faux_fin
srv systemctl restart barbacane-reseau.service
port67 && echec "activé seul au démarrage après un refus" || ok "pas de nouvel essai sans une demande"

echo "== 3. mise en service, équipements déclarés à l'avance"
bb reseau.autoriser --mac 02-00-00-00-00-01 --nom "Hall nord" >/dev/null
for p in "10.20.0.1 10" "10.20.0.250 10" "10.30.0.10 5"; do
    bb reseau.regler --mode barbacane --premiere "${p% *}" --nombre "${p#* }" >/dev/null && echec "plage $p acceptée" || ok "plage $p refusée"
done
r=$(bb reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 3) && ok "mis en service" || { echec "mise en service"; echo "$r"; }
port67 && ok "service DHCP ouvert" || echec "service DHCP absent"
recoit $M:01 10.20.0.100 "équipement déclaré"
rien $M:09 "équipement inconnu : aucune adresse"
rien $M:09 "MAC déclarée dans la demande, mais pas dans la trame : aucune adresse" --chaddr $M:01
r=$(res python3 /client.py p-adm $M:01); [ "$r" = rien ] && ok "rien sur l'interface d'administration" || echec "réponse sur l'administration : $r"

echo "== 4. nouvel équipement : alerte, puis autorisation"
suivi
contient "$(etat)" "Nouvel équipement sur le réseau des bornes : $M:09" "alerte avec l'adresse MAC"
[ "$(nombre equipement-inconnu)" = 1 ] && ok "une ligne au journal" || echec "journal : $(nombre equipement-inconnu) ligne(s)"
srv sh -c 'ip monitor address dev brn > /tmp/adresses & echo $! > /tmp/pid'
bb reseau.autoriser --mac $M:09 >/dev/null
recoit $M:09 10.20.0.101 "autorisé : adresse reçue tout de suite"
srv sh -c 'kill $(cat /tmp/pid)'
! srv grep -q Deleted /tmp/adresses && ok "adresse du serveur gardée pendant le changement (bornes pas coupées)" || echec "adresse du serveur retirée : $(srv cat /tmp/adresses)"
contient "$(etat)" '"inconnus": []' "plus d'inconnu"
for i in 1 2 3 4 5 6 7 8; do srv touch "$R/serveur/reseau.json"; sleep 0.3; done; sleep 1
srv systemctl is-active -q barbacane-reseau.path && ok "surveillance de la Console encore active après 8 changements de suite" || echec "surveillance arrêtée"

echo "== 5. vraie borne (systemd-networkd, réglages de l'ISO)"
bb reseau.autoriser --mac $M:0b --nom borne >/dev/null
docker exec -i "$N-borne" bash -s <<'D'
printf '[Match]\nName=eth0\n\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n\n[DHCPv4]\nClientIdentifier=mac\nUseDNS=no\nUseNTP=no\nUseHostname=no\nSendHostname=no\nUseDomains=no\n' > /etc/systemd/network/10-barbacane.network
chmod 644 /etc/systemd/network/*; mount -o remount,ro /sys; systemctl restart systemd-networkd
D
borne() { docker exec "$N-borne" "$@"; }
for _ in $(seq 40); do borne ip -4 -br addr show eth0 | grep 10.20 >/dev/null && break; sleep 0.25; done
contient "$(borne ip -4 -br addr show eth0)" 10.20.0.102/24 "la borne a son adresse"
[ -z "$(borne ip route show default)" ] && ok "aucune route par défaut donnée" || echec "route par défaut donnée"
borne networkctl renew eth0; sleep 1
borne ping -c1 -W2 10.20.0.5 >/dev/null 2>&1 || true
contient "$(borne ip -4 -br addr show eth0)" 10.20.0.102/24 "bail renouvelé"
borne sh -c 'systemctl stop systemd-networkd; rm -rf /run/systemd/netif/leases/* /var/lib/systemd/network; ip addr flush dev eth0; head -c16 /dev/urandom | od -An -tx1 | tr -d " \n" > /etc/machine-id; systemctl start systemd-networkd'
for _ in $(seq 40); do borne ip -4 -br addr show eth0 | grep 10.20 >/dev/null && break; sleep 0.25; done
contient "$(borne ip -4 -br addr show eth0)" 10.20.0.102/24 "borne réinstallée (autre identité de machine) : même adresse, tout de suite"
r=$(bb reseau.autoriser --mac $M:0c) && echec "plage pleine acceptée" || contient "$r" "plage pleine" "plage pleine : refus clair"
bb reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 50 >/dev/null && ok "plage agrandie en service" || echec "plage agrandie"
recoit $M:01 10.20.0.100 "adresses inchangées après l'agrandissement"

echo "== 6. attaques et pannes"
client --flot 3000
suivi
nb=$(etat | grep -c '"mac": "02' || true)
[ "$(etat | grep -c vu_le)" -le 64 ] && ok "3000 fausses MAC : $(etat | grep -c vu_le) gardées ($nb lignes en tout)" || echec "liste des inconnus non bornée"
[ "$(nombre equipement-inconnu)" -le 2 ] && ok "journal : pas de déluge ($(nombre equipement-inconnu) lignes)" || echec "journal inondé"
recoit $M:01 10.20.0.100 "équipement déclaré servi après le flot"
faux
srv sed -i 's/"sonde_le": [0-9]*/"sonde_le": 0/' /var/lib/barbacane-serveur/reseau.json; suivi
contient "$(etat)" "Un autre serveur DHCP répond sur le réseau des bornes (10.20.0.1)" "second serveur DHCP apparu : alerte"
port67 && ok "les bornes ne sont pas coupées pour autant" || echec "service coupé par un second serveur"
faux_fin
srv systemctl restart nftables; rien $M:01 "pare-feu rechargé : fermé"
suivi; recoit $M:01 10.20.0.100 "remis en place par le suivi"
srv sh -c 'rm -rf /run/systemd/network/10-bornes.network.d; systemctl restart systemd-networkd nftables; systemctl start barbacane-reseau.service'
recoit $M:01 10.20.0.100 "après un redémarrage"
borne networkctl renew eth0; sleep 1; contient "$(borne ip -4 -br addr show eth0)" 10.20.0.102/24 "la borne garde son adresse"
# Console piratée : réglage piégé.
srv cp "$R/serveur/reseau.json" /tmp/bon
for x in 's/02:00:00:00:00:09/x }; flush ruleset; #/' 's/10.20.0.101/10.20.0.5/' 's/"Hall nord"/"a\\nMACAddress=x"/' 's/"gere"/"commande":"x","gere"/' 's/^{/{{/'; do
    srv sh -c "sed '$x' /tmp/bon > $R/serveur/reseau.json; systemctl start barbacane-reseau.service || true"
    if srv nft list chain inet barbacane dhcp | grep '@dhcp_bornes' >/dev/null && port67 && [[ "$(client $M:01)" == 10.20.0.100* ]]; then ok "réglage piégé refusé, service inchangé ($x)"; else echec "réglage piégé : $x"; fi
done
contient "$(srv sh -c "cat $R/serveur/reseau-etat.json")" '"refus":"' "refus transmis à la Console"
srv cp /tmp/bon "$R/serveur/reseau.json"; srv systemctl start barbacane-reseau.service

echo "== 7. retrait, retour au SI"
bb reseau.retirer --mac $M:09 >/dev/null; rien $M:09 "équipement retiré : plus d'adresse" --demander
bb reseau.regler --mode si >/dev/null && ok "adresses rendues au SI" || echec "retour au SI"
sleep 1
port67 && echec "service DHCP encore ouvert" || ok "service DHCP arrêté"
rien $M:01 "plus aucune réponse"
srv sh -c 'test ! -e /run/systemd/network/10-bornes.network.d/50-dhcp.conf' && ok "aucun réglage laissé" || echec "réglage laissé"
srv systemctl is-active -q barbacane-reseau-suivi.timer && echec "suivi encore lancé" || ok "suivi arrêté"
contient "$(etat)" "Hall nord" "liste gardée"
[ "$(srv stat -c %a /etc/systemd/network)" = 755 ] || echec "droits de /etc/systemd/network changés"
echo; [ "$ko" = 0 ] && echo "DHCP : $n contrôles, tous bons" || { echo "DHCP : ÉCHEC"; exit 1; }
