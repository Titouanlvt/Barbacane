#!/bin/bash
# shellcheck disable=SC1091,SC2015,SC2016,SC2154 # ok ne peut pas échouer ; textes développés dans les conteneurs ; n et ko : banc-bornes.sh
# Adresses des bornes (v2.15.0, docs/suite/reseau-bornes.md) : le VRAI serveur DHCP de Debian 13
# (systemd-networkd), le vrai pare-feu et la commande « barbacane », entre trois conteneurs sans réseau
# extérieur : serveur, réseau des bornes (clients d'essai, faux serveur DHCP) et une borne (networkd, client).
#   tests/serveur/dhcp.sh [DOSSIER_DES_BINAIRES]        (défaut : target/debug)   code 0 si tout est bon
# Root et Docker, dans une VM ou un poste jetable, jamais sur un hôte Proxmox. Une minute environ.
. "$(dirname "$0")/banc-bornes.sh"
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
for _ in 1 2 3 4 5 6 7 8; do srv touch "$R/serveur/reseau.json"; sleep 0.3; done; sleep 1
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
