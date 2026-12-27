#!/bin/bash
# shellcheck disable=SC1091,SC2015,SC2016,SC2154 # ok ne peut pas échouer ; textes développés dans les conteneurs ; n et ko : banc-bornes.sh
# Installation par le réseau (v2.16.0, docs/suite/installation-reseau.md) : le VRAI serveur HTTPS (stunnel),
# le vrai pare-feu, les unités de l'ISO et la commande « barbacane », avec une petite image à la place de
# l'ISO. Attaques et pannes comprises. L'installation complète : tests/iso/qemu-installation-reseau.sh.
#   tests/serveur/installation.sh [DOSSIER_DES_BINAIRES]   (défaut : target/debug)   code 0 si tout est bon
# Root et Docker, dans une VM ou un poste jetable, jamais sur un hôte Proxmox. Une minute environ.
# shellcheck source=tests/serveur/banc-bornes.sh
. "$(dirname "$0")/banc-bornes.sh"
R=/var/lib/barbacane-serveur/svc/etat/registre I=/var/lib/barbacane-serveur/iso-bornes
M=02:00:00:00:00 HTTPS=barbacane-installation-https.service
bb() { srv barbacane executer "$@" 2>&1; }
etat() { srv barbacane executer installation.etat --json; }
contient() { grep -qF -- "$2" <<<"$1" && ok "$3" || { echec "$3"; echo "$1" | head -20; }; }
refuse() { local t=$1; shift; bb "$@" >/dev/null && echec "$t : accepté" || ok "$t : refusé"; }
journal() { srv grep -c "$1" "$R/audit.jsonl" || true; }
port443() { srv grep -q ':01BB 00000000:0000 0A' /proc/net/tcp; }
actif() { srv systemctl is-active -q "$HTTPS"; }
borne() { docker exec -i "$N-borne" "$@"; }
# Comme un micrologiciel : TLS 1.2, RSA, l'autorité du BIOS et rien d'autre.
prendre() { borne curl -sS --max-time "${ATTENTE:-4}" --tls-max 1.2 --cacert /ca.pem -o /dev/null -w '%{http_code} %{size_download}' "$@" 2>&1 || true; }
URL=https://10.20.0.5/borne.iso
borne sh -c 'ip addr add 10.20.0.100/24 dev eth0; ip link set eth0 up'
srv sh -c "mkdir -p $I; head -c 20000000 /dev/urandom > $I/barbacane-borne-en-ligne.iso; cd $I; sha256sum ./*.iso > SHA256SUMS; chmod 444 *"
srv systemctl enable -q barbacane-installation.service barbacane-installation.path
srv systemctl start barbacane-installation.service barbacane-installation.path

echo "== 1. par défaut : désactivée"
contient "$(etat)" '"active": false' "désactivée sans rien régler"
port443 && echec "port 443 ouvert par défaut" || ok "aucun serveur HTTPS"
srv test ! -e /var/lib/barbacane-serveur/installation && ok "aucune clé créée" || echec "clé créée d'avance"
refuse "ouvrir sans activer" installation.ouvrir --mac $M:0b --heures 1

echo "== 2. activation, risque affiché"
r=$(bb installation.activer) && echec "activée sans accepter le risque" || contient "$r" "installer une fausse borne, et Secure Boot ne l'empêche pas" "risque affiché, activation refusée"
r=$(bb installation.activer --accepter-risque) && ok "activée" || { echec "activation"; echo "$r"; }
srv cat /var/lib/barbacane-serveur/installation/certificat.pem | borne sh -c 'cat > /ca.pem'
[ "$(srv stat -c '%a %U' /var/lib/barbacane-serveur/installation/cle.cred)" = "600 root" ] && ok "clé scellée, à root seul" || echec "droits de la clé"
srv sh -c 'grep -rl "PRIVATE KEY" /var/lib /etc /run 2>/dev/null' | grep -q . && echec "clé privée en clair sur le disque" || ok "aucune clé privée en clair"
port443 && echec "port 443 ouvert sans fenêtre" || ok "rien de servi sans fenêtre"

echo "== 3. fenêtre : ce poste, et lui seul"
for x in "--mac $M:0b --heures 9" "--mac $M:0b --heures 0" "--mac ff:ff:ff:ff:ff:ff --heures 1" "--mac x --heures 1"; do
    # shellcheck disable=SC2086
    refuse "ouvrir $x" installation.ouvrir $x
done
r=$(bb installation.ouvrir --mac $M:0b --heures 1) && ok "ouverte" || { echec "ouverture"; echo "$r"; srv journalctl -n 20 --no-pager -u "$HTTPS"; }
[ "$(prendre "$URL")" = "200 20000000" ] && ok "poste autorisé : image reçue entière" || echec "téléchargement : $(prendre "$URL")"
[ "$(prendre -I "$URL")" = "200 0" ] && ok "HEAD, comme un micrologiciel" || echec "HEAD : $(prendre -I "$URL")"
[ "$(borne sh -c "curl -s --cacert /ca.pem $URL | sha256sum | cut -d' ' -f1")" = "$(srv sh -c "cut -d' ' -f1 $I/SHA256SUMS")" ] && ok "même empreinte" || echec "image abîmée"
for u in / /../../etc/passwd /borne.iso/ "/borne.iso?a" /SHA256SUMS; do
    [ "$(prendre --path-as-is "https://10.20.0.5$u")" = "404 0" ] && ok "autre adresse refusée : $u" || echec "$u : $(prendre --path-as-is "https://10.20.0.5$u")"
done
contient "$(prendre --tls-max 1.1 --ciphers DEFAULT@SECLEVEL=0 "$URL")" "000" "TLS 1.1 refusé"
for c in DHE-RSA-AES256-SHA256 AES256-SHA256 ECDHE-RSA-AES256-GCM-SHA384; do
    [ "$(prendre --ciphers $c "$URL")" = "200 20000000" ] && ok "suite $c" || echec "suite $c : $(prendre --ciphers $c "$URL")"
done
srv systemctl start barbacane-installation.service
contient "$(etat)" "\"mac\": \"$M:0b\"" "téléchargement vu, avec l'adresse MAC"
[ "$(journal installation-telechargement:complet:10.20.0.100:$M:0b)" -ge 1 ] && ok "téléchargement au journal d'audit" || echec "journal"
borne ip link set eth0 address $M:0c
[ "$(ATTENTE=2 prendre "$URL" | tail -1 | grep -c '^200')" = 0 ] && ok "MAC non autorisée : aucune réponse" || echec "MAC non autorisée servie"
borne ip link set eth0 address $M:0b
res sh -c 'ip addr add 10.99.0.9/24 dev p-adm' ; r=$(res curl -sk --max-time 2 -o /dev/null -w '%{http_code}' https://10.99.0.5/borne.iso || true)
[ "$r" = 000 ] && ok "rien sur l'interface d'administration" || echec "servie sur l'administration : $r"
contient "$(etat)" "ouverte jusqu'au" "alerte tant que la fenêtre est ouverte"

echo "== 4. attaques"
borne sh -c 'openssl req -x509 -newkey rsa:2048 -nodes -keyout /f.key -out /f.pem -subj "/CN=Barbacane installation" -addext subjectAltName=IP:127.0.0.1 -days 9 2>/dev/null; (openssl s_server -accept 127.0.0.1:8443 -cert /f.pem -key /f.key -www >/dev/null 2>&1 &) ; sleep 0.5'
contient "$(prendre https://127.0.0.1:8443/borne.iso)" "certificate" "faux serveur, même nom : refusé par le certificat du BIOS"
P=$(srv systemctl show -p MainPID --value "$HTTPS")
[ "${P:-0}" != 0 ] && [ "$(srv stat -c %u "/proc/$P")" != 0 ] && ok "serveur HTTPS sans droits root" || echec "serveur HTTPS en root"
srv nsenter -t "$P" -m sh -c 'ls -A /var/lib/barbacane-serveur/svc /etc/barbacane-serveur | grep -v : | grep .' >/dev/null 2>&1 && echec "le serveur HTTPS voit le registre" || ok "registre et réglages invisibles pour lui"
# Compte du service détourné : lien ou tube à la place de ses notes.
srv sh -c 'cd /run/barbacane-installation; rm -f evenements*; ln -s /etc/shadow evenements'
srv systemctl start barbacane-installation.service && srv grep -q root: /etc/shadow && ! srv grep -rq 'root:' "$R/serveur/installation-etat.json" && ok "lien piégé : ni suivi, ni effacé au bout" || echec "lien piégé"
srv sh -c 'cd /run/barbacane-installation; rm -f evenements*; mkfifo evenements'
srv timeout 20 systemctl start barbacane-installation.service && ok "tube piégé : aucun blocage" || echec "tube piégé : service bloqué"
srv sh -c 'cd /run/barbacane-installation; rm -f evenements*; for i in $(seq 3000); do echo "1 10.20.0.7 complet"; done > evenements'
srv systemctl start barbacane-installation.service && srv test ! -e /run/barbacane-installation/evenements.lu && ok "flot de notes : borné" || echec "flot de notes"
# Demandes incomplètes, en nombre : coupées, et le poste légitime est encore servi.
borne sh -c 'for i in $(seq 30); do (sleep 20 | openssl s_client -connect 10.20.0.5:443 >/dev/null 2>&1 &); done'; sleep 2
[ "$(ATTENTE=15 prendre "$URL")" = "200 20000000" ] && ok "30 connexions muettes : l'image part encore" || echec "connexions muettes : service bloqué"
borne sh -c 'for p in /proc/[0-9]*; do grep -qs openssl $p/comm && kill ${p#/proc/}; done' || true
srv sh -c "echo '{\"active\":true,\"fenetre\":{\"fin\":99999999999,\"macs\":[\"$M:0c\"]}}' > $R/serveur/installation.json"; sleep 2
srv systemctl start barbacane-installation.service
actif && echec "fenêtre sans fin acceptée" || ok "Console détournée, fenêtre trop longue : fermé"

echo "== 5. pannes"
bb installation.ouvrir --mac $M:0b --heures 1 >/dev/null && ok "ouverte de nouveau" || echec "réouverture"
r=$(borne sh -c "curl -s --cacert /ca.pem --limit-rate 1M -o /dev/null -w '%{size_download}' $URL & sleep 1; kill \$!; wait" 2>/dev/null || true)
srv systemctl start barbacane-installation.service
contient "$(etat)" '"complet": false' "téléchargement coupé : visible comme commencé"
srv systemctl kill -s KILL "$HTTPS"; sleep 0.5
srv systemctl start barbacane-installation.service; actif && [ "$(prendre "$URL")" = "200 20000000" ] && ok "serveur tué : relancé par le suivi" || echec "serveur tué : pas relancé"
srv systemctl restart nftables; [ "$(ATTENTE=2 prendre "$URL" | grep -c '^200')" = 0 ] && ok "pare-feu rechargé : fermé" || echec "ouvert après rechargement"
srv systemctl start barbacane-installation.service; [ "$(prendre "$URL")" = "200 20000000" ] && ok "puis rouvert pour le temps restant" || echec "pas rouvert"
# Fin de fenêtre : le noyau referme seul, même sans suivi.
srv systemctl stop barbacane-installation.timer barbacane-installation.path
srv nft "flush set inet barbacane installation; add element inet barbacane installation { $M:0b timeout 1s }"; sleep 2
[ "$(ATTENTE=2 prendre "$URL" | grep -c '^200')" = 0 ] && ok "fin de fenêtre sans suivi : le pare-feu referme seul" || echec "toujours ouvert"
srv sh -c "sed -i 's/\"fin\": [0-9]*/\"fin\": 5/' $R/serveur/installation.json"
srv systemctl start barbacane-installation.service; actif && echec "serveur encore là après la fin" || ok "fenêtre finie : serveur arrêté"
srv systemctl is-active -q barbacane-installation.timer && echec "suivi encore lancé" || ok "suivi arrêté"
srv systemctl start barbacane-installation.path
srv sh -c "chmod 644 $I/*.iso; echo x >> $I/barbacane-borne-en-ligne.iso"
r=$(bb installation.ouvrir --mac $M:0b --heures 1) && echec "image modifiée servie" || contient "$r" "empreinte fausse" "image modifiée : rien n'est servi"
actif && echec "serveur lancé avec une image modifiée" || ok "serveur arrêté"
srv sh -c "cd $I; sha256sum ./*.iso > SHA256SUMS"
bb installation.fermer >/dev/null; bb installation.ouvrir --mac $M:0b --heures 1 >/dev/null && ok "image remise en ordre : servie" || echec "image remise en ordre"
srv sh -c 'echo x > /var/lib/barbacane-serveur/installation/cle.cred'; srv systemctl stop "$HTTPS"
srv systemctl start barbacane-installation.service; contient "$(etat)" "désactivez puis réactivez" "clé illisible : dit quoi faire"

echo "== 6. avec le DHCP du serveur"
bb installation.desactiver >/dev/null; bb installation.activer --accepter-risque >/dev/null
bb reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 3 >/dev/null
r=$(bb installation.ouvrir --mac $M:0b --heures 1) && echec "poste non déclaré accepté" || contient "$r" "pas déclaré sur le réseau des bornes" "poste non déclaré : refusé, avec la raison"
bb reseau.autoriser --mac $M:0b >/dev/null; bb installation.ouvrir --mac $M:0b --heures 1 >/dev/null && ok "poste déclaré : ouverte" || echec "poste déclaré refusé"

echo "== 7. Console ouverte : à deux ; refermer reste possible seul"
srv sh -c "install -d -o barbacane-svc $R/administrateurs; echo '{}' > $R/administrateurs/comptes.json"
refuse "ouvrir par la commande" installation.ouvrir --mac $M:0b --heures 1
bb installation.fermer >/dev/null && ! actif && ok "fermer par la commande" || echec "fermer"
refuse "activer par la commande" installation.activer --accepter-risque
bb installation.desactiver >/dev/null && srv test ! -e /var/lib/barbacane-serveur/installation && ok "désactivée : clé détruite" || echec "désactiver"
port443 && echec "port 443 encore ouvert" || ok "plus aucun serveur HTTPS"
echo; [ "$ko" = 0 ] && echo "Installation par le réseau : $n contrôles, tous bons" || { echo "Installation par le réseau : ÉCHEC"; exit 1; }
