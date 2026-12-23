#!/bin/bash
# shellcheck disable=SC2015,SC2054 # « test && ok || echec » : ok ne peut pas échouer ; virgules = options QEMU
# Banc de la CÉRÉMONIE de la racine de production (serveur/pki/ceremonie-racine.sh) dans une machine
# virtuelle SANS AUCUNE carte réseau, démarrée sur le live Debian 13 officiel (sha256 vérifié par
# l'appelant), avec trois clés USB virtuelles (deux coffres, un transfert), puis usage du résultat :
#   1. serveur simulé : clés nées dans un TPM logiciel (swtpm, barbacane-cles en PRODUCTION), demandes
#      de certificat (serveur, CA bornes, CA administrateurs) copiées sur la clé de transfert ;
#   2. cérémonie dans la VM : initialiser (racine + CA serveur, clés chiffrées sur les deux coffres,
#      relues), signer les demandes, procès-verbaux ;
#   3. contrôles hors VM : aucune clé en clair sur les supports, coffres identiques, déchiffrement par
#      la bonne phrase seulement, chaînes vérifiées, certificats = clés du TPM, aucune marque TEST ;
#   4. PRODUCTION avec cette PKI : service des clés et passerelle démarrés en mode production,
#      borne enrôlée par la CA émettrice du TPM et acceptée en mTLS (chaîne vérifiée contre la racine
#      de la cérémonie), certificat de la PKI de TEST refusé.
#   tests/serveur/ceremonie-qemu.sh LIVE_ISO BINS_2_4_0 DOSSIER
# Root ; qemu-system-x86, swtpm, tpm2-tools, openssl, socat, curl, xorriso, e2fsprogs.
set -euo pipefail
ISO=$(realpath "$1"); N=$(realpath "$2"); W=$(realpath -m "$3")
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ko=0 nok=0
ok() { nok=$((nok + 1)); echo "OK : $*"; }
echec() { echo "ÉCHEC : $*" >&2; ko=1; }
rm -rf "$W"; mkdir -p "$W"
PIDS=()
# shellcheck disable=SC2329 # appelée par trap
fin() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; for m in "$W"/m/*; do umount "$m" 2>/dev/null || true; done; }
trap fin EXIT
P1="Moitie-detenteur-1-$(head -c 9 /dev/urandom | base64 | tr -dc a-zA-Z0-9)"
P2="Moitie-detenteur-2-$(head -c 9 /dev/urandom | base64 | tr -dc a-zA-Z0-9)"

echo "== 1. Serveur simulé : clés nées dans le TPM (production), demandes de certificat"
port=$(shuf -i 22000-29000 -n 1)
mkdir -p "$W/tpm"
swtpm socket --tpmstate "dir=$W/tpm" --tpm2 --server "type=tcp,port=$port" --ctrl "type=tcp,port=$((port + 1))" \
    --flags not-need-init,startup-clear > /dev/null 2>&1 &
PIDS+=($!); sleep 1
K=$W/cles
mkdir -p "$K"
cat > "$K/cles.conf" <<FIN
mode = production
moteur = tpm
tcti = swtpm:port=$port
magasin = $K/magasin
etat = $K/etat
travail = $K/travail
sockets = $K/sockets
uid_services = $(id -u)
uid_racine = $(id -u)
ca_bornes = $K/ca-bornes.pem
ca_administrateurs = $K/ca-administrateurs.pem
racine = $K/racine.pem
FIN
"$N/barbacane-cles" initialiser "$K/cles.conf" > "$W/init.txt"
X=$W/transfert-src
mkdir -p "$X/demandes"
cp "$REPO/serveur/pki/ceremonie-racine.sh" "$X/"
"$N/barbacane-cles" demande "$K/cles.conf" serveur "serveur banc" passerelle.barbacane.invalid 10.0.2.15 10.0.3.15 > "$X/demandes/serveur.csr"
"$N/barbacane-cles" demande "$K/cles.conf" ca-bornes "CA bornes banc" > "$X/demandes/ca-bornes.csr"
"$N/barbacane-cles" demande "$K/cles.conf" ca-administrateurs "CA administrateurs banc" > "$X/demandes/ca-administrateurs.csr"
for c in serveur ca-bornes ca-administrateurs; do
    echo "$c $("$N/barbacane-cles" publique "$K/cles.conf" "$c" | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)" >> "$X/demandes/empreintes-cles.txt"
done
# 6 clés de signature et, depuis la v2.5.0, la clé d'échange des clés de secours des bornes : chacune
# nommément « NeeDansLeTpm », aucune autre.
nees=$(grep 'NeeDansLeTpm' "$W/init.txt" | cut -d' ' -f1 | LC_ALL=C sort | tr '\n' ' ')
[ "$nees" = "audit ca-administrateurs ca-bornes sauvegarde secours serveur syslog-client " ] \
    && ok "serveur simulé (production) : 6 clés de signature et la clé d'échange des clés de secours nées dans le TPM, 3 demandes de certificat signées par le TPM" \
    || echec "clés du serveur simulé : $(cat "$W/init.txt")"

echo "== 2. Cérémonie dans une VM SANS carte réseau (live Debian 13, clés USB virtuelles)"
for n in coffre1 coffre2; do truncate -s 64M "$W/$n.img"; mkfs.ext4 -q -L "${n^^}" "$W/$n.img"; done
truncate -s 64M "$W/transfert.img"; mkfs.ext4 -q -L TRANSFERT -d "$X" "$W/transfert.img"
xorriso -osirrox on -indev "$ISO" -extract /live/vmlinuz "$W/vmlinuz" -extract /live/initrd.img "$W/initrd.img" >/dev/null 2>&1
qemu-system-x86_64 -enable-kvm -cpu host -m 2048 -smp 2 -nic none -display none \
    -kernel "$W/vmlinuz" -initrd "$W/initrd.img" -append "boot=live components console=ttyS0,115200n8" \
    -drive "file=$ISO,media=cdrom,readonly=on" -device qemu-xhci \
    -drive "if=none,id=c1,format=raw,file=$W/coffre1.img" -device usb-storage,drive=c1 \
    -drive "if=none,id=c2,format=raw,file=$W/coffre2.img" -device usb-storage,drive=c2 \
    -drive "if=none,id=tr,format=raw,file=$W/transfert.img" -device usb-storage,drive=tr \
    -chardev "socket,id=serie,path=$W/serie.sock,server=on,wait=off,logfile=$W/console.log" -serial chardev:serie \
    -monitor "unix:$W/mon.sock,server,nowait" &
PIDS+=($!)
lisible() { sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$W/console.log" | tr -d '\r'; }
serie() { printf '%s\r' "$1" | socat - "UNIX-CONNECT:$W/serie.sock" >/dev/null 2>&1 || true; }
attendre() { # MOTIF DÉLAI LIGNE
    local _; for _ in $(seq "$2"); do lisible | tail -n +"$(($3 + 1))" | grep -iE "$1" > /dev/null && return 0; sleep 1; done; return 1
}
n=0
attendre 'login:' 300 0 || { echec "live : pas d'invite de connexion"; lisible | tail -20; exit 1; }
n=$(lisible | wc -l); serie user; attendre 'password:' 30 "$n"; n=$(lisible | wc -l); serie live
attendre '\$ *$' 60 "$n" || { echec "live : connexion refusée"; exit 1; }
n=$(lisible | wc -l); serie "sudo -i"; attendre '# *$' 30 "$n" || { echec "live : sudo"; exit 1; }
serie "stty -echo; export TERM=dumb"; sleep 2
NV=0
vm() { # COMMANDE DÉLAI → sortie dans $W/vm-N.txt, code dans RC
    NV=$((NV + 1)); local l; l=$(lisible | wc -l)
    serie "( $1 ) > /root/c-$NV.out 2>&1; r=\$?; echo ==DEB""UT-$NV==; cat /root/c-$NV.out; echo ==F""IN-$NV== \$r"
    if attendre "==FIN-$NV== [0-9]+" "${2:-120}" "$l"; then
        lisible | tail -n +"$((l + 1))" | sed -n "/==DEBUT-$NV==/,/==FIN-$NV==/p" | sed '1d;$d' > "$W/vm-$NV.txt"
        RC=$(lisible | tail -n +"$((l + 1))" | sed -n "s/.*==FIN-$NV== \([0-9]*\).*/\1/p" | head -1)
    else echo "(sans réponse)" > "$W/vm-$NV.txt"; RC=1; fi
    SORTIE=$W/vm-$NV.txt
}
vm "ls /sys/class/net; ip route; ip -br link; mkdir -p /media/c1 /media/c2 /media/t && mount LABEL=COFFRE1 /media/c1 && mount LABEL=COFFRE2 /media/c2 && mount LABEL=TRANSFERT /media/t && ls /media/t /media/t/demandes"
cp "$SORTIE" "$W/poste.txt"
[ "$RC" = 0 ] && [ "$(head -1 "$SORTIE")" = lo ] && ! grep -q '^default\|via' "$SORTIE" \
    && ok "poste de cérémonie : aucune interface réseau hors « lo », aucune route ; 3 clés USB montées" || echec "poste : $(tr '\n' ' ' < "$SORTIE")"
vm "printf '%s\n%s\n' '$P1' '$P2' | DETENTEURS='Détenteur A (banc), Détenteur B (banc)' bash /media/t/ceremonie-racine.sh initialiser 'Labo 2026' /media/c1 /media/c2 /media/t" 600
cp "$SORTIE" "$W/ceremonie-initialiser.txt"
[ "$RC" = 0 ] && grep -q 'EMPREINTE SHA-256 DE LA RACINE' "$SORTIE" && [ "$(grep -c 'clés relues et vérifiées' "$SORTIE")" = 2 ] \
    && ok "cérémonie : racine P-384 et CA serveur générées, clés chiffrées sur les 2 coffres et relues ($(grep -o 'RACINE[^:]*: .*' "$SORTIE" | cut -c1-120))" \
    || echec "initialiser : $(tail -5 "$SORTIE")"
vm "printf '%s\n%s\n' '$P1' 'mauvaise-moitie-de-phrase' | bash /media/t/ceremonie-racine.sh signer /media/c1 /media/t; echo code=\$?" 300
grep -q 'code=1' "$SORTIE" && grep -q 'phrase erronée' "$SORTIE" && ok "cérémonie : signature refusée avec une mauvaise moitié de phrase" || echec "mauvaise phrase : $(tail -3 "$SORTIE")"
vm "printf '%s\n%s\n' '$P1' '$P2' | DETENTEURS='Détenteur A (banc), Détenteur B (banc)' bash /media/t/ceremonie-racine.sh signer /media/c1 /media/t" 600
cp "$SORTIE" "$W/ceremonie-signer.txt"
[ "$RC" = 0 ] && grep -q 'serveur : CN=' "$SORTIE" && ok "cérémonie : CA bornes, CA administrateurs (racine) et serveur (CA serveur) signés depuis les demandes" \
    || echec "signer : $(tail -5 "$SORTIE")"
vm "cp -a /media/c1/base/. /media/c2/base/ && printf '%s\n%s\n' '$P1' '$P2' | bash /media/t/ceremonie-racine.sh crl /media/c2 /media/t && sync && umount /media/c1 /media/c2 /media/t && free -m | head -2" 300
[ "$RC" = 0 ] && ok "cérémonie : base recopiée sur le second coffre, CRL de la racine et de la CA serveur republiées depuis ce coffre" || echec "crl : $(tail -3 "$SORTIE")"
echo system_powerdown | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null 2>&1 || true
# Le live demande de retirer le support avant de s'arrêter : arrêt de QEMU après l'extinction.
attendre 'remove the live-medium|reboot: Power down' 90 "$(($(lisible | wc -l) - 5))" || true
echo quit | socat - "UNIX-CONNECT:$W/mon.sock" >/dev/null 2>&1 || true
for _ in $(seq 30); do kill -0 "${PIDS[-1]}" 2>/dev/null || break; sleep 1; done
kill "${PIDS[-1]}" 2>/dev/null || true

echo "== 3. Contrôles des supports (hors VM)"
mkdir -p "$W/m/c1" "$W/m/c2" "$W/m/t"
mount -o loop,ro "$W/coffre1.img" "$W/m/c1"; mount -o loop,ro "$W/coffre2.img" "$W/m/c2"; mount -o loop,ro "$W/transfert.img" "$W/m/t"
cp -a "$W/m/t/proces-verbaux" "$W/m/t/signes" "$W/"
grep -rl 'BEGIN PRIVATE KEY\|BEGIN EC PRIVATE KEY' "$W/m" && echec "clé EN CLAIR sur un support" \
    || ok "aucune clé en clair sur les coffres ni sur la clé de transfert"
[ "$(grep -l 'BEGIN ENCRYPTED PRIVATE KEY' "$W"/m/c1/*.pem | wc -l)" = 2 ] && cmp -s "$W/m/c1/racine.cle.chiffree.pem" "$W/m/c2/racine.cle.chiffree.pem" \
    && cmp -s "$W/m/c1/base/racine/index.txt" "$W/m/c2/base/racine/index.txt" && cmp -s "$W/m/c1/base/ca-serveur/index.txt" "$W/m/c2/base/ca-serveur/index.txt" \
    && ok "coffres identiques : racine et CA serveur chiffrées (PKCS#8 scrypt, AES-256), mêmes certificats émis dans la base des CA (le second coffre porte en plus la dernière CRL)" || echec "coffres différents ou incomplets"
printf '%s|%s' "$P1" "$P2" > "$W/phrase"
openssl pkcs8 -in "$W/m/c2/racine.cle.chiffree.pem" -passin "file:$W/phrase" -out /dev/null 2>/dev/null \
    && ! openssl pkcs8 -in "$W/m/c2/racine.cle.chiffree.pem" -passin "pass:$P1|autre" -out /dev/null 2>/dev/null \
    && ok "clé racine du second coffre : déchiffrée par la phrase complète (deux moitiés), refusée sinon" || echec "déchiffrement du coffre 2"
rm -f "$W/phrase"
S=$W/signes
openssl verify -CAfile "$S/racine.pem" "$S/ca-bornes.pem" "$S/ca-administrateurs.pem" >/dev/null \
    && awk '/BEGIN CERT/{n++} {print > (d "/sc" n ".pem")}' d="$W" "$S/serveur-chaine.pem" \
    && openssl verify -CAfile "$S/racine.pem" -untrusted "$W/sc2.pem" "$W/sc1.pem" >/dev/null \
    && ok "chaînes vérifiées : racine → CA bornes, CA administrateurs ; racine → CA serveur → serveur" || echec "chaînes"
pubh() { openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
[ "$(pubh "$W/sc1.pem")" = "$(sed -n 's/^serveur //p' "$X/demandes/empreintes-cles.txt")" ] \
    && [ "$(pubh "$S/ca-bornes.pem")" = "$(sed -n 's/^ca-bornes //p' "$X/demandes/empreintes-cles.txt")" ] \
    && [ "$(pubh "$S/ca-administrateurs.pem")" = "$(sed -n 's/^ca-administrateurs //p' "$X/demandes/empreintes-cles.txt")" ] \
    && ok "certificats signés = clés nées dans le TPM du serveur (aucune clé sortie du serveur)" || echec "certificats et clés du TPM différents"
cat "$S"/*.pem | openssl crl2pkcs7 -nocrl -certfile /dev/stdin 2>/dev/null | openssl pkcs7 -print_certs -noout | grep -q TEST \
    && echec "marque TEST dans la PKI de production" || ok "aucune marque TEST dans la PKI de la cérémonie"
ls "$W"/proces-verbaux/*.txt > "$W/pv.liste"
[ "$(wc -l < "$W/pv.liste")" = 4 ] && grep -q 'EMPREINTE SHA-256 DE LA RACINE' "$W"/proces-verbaux/*initialisation.txt \
    && [ "$(grep -l 'Signatures des détenteurs' "$W"/proces-verbaux/*signature.txt | wc -l)" = 1 ] \
    && [ "$(grep -l 'CÉRÉMONIE INTERROMPUE' "$W"/proces-verbaux/*signature.txt | wc -l)" = 1 ] \
    && ok "4 procès-verbaux (initialisation, tentative interrompue par la mauvaise phrase, signature, CRL), empreinte de la racine, signatures des détenteurs" \
    || echec "procès-verbaux : $(tr '\n' ' ' < "$W/pv.liste")"
openssl crl -in "$S/crl-racine.pem" -noout -verify -CAfile "$S/racine.pem" 2>&1 | grep -q 'verify OK' \
    && ok "CRL de la racine signée ($(openssl crl -in "$S/crl-racine.pem" -noout -nextupdate))" || echec "CRL de la racine"
umount "$W/m/c1" "$W/m/c2" "$W/m/t"

echo "== 4. Production avec la PKI de la cérémonie"
cp "$S/racine.pem" "$S/ca-bornes.pem" "$S/ca-administrateurs.pem" "$K/"
"$N/barbacane-cles" servir "$K/cles.conf" 2> "$W/service.log" &
PIDS+=($!)
for _ in $(seq 50); do grep -q prêt "$W/service.log" 2>/dev/null && break; sleep 0.2; done
grep -q prêt "$W/service.log" && ! grep -q 'MODE TEST' "$W/service.log" \
    && ok "service des clés en PRODUCTION avec les CA de la cérémonie (rattachées à la racine attendue)" || echec "service : $(cat "$W/service.log")"
E=$W/etat; mkdir -p "$E"
"$N/barbacane-cles" crl "$K/cles.conf" bornes > "$E/crl-bornes.pem"
PG=$(shuf -i 20000-29990 -n 1); PE=$((PG + 2))
cat > "$W/passerelle.conf" <<FIN
mode = production
adresse = 127.0.0.1
port = $PG
port_enrolement = $PE
chaine_serveur = $S/serveur-chaine.pem
ca_bornes = $S/ca-bornes.pem
racine = $S/racine.pem
crl_bornes = $E/crl-bornes.pem
registre = $E/registre
cles = $K/sockets/passerelle/socket
FIN
sed "s|$K/sockets/passerelle/socket|$K/sockets/console/socket|" "$W/passerelle.conf" > "$W/registre.conf"
"$N/barbacane-passerelle" "$W/passerelle.conf" > "$W/passerelle.log" 2>&1 &
PIDS+=($!); sleep 1.5
H=passerelle.barbacane.invalid
CP=(--silent --max-time 30 --cacert "$S/racine.pem")
j=$("$N/barbacane-registre" "$W/registre.conf" jeton site-1 | tail -n 1)
openssl ecparam -name prime256v1 -genkey -noout -out "$W/borne.cle"
openssl req -new -key "$W/borne.cle" -sha256 -subj "/CN=borne" -out "$W/borne.csr"
csr=$(sed ':a;N;$!ba;s/\n/\\n/g' "$W/borne.csr")
r=$(curl "${CP[@]}" --resolve "$H:$PE:127.0.0.1" -H 'Content-Type: application/json' \
    --data "{\"version\":1,\"jeton\":\"${j#*-}\",\"csr_pem\":\"$csr\\n\",\"version_logiciel\":\"2.4.0\"}" "https://$H:$PE/enrolement/demande" || true)
id=$(sed -n 's/.*"demande_id":"\([0-9a-f]*\)".*/\1/p' <<<"$r"); emp=$(sed -n 's/.*"empreinte":"\([0-9a-f]*\)".*/\1/p' <<<"$r")
"$N/barbacane-registre" "$W/registre.conf" valider "$id" "$emp" borne-prod >/dev/null || true
r=$(curl "${CP[@]}" --resolve "$H:$PE:127.0.0.1" -H 'Content-Type: application/json' --data "{\"version\":1,\"demande_id\":\"$id\"}" "https://$H:$PE/enrolement/retrait" || true)
printf '%b' "$(sed -n 's/.*"certificat_pem":"\([^"]*\)".*/\1/p' <<<"$r")" > "$W/borne.pem"
openssl verify -CAfile "$S/racine.pem" -untrusted "$S/ca-bornes.pem" "$W/borne.pem" >/dev/null 2>&1 \
    && ok "production : borne enrôlée (TLS de la passerelle vérifié contre la racine de la cérémonie), certificat émis par la CA bornes du TPM" \
    || echec "production : enrôlement : $r"
r=$(curl "${CP[@]}" --cert "$W/borne.pem" --key "$W/borne.cle" --resolve "$H:$PG:127.0.0.1" "https://$H:$PG/sante" || true)
grep -q '"etat":"ok"' <<<"$r" && ok "production : borne acceptée en mTLS : $r" || echec "production : mTLS : $r"
"$REPO/serveur/pki/racine-test.sh" "$W/pki-test" >/dev/null 2>&1
r=$(curl "${CP[@]}" --cert "$W/pki-test/bornes/borne-01.cert.pem" --key "$W/pki-test/bornes/borne-01.cle.pem" \
    --resolve "$H:$PG:127.0.0.1" "https://$H:$PG/sante" 2>&1 || true)
! grep -q '"etat":"ok"' <<<"$r" && ok "production : certificat de borne de la PKI de TEST refusé à la poignée de main" || echec "certificat de TEST accepté"
sed -e "s|$S/ca-bornes.pem|$W/pki-test/ca-bornes/cert.pem|" -e "s|$S/serveur-chaine.pem|$W/pki-test/serveur/chaine.pem|" "$W/passerelle.conf" > "$W/passerelle-test.conf"
if "$N/barbacane-passerelle" --verifier-config "$W/passerelle-test.conf" > "$W/refus.txt" 2>&1; then echec "production : PKI de TEST acceptée"
else ok "production : passerelle configurée avec la PKI de TEST refusée au démarrage ($(head -c 110 "$W/refus.txt"))"; fi
echo "BILAN : $nok OK"
[ "$ko" = 0 ] && echo "CÉRÉMONIE : OK"
exit "$ko"
