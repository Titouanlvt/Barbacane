#!/bin/bash
# shellcheck disable=SC2015,SC2054 # « test && ok || echec » : ok ne peut pas échouer ; virgules = options QEMU
# Premier démarrage GUIDÉ d'un serveur de PRODUCTION (v2.10.0), sans aucune PKI de test : « sudo barbacane »
# répondu à la console série comme par une personne (clé de secours, heure, configuration de l'ISO, clés
# publiques, demandes de certificat), cérémonie faite sur la clé USB (espace sans réseau), certificats
# déposés, premier administrateur, sauvegardes ; puis connexion à la Console avec son certificat.
#   MDP_ADMIN=FICHIER tests/serveur/qemu-guide.sh INSTALLE DOSSIER
#     INSTALLE  dossier d'un système installé par tests/serveur/qemu-serveur.sh (variable INSTALLE) depuis une
#               ISO construite avec --hache-admin, --console-serie, --configuration, sans --pki-test.
# Root ; mêmes prérequis que qemu-serveur.sh, plus minisign.
set -euo pipefail
INSTALLE=$(realpath "$1"); W=$(realpath -m "$2"); DEPOT=$(cd "$(dirname "$0")/../.." && pwd)
rm -rf "$W"; mkdir -p "$W"
ko=0
ok() { echo "OK : $*"; }
echec() { echo "ÉCHEC : $*" >&2; ko=1; }
lisible() { sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$1" | tr -d '\r'; }
mon() { echo "$2" | socat - "UNIX-CONNECT:$W/$1" >/dev/null 2>&1 || true; }

# ---------------------------------------------------------------- clés USB virtuelles
X=$W/usb; mkdir -p "$X"
minisign -G -W -f -p "$X/maj-serveur.pub" -s "$W/maj-serveur.key" >/dev/null
minisign -G -W -f -p "$X/barbacane-maj.pub" -s "$W/maj-bornes.key" >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -subj "/CN=Sauvegardes banc" \
    -addext "keyUsage=critical,keyAgreement" -keyout "$W/destinataire.cle.pem" -out "$X/destinataire.pem" 2>/dev/null
cp "$DEPOT/serveur/pki/ceremonie-racine.sh" "$X/"
qemu-img create -q -f raw "$W/transfert.img" 64M; mkfs.ext4 -q -F -L TRANSFERT -d "$X" "$W/transfert.img"
qemu-img create -q -f raw "$W/sauvegarde.img" 512M

cp "$INSTALLE/disque.qcow2" "$W/"; cp -a "$INSTALLE/tpm" "$W/"
swtpm socket --tpm2 --tpmstate "dir=$W/tpm" --ctrl "type=unixio,path=$W/swtpm.sock" --terminate --log "file=$W/swtpm.log" &
for _ in $(seq 50); do [ -S "$W/swtpm.sock" ] && break; sleep 0.1; done
qemu-system-x86_64 -enable-kvm -cpu host -m 4096 -smp 2 -bios /usr/share/ovmf/OVMF.fd -vga std -display none \
    -drive "file=$W/disque.qcow2,if=none,id=disque" -device "virtio-blk-pci,drive=disque,bootindex=1" \
    -netdev user,id=nb,restrict=on,net=10.0.2.0/24 -device virtio-net-pci,netdev=nb,addr=0x8 \
    -netdev user,id=na,restrict=on,net=10.0.3.0/24,hostfwd=tcp:127.0.0.1:47110-10.0.3.15:443 -device virtio-net-pci,netdev=na,addr=0x9 \
    -device qemu-xhci,id=xhci \
    -drive "file=$W/transfert.img,if=none,id=tr,format=raw" -device usb-storage,id=cletr,drive=tr,serial=TRANSFERT-0001 \
    -chardev "socket,id=chrtpm,path=$W/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
    -chardev "socket,id=serie,path=$W/serie.sock,server=on,wait=off,logfile=$W/demarrage.log" -serial chardev:serie \
    -monitor "unix:$W/mon.sock,server,nowait" &
PID=$!
# shellcheck disable=SC2329 # appelée par trap
fin() { kill "$PID" 2>/dev/null || true; umount "$W/coffre1" "$W/coffre2" "$W/m/t" 2>/dev/null || true; }
trap fin EXIT
# shellcheck source=tests/serveur/qemu-journal.sh
. "$DEPOT/tests/serveur/qemu-journal.sh" # connexion_console, racine, serie
attendre_console '=== BARBACANE-ETAT FIN' 600 0 || { echec "démarrage"; lisible "$W/demarrage.log" | tail -40; exit 1; }
n=$(lignes_console)
connexion_console || exit 1
printf '%s\n' "$NOUVEAU" > "$W/mdp-suite"; chmod 600 "$W/mdp-suite" # repris par qemu-durcissement.sh
lisible "$W/demarrage.log" | tail -n +"$n" | grep -q 'sudo barbacane' && ok "à la connexion : le serveur rappelle « sudo barbacane »" || echec "rappel à la connexion absent"
racine "cat /etc/barbacane-serveur/mode; ls /etc/barbacane-serveur/configuration.toml; systemctl --failed --no-legend"
grep -q '^production' "$SORTIE" && ! grep -q '●' "$SORTIE" && ok "serveur de production, configuration de l'ISO présente, aucune unité en échec" || echec "état initial : $(cat "$SORTIE")"

# ---------------------------------------------------------------- le guide, répondu par motif
# dire MOTIF DÉLAI RÉPONSE : attend l'invite (texte sans fin de ligne) parue depuis la dernière réponse
POS=0
nouveau() { lisible "$W/demarrage.log" | tail -c +"$((POS + 1))"; }
marquer_pos() { POS=$(lisible "$W/demarrage.log" | wc -c); }
dire() {
    local _
    for _ in $(seq $(($2 * 2))); do
        if nouveau | grep -- "$1" > /dev/null; then marquer_pos; serie "$3"; return 0; fi
        sleep 0.5
    done
    echec "guide : « $1 » jamais affiché ; fin de la console : $(nouveau | tail -n 6 | tr '\n' ' ' | cut -c1-500)"; return 1
}
fait() { # LIBELLÉ DÉLAI
    local _ t
    for _ in $(seq $(($2 * 2))); do
        t=$(nouveau)
        if grep -q 'Entrée pour continuer' <<<"$t"; then
            if grep -q '^  Fait\.' <<<"$t"; then ok "guide : $1"; else echec "guide : $1 : $(tail -n 5 <<<"$t" | tr '\n' ' ' | cut -c1-500)"; fi
            TEXTE=$t; marquer_pos; serie ""; return 0
        fi
        sleep 0.5
    done
    echec "guide : $1 : sans réponse"; return 1
}
INVITE='q : quitter >'
echo "== guide, première partie"
marquer_pos; serie "barbacane"
dire "$INVITE" 60 ""
for _ in $(seq 60); do nouveau | grep 'Retaper la clé' >/dev/null && break; sleep 0.5; done
SECOURS=$(nouveau | sed -n '/ranger au coffre/,/Retaper/p' | sed '1d;$d' | tr -d ' \n')
dire 'Retaper la clé' 10 "$SECOURS"; fait "clé de secours montrée, copie contrôlée, effacée du serveur" 60
dire "$INVITE" 30 ""; dire 'Nouvelle date' 30 ""; fait "heure dite juste" 30
dire "$INVITE" 30 ""; dire 'Fichier \[/etc' 30 ""; dire 'Appliquer ces changements' 60 "o"; fait "configuration de l'ISO relue puis appliquée" 60
# Le profil est dans la configuration : l'étape du préréglage est alors déjà faite.
dire "$INVITE" 30 ""; dire 'usb:maj-serveur.pub' 30 ""; fait "clé publique des mises à jour du serveur" 60
dire "$INVITE" 30 ""; dire 'usb:barbacane-maj.pub' 30 ""; fait "clé publique des mises à jour des bornes" 60
dire "$INVITE" 30 ""; dire 'Copier maintenant les demandes' 30 "o"; dire 'Entrée pour continuer' 90 ""
dire "$INVITE" 30 "q"; sleep 2
racine "barbacane executer site.lister --json; barbacane executer conservation.etat --json; barbacane executer cle-usb.lister --json"
grep -q accueil "$SORTIE" && grep -q 365 "$SORTIE" && grep -qi EXEMPLE0001 "$SORTIE" && ok "site, durée des journaux et clé USB de la configuration en place" || echec "configuration appliquée : $(tr '\n' ' ' < "$SORTIE" | cut -c1-600)"

racine "barbacane executer configuration.verifier --fichier usb:absent.toml"
[ "$RC" = 2 ] && grep -q 'introuvable sur la clé.*maj-serveur.pub' "$SORTIE" && ok "fichier absent de la clé : refusé, contenu de la clé montré" || echec "fichier absent : code $RC, $(tr '\n' ' ' < "$SORTIE" | cut -c1-300)"

[ "$RC" = 2 ] && grep -q 'fichier /etc/barbacane-serveur/configuration.toml' "$SORTIE" && ok "fichier absent : chemin du fichier de l'ISO donné" || echec "chemin du fichier de l'ISO absent du message"
racine "mkdir -p /root/vide; barbacane executer pki.deposer --dossier /root/vide --simuler; echo code=\$?; barbacane executer pki.deposer --dossier usb:signes --simuler; echo code=\$?; rmdir /root/vide"
[ "$(grep -c "lancer d'abord pki.demandes\|Lancer d'abord pki.demandes" "$SORTIE")" -ge 2 ] && ! grep -q 'code=0' "$SORTIE" && ok "certificats absents : la simulation échoue et dit de lancer pki.demandes" || echec "pki.deposer --simuler : $(tr '\n' ' ' < "$SORTIE" | cut -c1-400)"

echo "== cérémonie (clé USB retirée du serveur, espace sans réseau)"
mon mon.sock "device_del cletr"; sleep 3
mon mon.sock "drive_del tr"; sleep 1
M=$W/m; mkdir -p "$M/t" "$W/coffre1" "$W/coffre2"
mount -o loop "$W/transfert.img" "$M/t"
# La cérémonie exige deux supports distincts.
mount -t tmpfs coffre1 "$W/coffre1"; mount -t tmpfs coffre2 "$W/coffre2"
P1=$(openssl rand -hex 12); P2=$(openssl rand -hex 12)
for a in "initialiser 'Banc 2026' $W/coffre1 $W/coffre2 $M/t" "signer $W/coffre1 $M/t"; do
    printf '%s\n%s\n' "$P1" "$P2" | DETENTEURS='Détenteur A (banc), Détenteur B (banc)' unshare -n -m sh -c \
        "mount -t sysfs sysfs /sys; bash $M/t/ceremonie-racine.sh $a" >> "$W/ceremonie.txt" 2>&1 || echec "cérémonie : $(tail -4 "$W/ceremonie.txt")"
done
[ -s "$M/t/signes/serveur-chaine.pem" ] && ok "cérémonie : demandes du serveur lues sur la clé, certificats signés" || echec "cérémonie sans résultat"
cp "$M/t/signes/racine.pem" "$W/racine.pem"; sync; umount "$M/t"
mon mon.sock "drive_add 0 file=$W/transfert.img,if=none,id=tr2,format=raw"
mon mon.sock "device_add usb-storage,id=cletr2,drive=tr2,serial=TRANSFERT-0001"; sleep 5

echo "== guide, seconde partie"
marquer_pos; serie "barbacane"
dire "$INVITE" 60 ""; dire 'Copier maintenant les demandes' 30 "n"; dire 'usb:signes' 30 ""; fait "certificats de la cérémonie déposés" 180
if [ "$ko" != 0 ]; then # sans certificats, la suite n'a pas de sens
    dire "$INVITE" 30 "q"; sleep 1; racine "journalctl -u barbacane-cles -n 40 -o cat --no-pager; systemctl status barbacane-cles --no-pager"
    cat "$SORTIE"; exit 1
fi
MDPC="Phrase du premier administrateur, banc"
printf '%s\n' "$MDPC" > "$W/mdp-console"
dire "$INVITE" 60 ""; dire 'Identifiant' 30 "a.martin"; dire 'Dossier du certificat' 30 ""
dire 'Mot de passe de la Console' 30 "$MDPC"; dire 'Encore une fois' 30 "$MDPC"
fait "premier administrateur et son certificat" 90
MDP12=$(sed -n 's/.*affiché une seule fois : \([^ ]*\).*/\1/p' <<<"$TEXTE" | head -1)
grep -q "$MDPC" <<<"$TEXTE" && echec "mot de passe visible à l'écran"
dire "$INVITE" 30 ""; dire 'Entrée pour continuer' 30 ""     # second administrateur : dans la Console
dire "$INVITE" 30 ""; dire 'usb:destinataire.pem' 30 ""; fait "certificat de la clé de sauvegarde" 60
dire "$INVITE" 30 ""; dire 'usb:coffre' 30 ""; fait "clé publique de signature copiée" 60
mon mon.sock "drive_add 0 file=$W/sauvegarde.img,if=none,id=sauv,format=raw"
mon mon.sock "device_add usb-storage,id=clesauv,drive=sauv,serial=SAUV-0001"; sleep 5
dire "$INVITE" 30 ""
for _ in $(seq 40); do nouveau | grep 'Disque (/dev' >/dev/null && break; sleep 0.5; done
D=$(nouveau | grep '0,5 Go' | grep -o '/dev/[a-z]*' | head -1)
dire 'Disque (/dev' 10 "${D:-/dev/inconnu}"; dire 'Nom du support' 20 ""; dire "pour l'effacer" 30 "${D:-/dev/inconnu}"
fait "support de sauvegarde $D préparé" 90
# Le plan vient de la configuration de l'ISO : étape déjà faite.
dire "$INVITE" 30 ""; fait "première sauvegarde" 180
dire 'Le reste se fait plus tard\|Tout est fait' 30 ""
sleep 2
racine "barbacane executer serveur.etat --json; systemctl --failed --no-legend; systemctl is-enabled barbacane-sauvegarde.timer; ls /root"
python3 -Ic "
import json,sys
t=open('$SORTIE').read(); r=json.JSONDecoder().raw_decode(t[t.index('{'):])[0]['resultat']
print('reste :', r['a_faire']); sys.exit(0 if len(r['a_faire'])==1 and 'Second' in r['a_faire'][0] else 1)" \
    && ! grep -q '●\|cle-de-secours' "$SORTIE" && ok "il ne reste que le second administrateur ; aucune unité en échec, clé de secours absente" \
    || echec "état final : $(tr '\n' ' ' < "$SORTIE" | cut -c1-900)"

echo "== Console avec le certificat remis"
mon mon.sock "device_del cletr2"; sleep 3; mount -o loop,ro "$W/transfert.img" "$M/t"
openssl pkcs12 -in "$M/t/a.martin.p12" -passin "pass:$MDP12" -nodes -out "$W/a.martin.pem" 2>/dev/null || echec "certificat illisible avec son mot de passe"
umount "$M/t"
U=https://passerelle.barbacane.invalid:47110
C=(--silent --max-time 30 --cacert "$W/racine.pem" --resolve passerelle.barbacane.invalid:47110:127.0.0.1 --cert "$W/a.martin.pem" -b "$W/jar" -c "$W/jar")
curl "${C[@]}" -o "$W/cx.html" "$U/connexion" || true
csrf() { sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$1" | head -1; }
curl "${C[@]}" -o /dev/null --data-urlencode "csrf=$(csrf "$W/cx.html")" --data-urlencode identifiant=a.martin --data-urlencode "mot_de_passe=$MDPC" "$U/connexion" || true
code=$(curl "${C[@]}" -o "$W/serveur.html" -w '%{http_code}' "$U/serveur" || true)
[ "$code" = 200 ] && ! grep -q 'MODE TEST' "$W/serveur.html" && grep -q coffre-1 "$W/serveur.html" \
    && ok "Console de production ouverte (chaîne vérifiée contre la racine de la cérémonie), sauvegarde visible" || echec "Console : $code"
# Seul administrateur, sans second auparavant : désactivation immédiate, avec le mot de passe.
curl "${C[@]}" -o "$W/seul.html" --data-urlencode "csrf=$(csrf "$W/serveur.html")" --data-urlencode "mot_de_passe=$MDPC" "$U/serveur/administrateur-seul" || true
curl "${C[@]}" -o "$W/serveur2.html" "$U/serveur" || true
grep -q '<b>Administrateur seul</b>' "$W/serveur2.html" && ok "administrateur seul dès le premier jour : immédiat, bandeau affiché" || echec "administrateur seul refusé"
mon mon.sock system_powerdown; for _ in $(seq 60); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
echo "BILAN : $([ "$ko" = 0 ] && echo "tout est bon" || echo "des échecs")"
exit "$ko"
