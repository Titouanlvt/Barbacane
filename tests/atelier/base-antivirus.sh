#!/bin/bash
# Une ISO de borne ne sort jamais sans base antivirus valide (défaut trouvé le 25/12/2026) : VRAIS barbacane, atelier.sh, build-iso.sh et
# base-clamav.sh ; freshclam, apt, réseau et xorriso simulés. Rien n'est modifié sur la machine (espace de montage privé).
# Usage : tests/atelier/base-antivirus.sh     root ; python3 minisign openssl xorriso, 15 Go libres dans /var/tmp
set -Eeuo pipefail
[ "$(id -u)" -eq 0 ] || { echo "à lancer en root" >&2; exit 2; }
if [ "${ATELIER_BANC:-}" != 1 ]; then ATELIER_BANC=1 exec unshare -m --propagation private "$0" "$@"; fi
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
W=$(mktemp -d -p /var/tmp)
# shellcheck disable=SC2317,SC2329  # appelée par trap
fin() { cd /; umount /usr/local/sbin /var/lib/clamav /run/barbacane-atelier 2>/dev/null || true; rm -rf --one-file-system "${W:?}"; }
trap fin EXIT
trap 'echo "ÉCHEC ligne $LINENO" >&2; tail -40 "$W/sortie" >&2 || true' ERR
mkdir -p "$W"/{bin,base,suivi,neuve,debs,deps,maison/cles-barbacane} /run/barbacane-atelier /var/lib/clamav

base() { # DOSSIER NOM DATE : base au vrai format, empreinte comprise
    echo "signatures $2 $3" > "$W/corps"
    printf '%-512s' "ClamAV-VDB:$3:1:1:90:$(md5sum < "$W/corps" | cut -d' ' -f1):x:t:0" > "$1/$2.cvd"; cat "$W/corps" >> "$1/$2.cvd"
}
base "$W/neuve" main "24 Dec 2026 08-00 +0000"; base "$W/neuve" daily "25 Dec 2026 08-00 +0000"
# freshclam selon $W/miroir : bon ; panne = main.cvd invalide, rien n'est remplacé (cas du 25/12) ; partiel = daily seul.
cat > "$W/bin/freshclam" <<FIN2
#!/bin/bash
case "\$(cat "$W/miroir")" in
    bon) cp "$W"/neuve/*.cvd /var/lib/clamav/ ;;
    partiel) cp "$W/neuve/daily.cvd" /var/lib/clamav/; echo "ERROR: Verification: Can't verify database integrity"; exit 1 ;;
    *) echo "ERROR: Verification: Can't verify database integrity"; exit 1 ;;
esac
FIN2
# xorriso : écrit la nouvelle ISO, ou s'arrête au milieu.
cat > "$W/bin/xorriso" <<FIN2
#!/bin/bash
while [ \$# -gt 0 ]; do case "\$1" in -outdev) S=\$2 ;; -map) [ "\$3" != /barbacane ] || D=\$2 ;; esac; shift; done
[ -n "\${S:-}" ] || exit 0
echo debut > "\$S"; [ ! -e "$W/xorriso-casse" ] || exit 5
cp "\$D/donnees.tar" "\$S"
FIN2
printf '#!/bin/bash\nexit 0\n' > "$W/bin/apt-get"; cp "$W/bin/apt-get" "$W/bin/getent"
chmod +x "$W"/bin/*
touch "$W"/debs/{usbsas-server,usbsas-hid,barbacane,barbacane-badge}_1_amd64.deb "$W/deps/x.deb" "$W/netinst.iso"
mount --bind "$W/bin" /usr/local/sbin; mount --bind "$W/base" /var/lib/clamav; mount --bind "$W/suivi" /run/barbacane-atelier

ISO="$W/maison/iso-barbacane/barbacane-borne-autonome.iso"
export HOME="$W/maison"
minisign -G -W -p "$HOME/cles-barbacane/barbacane-maj.pub" -s "$W/cle" > /dev/null
# Paquets et netinst déjà là, mais base téléchargée : les options du kit, sans --clamav.
mkdir -p "$W/depot/borne/update"; cp -r "$SRC/systeme" "$W/depot/"; rm -rf "$W/depot/systeme/mkosi/paquets"
mv "$W/depot/systeme/iso/build-iso.sh" "$W/depot/systeme/iso/vrai.sh"
# shellcheck disable=SC2016  # développé par le script écrit
printf '#!/bin/bash\nexec "$(dirname "$0")/vrai.sh" "$@" --debs %q --paquets %q --netinst %q\n' "$W/debs" "$W/deps" "$W/netinst.iso" > "$W/depot/systeme/iso/build-iso.sh"
chmod +x "$W/depot/systeme/iso/build-iso.sh"
creer() { # CODE attendu
    local c=0; "$W/depot/systeme/barbacane" executer iso.creer --type autonome --attendre --json > "$W/sortie" 2> "$W/erreur" < /dev/null || c=$?
    [ "$c" = "$1" ] || { echo "code $c au lieu de $1" >&2; return 1; }
}
json() { python3 -Ic "import json; r=json.load(open('$W/sortie')); assert $1, r"; }
intacte() { [ "$(cat "$ISO")" = "bonne ISO" ]; [ ! -e "$ISO.partiel" ]; }
mkdir -p "$(dirname "$ISO")"; echo "bonne ISO" > "$ISO"

echo "- aucune base sur le poste, téléchargement refusé : échec, ISO précédente gardée"
echo panne > "$W/miroir"; creer 1; intacte
json '"base antivirus valide" in r["erreur"] and "database.clamav.net" in r["erreur"] and "pas été touchée" in r["erreur"]'
echo "- base incomplète (daily sans main) : même refus"
echo partiel > "$W/miroir"; creer 1; intacte
echo "- écriture de l'ISO coupée : ISO précédente gardée"
echo bon > "$W/miroir"; touch "$W/xorriso-casse"; creer 1; intacte; rm "$W/xorriso-casse"
echo "- base téléchargée : ISO remplacée, date de la base dans le résultat, aucun avertissement sur elle"
creer 0; [ "$(tar -tf "$ISO" | grep -cE 'clamav/(main|daily)\.cvd$')" = 2 ]
json 'any("antivirus" in x and "25 Dec 2026" in x for x in r["resultat"]["bilan"]) and "gardée" not in str(r)'
echo "- contrôle en ligne refusé, bonne base d'un passage précédent : gardée, avec sa date en avertissement"
echo panne > "$W/miroir"; creer 0; json 'any("25 Dec 2026" in x and "gardée" in x for x in r["resultat"]["avertissements"])'
echo "- cette base abîmée sur le disque : refus"
echo "bonne ISO" > "$ISO"; echo x >> /var/lib/clamav/main.cvd; creer 1; intacte
echo "- dossier donné par --clamav (kit sans Internet) : contrôlé aussi"
mkdir "$W/kit"; cp "$W/neuve/daily.cvd" "$W/kit/"
construire() { "$W/depot/systeme/iso/build-iso.sh" --clamav "$W/kit" --sortie "$ISO" > "$W/sortie" 2>&1; }
if construire; then echo "base incomplète acceptée" >&2; false; fi
intacte; grep -q "main absent" "$W/sortie"
cp "$W/neuve/main.cvd" "$W/kit/"; construire
echo "- ISO du serveur : refuse d'embarquer une borne dont la base manque ou est incomplète, accepte la bonne"
mkdir -p "$W/vide" "$W/el"; tar -cf "$W/vide/donnees.tar" -C "$W/vide" --files-from /dev/null
tar -cf "$W/el/donnees.tar" --transform "s,^kit,./var/lib/clamav," -C "$W" kit
rm "$W/kit/main.cvd"; mkdir "$W/demi"; tar -cf "$W/demi/donnees.tar" --transform "s,^kit,./var/lib/clamav," -C "$W" kit
rm "$W/bin/xorriso" # le vrai, dans /usr/bin
for d in vide demi el; do /usr/bin/xorriso -outdev "$W/$d.iso" -map "$W/$d" /barbacane -commit > /dev/null 2>&1; done
serveur() { # ISO_EN_LIGNE : toujours en échec ici (ISO d'essai sans agent.toml), seul le motif compte
    (cd "$W" && sha256sum ./*.iso > sommes)
    ! "$SRC/serveur/iso/build-iso-serveur.sh" --iso-borne-en-ligne "$1" --iso-borne-hors-ligne "$W/el.iso" --sha256-bornes "$W/sommes" \
        --port 43117 --port-enrolement 43118 --sortie "$W/serveur.iso" > "$W/sortie" 2>&1
}
for d in vide demi; do serveur "$W/$d.iso"; grep -q "$d.iso : ISO de borne sans base antivirus valide" "$W/sortie"; done
serveur "$W/el.iso"; grep -q "pas une ISO de borne en ligne" "$W/sortie"
echo "Aucune ISO sans base antivirus valide."
