#!/bin/bash
# Atelier (systeme/atelier.sh) et kit sans Internet (systeme/kit/installer.sh), conduits au clavier dans
# tmux, puis par commande (systeme/barbacane) : clé de signature, ISO, copie sur une clé USB (disque loop), préparation du kit, installation du
# kit, puis ISO du serveur sur le poste installé. Constructions, apt et réseau sont simulés : ce banc
# vérifie le menu et les options transmises, pas les ISO (tests/iso/). Rien n'est modifié sur la machine :
# espace de montage privé, dossiers système masqués.
# Usage : tests/atelier/menu.sh [DOSSIER_CAPTURES]   root ; tmux dialog python3 openssl minisign xorriso
set -Eeuo pipefail
[ "$(id -u)" -eq 0 ] || { echo "à lancer en root" >&2; exit 2; }
if [ "${ATELIER_BANC:-}" != 1 ]; then ATELIER_BANC=1 exec unshare -m --propagation private "$0" "$@"; fi
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
CAPTURES=${1:-}
W=$(mktemp -d); X=(tmux -f /dev/null -S "$W/tmux")
CLE=''
# shellcheck disable=SC2317,SC2329  # appelée par trap
fin() { "${X[@]}" kill-server 2>/dev/null || true; [ -z "$CLE" ] || losetup -d "$CLE" || true; cd /; umount "$W/usb" 2>/dev/null || true; umount -R /opt /run/barbacane-atelier /usr/local/sbin /usr/local/bin /etc/os-release 2>/dev/null || true; rm -rf --one-file-system "${W:?}"; }
trap fin EXIT
trap 'echo "ÉCHEC ligne $LINENO" >&2; "${X[@]}" capture-pane -p -t a >&2 || true' ERR

# ------------------------------------------------------------------ machine simulée
mkdir -p "$W"/{bin,commande,opt,run,depot,maison,suivi}
truncate -s 64M "$W/cle.img"; mkfs.ext4 -q "$W/cle.img"; CLE=$(losetup -f --show "$W/cle.img")
printf 'PRETTY_NAME="Debian 13"\nVERSION_CODENAME=trixie\n' > "$W/os-release"
cat > "$W/bin/lsblk" <<FIN
#!/bin/bash
case "\$*" in
    -bJo*) # sans udev (conteneur), le vrai lsblk ne voit ni la clé ni son format
        echo '{"blockdevices":[{"path":"$CLE","size":67108864,"model":"Cle de test","serial":"CLE-0001","tran":"usb","type":"disk","fstype":"ext4","mountpoints":[null]},
        {"path":"/dev/sda","size":500107862016,"model":"Interne","serial":"INT-1","tran":"sata","type":"disk","fstype":null,"mountpoints":["/"]},
        {"path":"/dev/sdy","size":500107862016,"model":"Systeme USB","serial":"SYS-1","tran":"usb","type":"disk","fstype":null,"mountpoints":[null],
         "children":[{"path":"/dev/sdy1","fstype":"ext4","mountpoints":["/"]}]}]}' ;;
    *) exec /usr/bin/lsblk "\$@" ;;
esac
FIN
# apt et dpkg-query : tout est « installé », rien n'est touché.
printf '#!/bin/bash\necho "apt-get $*" >> %q\n' "$W/apt" > "$W/bin/apt-get"
printf '#!/bin/bash\necho "install ok installed"\n' > "$W/bin/dpkg-query"
# shellcheck disable=SC2016  # développé par le script simulé
printf '#!/bin/bash\nmkdir -p "$3/var/cache/apt/archives"; echo x > "$3/var/cache/apt/archives/dialog_1_amd64.deb"\n' > "$W/bin/debootstrap"
printf '#!/bin/bash\nexit 0\n' > "$W/bin/chroot"
printf '#!/bin/bash\necho "Package: dialog"\n' > "$W/bin/dpkg-scanpackages"
cat > "$W/bin/wget" <<'FIN'
#!/bin/bash
case "$3" in
    */SHA256SUMS) printf '%s  debian-13.9.0-amd64-netinst.iso\n' "$(echo netinst | sha256sum | cut -d' ' -f1)" > "$3" ;;
    *) echo netinst > "$3" ;;
esac
FIN
# Dépôt minimal : vrais menu et installeur, scripts de construction simulés qui notent leurs options.
mkdir -p "$W"/depot/{systeme/{iso,kit,mkosi/paquets},serveur/{iso,maj,commande},borne/update,target/release}
cp "$SRC"/systeme/{atelier.sh,barbacane} "$W/depot/systeme/"; cp "$SRC/systeme/kit/installer.sh" "$W/depot/systeme/kit/"
cp -r "$SRC/systeme/badge" "$W/depot/systeme/"
cp "$SRC"/borne/update/barbacane-update-{keygen,prepare} "$W/depot/borne/update/"
for b in passerelle registre syslog web audit cles maj-serveur serveur; do echo "$b" > "$W/depot/target/release/barbacane-$b"; done
cp "$SRC/serveur/commande/configuration-exemple.toml" "$W/depot/serveur/commande/"
# Paquet du serveur : contenu simulé, vraie signature (donc vraie phrase de passe).
cat > "$W/depot/serveur/maj/barbacane-maj-serveur-prepare" <<'FIN'
#!/bin/bash
set -e
[ "$1 $3 $5" = "--cle --iso --sortie" ] && [ -f "$4" ]
mkdir -p "$6"; f="$6/barbacane-serveur-$(date +%s%N).bms"; echo paquet > "$f"; minisign -S -s "$2" -m "$f"
FIN
chmod +x "$W/depot/serveur/maj/barbacane-maj-serveur-prepare"
cat > "$W/depot/systeme/iso/build-iso.sh" <<FIN
#!/bin/bash
echo "\$(basename "\$0") \$*" >> "$W/options"
while [ \$# -gt 0 ]; do [ "\$1" = --sortie ] && S=\$2; shift; done
for i in 1 2 3 4 5 6; do echo "[\$i/6] Étape \$i"; sleep "\$(cat "$W/lenteur")"; done
t=\$(mktemp -d); mkdir -p "\$t/barbacane/debs"
mkdir -m 755 -p "\$t/p/DEBIAN"
for p in usbsas-server usbsas-hid barbacane \$(if [[ "\$S" = *connectee* ]]; then echo barbacane-agent; else echo barbacane-badge; grep -v '^#' "$W/depot/systeme/badge/paquets.txt"; fi); do
    printf 'Package: %s\nVersion: 1\nArchitecture: amd64\nMaintainer: x <x@x>\nDescription: x\n' "\$p" > "\$t/p/DEBIAN/control"
    dpkg-deb -b "\$t/p" "\$t/barbacane/debs/\${p}_1_amd64.deb" >/dev/null
done
xorriso -as mkisofs -quiet -R -o "\$S" -graft-points /barbacane="\$t/barbacane" 2>/dev/null
echo "ISO simulée prête"; echo "  fichier  : \$S"
FIN
cp "$W/depot/systeme/iso/build-iso.sh" "$W/depot/serveur/iso/build-iso-serveur.sh"
# shellcheck disable=SC2016  # développé par le script simulé
printf '#!/bin/bash\nmkdir -p "$1"; echo base > "$1/main.cvd"\n' > "$W/depot/systeme/iso/base-clamav.sh"
# Règles YARA Forge : téléchargement simulé (le filtre est essayé par tests/maj/maj.sh).
# shellcheck disable=SC2016  # développé par le script simulé
printf '#!/bin/bash\nmkdir -p "$1"; echo "rule forge { condition: false }" > "$1/yara-forge-core.yar"\n' > "$W/depot/borne/update/barbacane-yara-forge"
chmod +x "$W/depot/borne/update/barbacane-yara-forge"
echo 'echo "  compte   : barbadmin, mot de passe initial SECRET-TEST"' >> "$W/depot/serveur/iso/build-iso-serveur.sh"
echo 0 > "$W/lenteur"
chmod +x "$W"/bin/* "$W"/depot/{systeme,serveur}/iso/*.sh
printf 'target/\n' > "$W/depot/.gitignore"
git -C "$W/depot" init -q; git -C "$W/depot" add .
git -C "$W/depot" -c user.name=t -c user.email=t@t commit -qm t
mkdir -p /run/barbacane-atelier
mount --bind "$W/bin" /usr/local/sbin; mount --bind "$W/commande" /usr/local/bin; mount --bind "$W/opt" /opt; mount --bind "$W/suivi" /run/barbacane-atelier
mount --bind "$W/os-release" /etc/os-release

# ------------------------------------------------------------------ mêmes actions, par commande et sans question
b() { HOME="$W/maison2" "$W/depot/systeme/barbacane" "$@" < "${ENTREE:-/dev/null}"; }
code() { # code de retour attendu, commande
    local c=0; b "${@:2}" > "$W/sortie" 2> "$W/erreur" || c=$?
    [ "$c" = "$1" ] || { echo "code $c au lieu de $1 : ${*:2}" >&2; cat "$W/sortie" "$W/erreur" >&2; return 1; }
}
json() { python3 -Ic "import json,sys; r=json.load(open('$W/sortie')); assert $1, r"; }
echo "- commandes : recherche et refus"
code 0 chercher "créer une ISO" --json; json 'r[0]["action"] == "iso.creer" and any(o["nom"] == "--type" and o["obligatoire"] for o in r[0]["options"])'
code 0 chercher "copier sur clé usb" --json; json '"usb.copier-iso" in [f["action"] for f in r]'
code 1 chercher zzzz
code 0 chercher --dossier /tmp/x iso --json; json 'r[0]["action"].startswith("iso.")'
b chercher 2> "$W/erreur" | true || true; [ ! -s "$W/erreur" ] # sortie fermée par le lecteur : aucun message
code 0 chercher --dossier=/tmp/x --json; json 'len(r) > 10'
code 2 executer iso.effacer; code 2 executer iso.creer; code 2 executer iso.creer --type "autonome; id"; code 2 executer iso.creer --type autonome --inconnue
code 3 executer iso.creer --type autonome --json; json 'not r["ok"] and r["code"] == 3 and "clé de signature" in r["erreur"]'
code 0 chercher "par où commencer" --json; json 'r[0]["action"] == "etapes"'
code 0 executer etapes --type autonome --json; json 'r["resultat"]["etapes"][0]["etat"] == "à faire" and r["resultat"]["etapes"][0]["qui"] == "personne"'
code 3 executer iso.creer --type serveur --dossier "$W/ailleurs" --json; json '"/ailleurs/cles-barbacane/barbacane-maj.pub" in r["erreur"] and "/ailleurs/cles-barbacane/ca-serveur.pem" in r["erreur"]'
echo "- commandes : clé de signature, sans que la phrase de passe apparaisse"
echo court > "$W/phrase"; ENTREE="$W/phrase" code 2 executer cle.creer
echo "PHRASE-SECRETE-1" > "$W/phrase"; ENTREE="$W/phrase" code 0 executer cle.creer --json; json 'r["resultat"]["secrete_presente"]'
if grep -q PHRASE-SECRETE "$W/sortie" "$W/erreur"; then echo "phrase de passe affichée" >&2; false; fi
ENTREE="$W/phrase" code 3 executer cle.creer
code 0 executer etapes --type autonome --json; json 'r["resultat"]["etapes"][0]["etat"] == "fait"'
echo "- commandes : ISO, suivi, arrêt"
code 0 executer iso.creer --type autonome --simuler --json; json 'len(r["simulation"]) == 1'
[ ! -e "$W/maison2/iso-barbacane" ]; [ ! -e /run/barbacane-atelier/pid ]
echo 5 > "$W/lenteur"; code 0 executer iso.creer --type autonome
code 0 executer iso.etat --json; json 'r["resultat"]["etat"] == "en_cours" and r["resultat"]["sur"] == 6'
code 4 executer iso.creer --type autonome
code 0 executer iso.creer --type autonome --simuler --json; json '"une création est en cours" in r["simulation"][-1]'
code 0 executer iso.arreter; code 0 executer iso.etat --json; json 'r["resultat"]["etat"] == "aucun"'
echo 0.4 > "$W/lenteur"; code 0 executer iso.creer --type autonome --attendre --json; json 'r["resultat"]["etat"] == "termine"'
grep -q "étape . sur 6" "$W/erreur"; echo 0 > "$W/lenteur" # avancement visible pendant l'attente
echo "- commandes : clé USB, jamais un disque interne ni celui du système"
code 0 executer usb.lister --json; json '[c["numero"] for c in r["resultat"]["cles"]] == ["CLE-0001"]'
avant=$(sha256sum "$CLE")
for c in /dev/sda /dev/sdy; do code 3 executer usb.copier-iso --iso barbacane-borne-autonome.iso --cle "$c" --confirmer SYS-1; done
code 3 executer usb.copier-iso --iso barbacane-borne-autonome.iso --cle "$CLE"
code 3 executer usb.copier-iso --iso barbacane-borne-autonome.iso --cle "$CLE" --confirmer AUTRE
code 0 executer usb.copier-iso --iso barbacane-borne-autonome.iso --cle "$CLE" --simuler
[ "$avant" = "$(sha256sum "$CLE")" ]
code 0 executer usb.copier-iso --iso barbacane-borne-autonome.iso --cle "$CLE" --confirmer CLE-0001
iso="$W/maison2/iso-barbacane/barbacane-borne-autonome.iso"; cmp -n "$(stat -c %s "$iso")" "$iso" "$CLE"
mkfs.ext4 -qF "$CLE"; code 0 executer cle.copier --cle "$CLE"
echo "- commandes : serveur, mot de passe initial jamais donné en résultat"
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out "$W/ca.pem" -days 1 -subj /CN=TEST -addext basicConstraints=critical,CA:TRUE 2>/dev/null
code 3 executer iso.creer --type serveur --json; json '"ca-serveur.pem" in r["erreur"] and "etapes --type serveur" in r["erreur"]'
code 2 executer iso.creer --type serveur --ca "$W/absent.pem"; code 2 executer iso.creer --type serveur --ca "$W/ca.pem" --port 80
code 2 executer iso.creer --type serveur --ca "$W/ca.pem" --ip-bornes '10.0.0.1/24;id'
code 0 executer iso.creer --type serveur --ca "$W/ca.pem" --port 20001 --port-enrolement 20002 --attendre --json
json '"a_noter" in r["resultat"] and "SECRET-TEST" not in str(r)'
if grep -q SECRET-TEST "$W/erreur"; then echo "mot de passe initial affiché" >&2; false; fi
grep -F build-iso-serveur "$W/options" | tail -1 | grep -q -- "--port 20001 --port-enrolement 20002"
code 3 executer iso.creer --type connectee --attendre   # mot de passe pas encore lu
code 0 executer iso.creer --type connectee --attendre --remplacer
grep -F -- "--profil en-ligne" "$W/options" | tail -1 | grep -q -- "--port-service 20001"
# shellcheck disable=SC2016  # empreinte, pas une variable
echo '$6$sel$empreinte' > "$W/hache"; code 0 executer iso.creer --type serveur --hache-admin "$W/hache" --attendre
grep -F build-iso-serveur "$W/options" | tail -1 | grep -q -- "--hache-admin $W/hache"
echo "- commandes : fichier de configuration du serveur"
code 0 executer configuration.exemple --json; python3 -Ic "import json; open('$W/serveur.toml','w').write(json.load(open('$W/sortie'))['resultat']['fichier'])"
code 0 executer iso.creer --type serveur --hache-admin "$W/hache" --configuration "$W/serveur.toml" --attendre --remplacer
grep -F build-iso-serveur "$W/options" | tail -1 | grep -q -- "--configuration $W/serveur.toml"
echo 'x = ' > "$W/faux.toml"; code 2 executer iso.creer --type serveur --configuration "$W/faux.toml"
code 2 executer iso.creer --type autonome --configuration "$W/serveur.toml"
code 0 executer configuration.verifier --fichier "$W/serveur.toml" --json; json '"utilisateur.creer" in r["resultat"]["a_prevoir"][0]'
code 0 executer configuration.verifier --fichier "$SRC/serveur/commande/configuration-exemple.toml"
printf 'format = 1\nresponsable = "Essai"\nprofil = "dr"\nmodules = ["autre"]\ninconnu = 1\n' > "$W/faux.toml"
code 2 executer configuration.verifier --fichier "$W/faux.toml" --json; json '"inconnu : réglage inconnu" in r["erreur"] and "modules : liste parmi" in r["erreur"]'
printf 'format = 1\nresponsable = "Essai"\nprofil = "dr"\nconservation.jours = 200\n[sauvegarde]\nfrequence = "jour"\nheure = "25:00"\ngarder = 999\n[sites.Atelier]\nmode = "x"\n' > "$W/faux.toml"
code 2 executer iso.creer --type serveur --configuration "$W/faux.toml" --json
json 'all(m in r["erreur"] for m in ("365 au moins", "frequence", "heure", "garder", "site « Atelier »", "mode"))'
echo "- commandes : mises à jour Debian d'une borne, depuis son ISO"
code 2 executer maj-borne.preparer --iso-borne "$iso" --simuler; code 2 executer maj-borne.preparer --debian --iso-borne "$W/absente.iso" --simuler
code 0 executer maj-borne.preparer --debian --sans-antivirus --simuler
code 2 executer maj-borne.preparer --badge --simuler
code 0 executer maj-borne.preparer --badge --version-barbacane --simuler --json; json 'any("seconde mise à jour" in x for x in r["simulation"])'
echo "- commandes : mise à jour des bornes, fichiers autorisés sans analyse"
mkdir -p "$W/permis/outils" "$W/vide"; echo outil > "$W/permis/outils/mon outil.exe"
code 2 executer maj-borne.preparer --sans-antivirus --fichiers "$W/absent"
code 0 executer maj-borne.preparer --sans-antivirus --fichiers "$W/vide" --simuler --json; json '"autoriser 0 fichier(s)" in r["simulation"][1] and "aucun paquet barbacane" in r["simulation"][-1]'
ENTREE="$W/phrase" code 0 executer maj-borne.preparer --sans-antivirus --fichiers "$W/permis" --json
tar --zstd -xOf "$(ls "$W"/maison2/iso-barbacane/mises-a-jour/*.bcu)" --wildcards '*fichiers-autorises.sha256' \
    | grep -qx "$(echo outil | sha256sum | cut -c1-64)  outils/mon outil.exe"
rm -rf "$W/maison2/iso-barbacane/mises-a-jour"
echo "- commandes : règles YARA Forge, avec celles de l'organisme"
mkdir "$W/regles"; echo 'rule maison { condition: false }' > "$W/regles/maison.yar"
code 0 executer maj-borne.preparer --sans-antivirus --yara-forge --simuler --json; json '"github.com" in r["simulation"][1] and "remplacent" in r["simulation"][2]'
ENTREE="$W/phrase" code 0 executer maj-borne.preparer --sans-antivirus --yara-forge --yara "$W/regles" --json
[ "$(tar --zstd -tf "$(ls "$W"/maison2/iso-barbacane/mises-a-jour/*.bcu)" | grep -cE 'yara/(maison|yara-forge-core)\.yar$')" = 2 ]
rm -rf "$W/maison2/iso-barbacane/mises-a-jour"
echo "- commandes : mise à jour du serveur, avec sa propre clé"
code 3 executer maj-serveur.preparer
echo "PHRASE-SERVEUR-1" > "$W/phrase2"; ENTREE="$W/phrase2" code 0 executer cle.creer --pour serveur
ENTREE="$W/phrase2" code 3 executer cle.creer --pour serveur
code 0 executer cle.etat --pour serveur --json; json 'r["resultat"]["publique"].endswith("/maj-serveur.pub")'
[ "$(stat -c %a "$W/maison2/cles-barbacane/maj-serveur.key")" = 600 ]
code 0 executer maj-serveur.preparer --simuler; [ ! -e "$W/maison2/iso-barbacane/mises-a-jour-serveur" ]
ENTREE="$W/phrase" code 1 executer maj-serveur.preparer          # phrase de l'autre clé
rm -rf "$W/maison2/iso-barbacane/mises-a-jour-serveur"
code 2 executer maj-serveur.copier --cle "$CLE"
ENTREE="$W/phrase2" code 0 executer maj-serveur.preparer --json; json 'r["resultat"]["fichiers"][1].endswith(".bms.minisig")'
mkfs.ext4 -qF "$CLE"; code 0 executer maj-serveur.copier --cle "$CLE"
code 0 executer cle.copier --pour serveur --publique-seule --cle "$CLE" --json; json 'r["resultat"]["fichiers"] == ["maj-serveur.pub"]'
echo "- commandes : exports signés d'une borne"
minisign -G -W -p "$W/borne.pub" -s "$W/borne.key" > /dev/null
exporter() { # DOSSIER NUMERO PRECEDENT : même forme que borne/admind/src/signature.rs
    mkdir -p "$1/rapports"; echo "journal $2" > "$1/journal.txt"; echo "{}" > "$1/rapports/r.json"; cp "$W/borne.pub" "$1/"
    { printf '# Barbacane, export signé, format 1\n# numero %s\n# date 2026-12-25T00:00:00Z\n# precedent %s\n' "$2" "$3"
      (cd "$1" && sha256sum journal.txt rapports/r.json); } > "$1/manifeste.sha256"
    minisign -S -W -s "$W/borne.key" -m "$1/manifeste.sha256" > /dev/null
}
suite() { sha256sum "$1/manifeste.sha256" | cut -c1-64; }
E="$W/exports"; exporter "$E/barbacane-export-1" 1 aucun
exporter "$E/barbacane-export-2" 2 "$(suite "$E/barbacane-export-1")"; exporter "$W/export-3" 3 "$(suite "$E/barbacane-export-2")"
code 2 executer export.verifier; code 2 executer export.verifier --source "$W/vide"; code 2 executer export.verifier --source "$E" --empreinte 12
code 0 executer export.verifier --source "$E" --json
json '[e["numero"] for e in r["resultat"]["exports"]] == [1, 2] and r["resultat"]["exports_absents_ici"] == [] and "comparer" in r["resultat"]["a_faire"]'
empreinte=$(python3 -Ic "import json; print(json.load(open('$W/sortie'))['resultat']['bornes'][0])")
code 0 executer export.verifier --source "$E" --empreinte "$empreinte" --json; json 'r["resultat"]["a_faire"] is None'
code 1 executer export.verifier --source "$E" --empreinte "0000${empreinte:4}" --json; json '"autre borne" in r["erreur"]'
code 0 executer export.verifier --source "$W/export-3" --json; json 'r["resultat"]["exports_absents_ici"][0].startswith("n° 2 ")'
faux() { # MOTIF COMMANDE : export 2 modifié par la commande, refusé avec ce motif
    rm -rf "$W/faux"; cp -r "$E" "$W/faux"; (cd "$W/faux/barbacane-export-2" && eval "$2")
    code 1 executer export.verifier --source "$W/faux" --json; json "'$1' in r['erreur']"
}
faux "journal.txt : modifié" "echo x >> journal.txt"; faux "r.json : manquant" "rm rapports/r.json"; faux "autre : ajouté" "touch autre"
faux "signature fausse" "sed -i s/numero/numera/ manifeste.sha256"; faux "signature absente" "rm manifeste.sha256"
faux "journal.txt : lien" "mv journal.txt ../j; ln -s ../j journal.txt"
rm -f /run/barbacane-atelier/*; mkfs.ext4 -qF "$CLE"

# ------------------------------------------------------------------ conduite du menu
voir() { # attend un texte à l'écran, puis capture
    for _ in $(seq 75); do
        if "${X[@]}" capture-pane -p -t a | grep -qF -- "$1"; then
            N=$((N + 1))
            [ -z "$CAPTURES" ] || "${X[@]}" capture-pane -ep -t a > "$CAPTURES/$N.ansi"
            return 0
        fi
        sleep 0.2
    done
    echo "jamais affiché : $1" >&2; return 1
}
absent() { if "${X[@]}" capture-pane -p -t a | grep -qF -- "$1"; then echo "affiché à tort : $1" >&2; return 1; fi; }
N=100
touches() { "${X[@]}" send-keys -t a "$@"; }
options() { grep -F -- "$1" "$W/options" | tail -1; }
[ -z "$CAPTURES" ] || mkdir -p "$CAPTURES"
"${X[@]}" new-session -d -s a -x 80 -y 24 "env HOME=$W/maison LANG=C.UTF-8 bash --norc --noprofile"
touches "$W/depot/systeme/atelier.sh" Enter
voir "à créer"

echo "- explications"
touches Enter; voir "Par où commencer ?"; voir "La première fois"; touches Enter; voir "à créer"

echo "- clé de signature"
touches 1 Enter; voir "Cette clé prouve"; touches Enter
voir "12 caractères au moins"; touches trop Enter; voir "Trop courte"; touches Enter
voir "12 caractères au moins"; touches "phrase de passe" Enter; voir "Encore une fois"; touches "phrase de passe" Enter
voir "Clé créée"; voir "Et maintenant"; touches Enter; voir "Étape suivante : créer une ISO"
[ -s "$W/maison/cles-barbacane/barbacane-maj.key" ]

echo "- ISO de la borne autonome, puis copie sur la clé USB"
echo 0.3 > "$W/lenteur"
touches 2 Enter; voir "Que voulez-vous installer"; touches 1 Enter
voir "Étape 1 sur 6"; voir "C'est prêt"; echo 0 > "$W/lenteur"; touches Enter
voir "Et maintenant"; touches Enter; voir "Quelle ISO"; touches Enter
voir "sera effacé"; absent /dev/sda; touches Enter
voir "Effacer et copier"; touches Left Enter; voir "identique à l'ISO"; voir "choisissez le PIN"; touches Enter
iso="$W/maison/iso-barbacane/barbacane-borne-autonome.iso"
cmp -n "$(stat -c %s "$iso")" "$iso" "$CLE"
options --cle-publique | grep -q "maj.pub"
voir "Que voulez-vous faire"

echo "- clé pour le poste sans Internet"
mkfs.ext4 -qF "$CLE"
touches 5 Enter; voir "Durée : 1 h"; touches Enter
voir "Son contenu est conservé"; touches Enter; voir "bash installer.sh"; touches Enter
voir "Que voulez-vous faire"; touches Escape; sleep 1
mkdir "$W/usb"; mount "$CLE" "$W/usb"

echo "- installation sur le poste sans Internet (mêmes clés de signature recopiées)"
cp "$W/usb/barbacane-kit.tar" "$W/sauve.tar"; echo abime >> "$W/usb/barbacane-kit.tar"
if bash "$W/usb/installer.sh" > "$W/refus" 2>&1; then echo "kit abîmé accepté" >&2; false; fi
grep -q "incomplète ou abîmée" "$W/refus"; [ ! -e /opt/barbacane ]
cp "$W/sauve.tar" "$W/usb/barbacane-kit.tar"
: > "$W/apt"; : > "$W/options"
touches "clear; bash $W/usb/installer.sh" Enter
voir "sans Internet   Antivirus"
grep -q "SourceParts=/nonexistent.*install" "$W/apt"
absent "Poste sans Internet  "

echo "- serveur et ses bornes, sans Internet"
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out "$W/maison/cles-barbacane/ca-serveur.pem" \
    -days 1 -subj /CN=TEST -addext basicConstraints=critical,CA:TRUE 2>/dev/null
: > "$W/apt"; echo pub > "$W/maison/cles-barbacane/maj-serveur.pub"
touches 2 Enter; voir "quelques minutes"; touches 2 Enter; voir "deux cartes réseau"; touches Enter; voir "Réglages du serveur"; touches Enter
voir "SECRET-TEST"; touches Enter; voir "Et maintenant"; touches Tab Enter; voir "Que voulez-vous faire"
options "--profil en-ligne" | grep -q -- "--debs /opt/barbacane/kit/borne-connectee --paquets /opt/barbacane/kit/borne-connectee --netinst /opt/barbacane/kit/netinst.iso --clamav /opt/barbacane/kit/clamav"
options borne-autonome.iso | grep -q -- "--paquets /opt/barbacane/kit/"
options build-iso-serveur | grep -q -- "--paquets /opt/barbacane/kit/serveur --passerelle /opt/barbacane/kit/programmes/barbacane-passerelle"
options build-iso-serveur | grep -q -- "--cle-maj-serveur .*/maj-serveur.pub"
[ ! -s "$W/apt" ]                                       # aucun recours à apt, donc au réseau
[ -s /opt/barbacane/kit/clamav/main.cvd ]
[ -s /opt/barbacane/kit/yara/yara-forge-core.yar ]
[ ! -e /run/barbacane-atelier/sortie ]                  # le mot de passe initial n'est pas conservé

echo "- mise à jour des bornes avec les règles YARA Forge, sans Internet"
touches 4 Enter; voir "Que voulez-vous mettre à jour"; touches 1 Enter; voir "Règles YARA Forge"
touches Space Down Down Down Down Space Enter; voir "garderont leur version"; touches Enter; voir "clé de signature"; touches "phrase de passe" Enter; voir "Mise à jour prête"; touches Tab Enter
voir "Que voulez-vous faire"
tar --zstd -tf "$(ls "$W"/maison/iso-barbacane/mises-a-jour/*.bcu)" | grep -q 'yara/yara-forge-core\.yar$'
[ ! -s "$W/apt" ]
rm "$W"/maison/iso-barbacane/mises-a-jour/*

echo "- mise à jour des bornes avec la lecture des badges, sans Internet"
touches 4 Enter; voir "Que voulez-vous mettre à jour"; touches 1 Enter; voir "Lecture des badges"
touches Space Down Space Down Space Enter; voir "seconde mise à jour"; touches Enter; voir "clé de signature"; touches "phrase de passe" Enter; voir "Mise à jour prête"; touches Tab Enter
voir "Que voulez-vous faire"
tar --zstd -tf "$(ls "$W"/maison/iso-barbacane/mises-a-jour/*.bcu)" > "$W/contenu"
for p in barbacane barbacane-badge $(grep -v '^#' "$SRC/systeme/badge/paquets.txt"); do grep -q "debs/${p}_" "$W/contenu"; done
[ ! -s "$W/apt" ]

echo "- mise à jour du serveur"
rm -f "$W/maison/cles-barbacane/maj-serveur.pub"
touches 4 Enter; voir "Que voulez-vous mettre à jour"; touches 2 Enter
voir "sa propre clé de signature"; touches Enter
voir "12 caractères au moins"; touches "phrase du serveur" Enter; voir "Encore une fois"; touches "phrase du serveur" Enter
voir "Clé créée"; touches Tab Enter; voir "signe une mise à jour"; touches Enter
voir "clé de signature du serveur"; touches "phrase du serveur" Enter; voir "Mise à jour prête"; voir "page Serveur"; touches Tab Enter
voir "Que voulez-vous faire"
[ "$(find "$W/maison/iso-barbacane/mises-a-jour-serveur" -name '*.minisig' | wc -l)" = 1 ]

echo "- vérification d'un export, depuis la clé"
umount "$W/usb" 2>/dev/null || true
mkfs.ext4 -qF -d "$E" "$CLE"
touches 6 Enter; voir "sont les journaux exportés"; touches Enter; voir "Empreinte affichée sur la borne"; touches "$empreinte" Enter
voir "Export intact"; voir "signature et contenu intacts"; touches Enter; voir "Que voulez-vous faire"
echo "OK : Atelier et poste sans Internet"
