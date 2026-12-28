#!/bin/bash
# Atelier Barbacane : menu dans le terminal (flèches, Entrée ou souris) pour créer les ISO, les copier
# sur une clé USB, préparer les mises à jour et gérer la clé de signature.
# N'ajoute aucune logique : chaque choix lance une action de « barbacane executer » (même dossier), la
# même que pour un script. Seule exception, « --travail » ci-dessous, le travail long lancé par ces actions.
#   su -  puis  systeme/atelier.sh     (Debian 13 ; jamais sur un hôte Proxmox)
# Ouvert aussi par build-iso.sh et build-iso-serveur.sh lancés sans option dans un terminal.
# Sans Internet : le menu prépare une clé USB, « installer.sh » (systeme/kit) l'installe sur l'autre poste.
# Dossiers (modifiables par l'environnement) : BARBACANE_CLES, BARBACANE_ISO.
set -uo pipefail
export LC_ALL=C.UTF-8 PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
REPO="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
CLES=${BARBACANE_CLES:-$HOME/cles-barbacane}
ISOS=${BARBACANE_ISO:-$HOME/iso-barbacane}
PUB="$CLES/barbacane-maj.pub" SECRETE="$CLES/barbacane-maj.key" REGLAGES="$ISOS/serveur.conf"
# Présent seulement sur un poste installé depuis la clé sans Internet : tout y est pris, rien sur le réseau.
KIT="$REPO/kit"
# Travail en cours, en mémoire seulement : sa sortie peut contenir le mot de passe initial du serveur.
SUIVI=/run/barbacane-atelier

# ------------------------------------------------------------------ travaux longs (détachés du terminal)
if [ "${1:-}" = --travail ]; then
    set -Eeuo pipefail
    trap 'echo $? > "$SUIVI/code"' EXIT
    du_kit() { [ ! -d "$KIT" ] || printf '%s\n' --debs "$KIT/$1" --paquets "$KIT/$1" --netinst "$KIT/netinst.iso" --clamav "$KIT/clamav"; }
    mapfile -t autonome < <(du_kit borne-autonome)
    mapfile -t connectee < <(du_kit borne-connectee)
    case "$2" in
        autonome) "$REPO/systeme/iso/build-iso.sh" --sortie "$ISOS/barbacane-borne-autonome.iso" --cle-publique "$PUB" "${autonome[@]}" ;;
        connectee | serveur)
            # shellcheck source=/dev/null
            . "$REGLAGES"
            "$REPO/systeme/iso/build-iso.sh" --profil en-ligne --sortie "$ISOS/barbacane-borne-connectee.iso" \
                --cle-publique "$PUB" --ca-serveur "$CA" --serveur "${IP_BORNES%/*}" \
                --port-service "$PORT" --port-enrolement "$PORT_ENROLEMENT" "${connectee[@]}"
            [ "$2" = serveur ] || exit 0
            # Mêmes paquets que l'ISO précédente : pas de seconde compilation.
            [ -d "$KIT" ] || autonome=(--debs "$REPO/systeme/mkosi/paquets")
            "$REPO/systeme/iso/build-iso.sh" --sortie "$ISOS/barbacane-borne-autonome.iso" --cle-publique "$PUB" "${autonome[@]}"
            (cd "$ISOS" && sha256sum barbacane-borne-connectee.iso barbacane-borne-autonome.iso > SHA256SUMS)
            heure=(); [ -z "$SOURCE_HEURE" ] || heure=(--source-heure "$SOURCE_HEURE")
            [ ! -d "$KIT" ] || heure+=(--netinst "$KIT/netinst.iso" --paquets "$KIT/serveur" --passerelle "$KIT/programmes/barbacane-passerelle")
            # Clé des mises à jour du serveur (docs/suite/maj-serveur.md), si elle est là ; sinon posée plus tard.
            [ -z "${BARBACANE_HACHE_ADMIN:-}" ] || heure+=(--hache-admin "$BARBACANE_HACHE_ADMIN")
            [ -z "${BARBACANE_CONFIGURATION:-}" ] || heure+=(--configuration "$BARBACANE_CONFIGURATION")
            [ ! -f "$CLES/maj-serveur.pub" ] || heure+=(--cle-maj-serveur "$CLES/maj-serveur.pub")
            "$REPO/serveur/iso/build-iso-serveur.sh" --sortie "$ISOS/barbacane-serveur.iso" \
                --if-bornes "$IF_BORNES" --ip-bornes "$IP_BORNES" --if-admin "$IF_ADMIN" --ip-admin "$IP_ADMIN" \
                --port "$PORT" --port-enrolement "$PORT_ENROLEMENT" --compte-admin "$COMPTE" "${heure[@]}" \
                --cle-maj-bornes "$PUB" --iso-borne-en-ligne "$ISOS/barbacane-borne-connectee.iso" \
                --iso-borne-hors-ligne "$ISOS/barbacane-borne-autonome.iso" --sha256-bornes "$ISOS/SHA256SUMS" ;;
        kit)
            # Trois ISO construites normalement, puis démontées : le kit contient exactement leurs paquets.
            # Les réglages et le certificat ci-dessous ne servent qu'à la construction, rien n'en est gardé.
            W="$ISOS/kit.travail"; rm -rf "${W:?}"; mkdir -p "$W/sources/kit"; K="$W/sources/kit"
            trap 'code=$?; rm -rf "${W:?}"; echo $code > "$SUIVI/code"' EXIT
            echo "[1/3] Système Debian 13 et outils du poste sans Internet"
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends xorriso debootstrap wget ca-certificates openssl dpkg-dev git clamav-freshclam
            git=(git -c tar.umask=022 -c "safe.directory=$REPO" -C "$REPO")
            "${git[@]}" archive HEAD | tar -x -C "$W/sources"
            "${git[@]}" rev-parse --short=12 HEAD > "$W/sources/.version"
            URL=https://cdimage.debian.org/debian-cd/current/amd64/iso-cd
            wget -nv -O "$W/SHA256SUMS" "$URL/SHA256SUMS"
            NOM=$(awk '/ debian-[0-9.]+-amd64-netinst\.iso$/ { print $2; exit }' "$W/SHA256SUMS")
            wget -nv -O "$W/$NOM" "$URL/$NOM"
            (cd "$W" && grep " $NOM\$" SHA256SUMS | sha256sum -c -)
            mv "$W/$NOM" "$K/netinst.iso"
            # Antivirus d'abord, une seule fois : un échec se voit avant la compilation, pas après.
            "$REPO/systeme/iso/base-clamav.sh" "$K/clamav"
            "$REPO/borne/update/barbacane-yara-forge" "$K/yara"
            debootstrap --variant=minbase trixie "$W/chroot" http://deb.debian.org/debian > /dev/null
            chroot "$W/chroot" apt-get install -y -qq --download-only --no-install-recommends \
                dialog python3 openssl xorriso minisign zstd > /dev/null
            mkdir "$K/outils"; cp "$W"/chroot/var/cache/apt/archives/*.deb "$K/outils/"
            (cd "$K/outils" && dpkg-scanpackages . > Packages)
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /dev/null -out "$W/ca.pem" \
                -days 1 -subj "/CN=TEST kit" -addext basicConstraints=critical,CA:TRUE 2> /dev/null
            "$REPO/systeme/iso/build-iso.sh" --profil en-ligne --sortie "$W/borne-connectee.iso" --netinst "$K/netinst.iso" --clamav "$K/clamav" \
                --ca-serveur "$W/ca.pem" --serveur 10.20.0.1 --port-service 20001 --port-enrolement 20002
            "$REPO/systeme/iso/build-iso.sh" --sortie "$W/borne-autonome.iso" --netinst "$K/netinst.iso" \
                --clamav "$K/clamav" --debs "$REPO/systeme/mkosi/paquets"
            "$REPO/serveur/iso/build-iso-serveur.sh" --sortie "$W/serveur.iso" --netinst "$K/netinst.iso"
            echo "[2/3] Assemblage du kit"
            for i in borne-connectee borne-autonome serveur; do
                xorriso -report_about SORRY -osirrox on -indev "$W/$i.iso" -extract /barbacane/debs "$K/$i"
            done
            mkdir "$K/version" "$K/programmes"
            cp "$K"/borne-autonome/{usbsas-server,usbsas-hid,barbacane,barbacane-badge}_*.deb "$K"/borne-connectee/barbacane-agent_*.deb "$K/version/"
            mkdir "$K/badge"
            grep -v '^#' "$REPO/systeme/badge/paquets.txt" | while read -r p; do cp "$K/borne-autonome/${p}"_*.deb "$K/badge/"; done
            for b in passerelle registre syslog web audit cles maj-serveur serveur; do
                cp "${CARGO_TARGET_DIR:-$REPO/target}/release/barbacane-$b" "$K/programmes/"
            done
            date '+%d/%m/%Y' > "$K/date"
            chmod -R u+w "$W/sources"; hardlink -q "$K" || true
            echo "[3/3] Écriture et empreinte"
            mkdir -p "$ISOS/kit"
            # Complet avant de remplacer le précédent.
            mkdir "$W/pret"
            tar --owner=0 --group=0 -cf "$W/pret/barbacane-kit.tar" -C "$W/sources" .
            cp "$REPO/systeme/kit/installer.sh" "$W/pret/"
            (cd "$W/pret" && sha256sum barbacane-kit.tar installer.sh > barbacane-kit.sha256)
            mv -f "$W"/pret/* "$ISOS/kit/" ;;
        *) echo "travail inconnu : $2" >&2; exit 2 ;;
    esac
    exit 0
fi

# ------------------------------------------------------------------ vérifications
[ $# -eq 0 ] || { sed -n '2,8p' "$0"; exit 2; }
if [ -e /etc/pve ]; then
    echo "REFUS : hôte Proxmox VE détecté (/etc/pve). Lancez l'Atelier dans une VM Debian 13." >&2; exit 1
fi
[ "$(id -u)" -eq 0 ] || { echo "À lancer en root : « su - » (avec le tiret) ou « sudo -i »." >&2; exit 1; }
if ! [ -t 0 ] || ! [ -t 1 ]; then echo "L'Atelier s'utilise dans un terminal. Sans terminal : « systeme/barbacane chercher », puis « systeme/barbacane executer etapes »." >&2; exit 1; fi
outils() { # paquets Debian nécessaires, installés s'ils manquent
    local p manque=()
    for p in "$@"; do
        dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep -q 'ok installed' || manque+=("$p")
    done
    [ "${#manque[@]}" -eq 0 ] && return 0
    clear; echo "Installation des outils nécessaires : ${manque[*]}"
    apt-get update -qq && apt-get install -y -qq --no-install-recommends "${manque[@]}"
}
outils dialog python3 openssl || { echo "Installation des outils impossible : vérifiez le réseau." >&2; exit 1; }
# Dossiers fermés aux autres comptes ; umask ordinaire, car il se retrouve dans les paquets et les images.
umask 022
(umask 077; mkdir -p "$SUIVI" "$ISOS")

T=$(mktemp -d); trap 'rm -rf "${T:?}"; clear' EXIT
trap '' INT # Ctrl+C ne coupe pas une copie au milieu : chaque écran a son bouton de sortie.
export DIALOGRC="$T/dialogrc"
cat > "$DIALOGRC" <<'FIN'
use_shadow = OFF
use_colors = ON
screen_color = (YELLOW,BLACK,ON)
dialog_color = (BLACK,WHITE,OFF)
title_color = (BLACK,WHITE,OFF)
border_color = (BLACK,WHITE,OFF)
border2_color = (BLACK,WHITE,OFF)
button_active_color = (WHITE,BLACK,ON)
button_inactive_color = (BLACK,WHITE,OFF)
button_key_active_color = (YELLOW,BLACK,ON)
button_key_inactive_color = (RED,WHITE,OFF)
button_label_active_color = (WHITE,BLACK,ON)
button_label_inactive_color = (BLACK,WHITE,OFF)
menubox_color = (BLACK,WHITE,OFF)
menubox_border_color = (BLACK,WHITE,OFF)
menubox_border2_color = (BLACK,WHITE,OFF)
item_color = (BLACK,WHITE,OFF)
item_selected_color = (WHITE,BLACK,ON)
tag_color = (BLACK,WHITE,OFF)
tag_selected_color = (YELLOW,BLACK,ON)
tag_key_color = (RED,WHITE,OFF)
tag_key_selected_color = (YELLOW,BLACK,ON)
check_color = (BLACK,WHITE,OFF)
check_selected_color = (WHITE,BLACK,ON)
form_active_text_color = (WHITE,BLACK,ON)
form_text_color = (BLACK,CYAN,OFF)
inputbox_color = (BLACK,CYAN,OFF)
inputbox_border_color = (BLACK,WHITE,OFF)
inputbox_border2_color = (BLACK,WHITE,OFF)
gauge_color = (YELLOW,BLACK,ON)
FIN
ENTETE="BARBACANE   Atelier"
[ ! -d "$KIT" ] || ENTETE="$ENTETE sans Internet   Antivirus et programmes du $(cat "$KIT/date")"
# Réponse dans $R ; code 0 = bouton principal, 1 = Annuler/Retour, 3 = bouton supplémentaire.
d() {
    local code
    dialog --backtitle "$ENTETE" --colors --cr-wrap --ok-label Continuer --cancel-label Retour \
        --yes-label Oui --no-label Non "$@" 2> "$T/reponse"
    code=$?
    R=$(cat "$T/reponse")
    return "$code"
}
message() { d --title " $1 " --ok-label OK --msgbox "\n$2" "${3:-14}" 74; }
agir() { # action et options ; en cas d'échec, l'explication est dans $T/journal
    "$REPO/systeme/barbacane" executer "$@" 2> "$T/journal" > "$T/resultat"
}
echec() { # titre
    sed -i -E 's/^(REFUS|ERREUR) : //; /^(copie [0-9]+ %|relecture)$/d' "$T/journal"
    if [ "$(wc -c < "$T/journal")" -gt 600 ]; then fichier "$1" "$T/journal"; else message "$1" "$(cat "$T/journal")"; fi
}
fichier() { d --title " $1 " --exit-label Fermer --textbox "$2" 22 "$(c=$(tput cols); echo $((c > 104 ? 100 : c - 4)))"; }

# ------------------------------------------------------------------ clé de signature
phrase_double() { # phrase de passe saisie deux fois, dans $R
    local a
    while :; do
        d --title " Phrase de passe " --insecure --passwordbox "\nPhrase de passe (12 caractères au moins) :" 10 74 || return 1
        a=$R
        [ "${#a}" -ge 12 ] || { message "Trop courte" "Il faut 12 caractères au moins."; continue; }
        d --title " Phrase de passe " --insecure --passwordbox "\nEncore une fois, pour vérifier :" 10 74 || return 1
        [ "$a" = "$R" ] && break
        message "Différentes" "Les deux saisies ne sont pas identiques. Recommencez."
    done
    : > "$T/reponse"
}
creer_cle() {
    d --title " Clé de signature " --yes-label Créer --no-label Retour --yesno \
        "\nCette clé prouve aux bornes que les mises à jour viennent de vous. Ce n'est pas une clé USB, mais deux petits fichiers.\n\nUne seule suffit pour toutes vos bornes, et elle se crée avant la première ISO.\n\nElle sera protégée par une phrase de passe. Sans elle, plus aucune mise à jour possible : notez-la et rangez-la en lieu sûr." 17 74 || return 1
    phrase_double || return 1
    if printf '%s\n' "$R" | agir cle.creer; then
        message "Clé créée" "Clé secrète : $SECRETE\nClé publique : $PUB\n\n\ZbEt maintenant\ZB\n1. Rouvrez « Clé de signature » pour en copier une sauvegarde sur une clé USB, à garder au coffre.\n2. Puis créez une ISO : la clé publique y sera ajoutée toute seule." 18
    else echec "La création a échoué"; return 1; fi
}
menu_cle() {
    [ -f "$PUB" ] || { creer_cle; return; }
    d --title " Clé de signature " --yes-label Fermer --no-label "Copier sur une clé USB" --yesno \
        "\nVotre clé est en place.\n\nClé secrète : $SECRETE\nClé publique : $PUB\nEmpreinte : $(tail -1 "$PUB")\n\nGardez-en une copie au coffre. Ne la copiez jamais sur une borne ni sur le serveur." 16 74
    [ $? -eq 1 ] || return
    [ -f "$SECRETE" ] || { message "Clé secrète absente" "Ce poste n'a que la clé publique. La clé secrète est attendue ici :\n$SECRETE"; return; }
    choisir_cle "Clé USB à garder au coffre. Son contenu est conservé." || return
    copier cle.copier && message "Copie faite" "Rangez cette clé USB au coffre, avec la phrase de passe à part."
}
# Sans clé publique, l'ISO produirait des bornes impossibles à mettre à jour.
exiger_cle() {
    [ -f "$PUB" ] || [ -f "$REPO/systeme/iso/maj.pub" ] && return 0
    message "Il manque la clé de signature" "Une ISO sans cette clé donne des bornes impossibles à mettre à jour.\n\nCréez-la maintenant, c'est à faire une seule fois." && creer_cle
}

# ------------------------------------------------------------------ création des ISO
en_cours() { [ -f "$SUIVI/pid" ] && [ ! -f "$SUIVI/code" ] && kill -0 "$(cat "$SUIVI/pid")" 2>/dev/null; }
oublier() { local f; for f in travail titre total sortie pid code; do rm -f "/run/barbacane-atelier/$f"; done; }
lancer() { # action et options : le travail continue si le terminal ou la connexion SSH se ferme
    if agir "$@"; then suivre; else echec "Impossible pour l'instant"; fi
}
suivre() {
    local travail titre total faites texte barre debut minutes code journal
    travail=$(cat "$SUIVI/travail"); titre=$(cat "$SUIVI/titre"); total=$(cat "$SUIVI/total"); debut=$(stat -c %Y "$SUIVI/pid")
    while en_cours; do
        faites=$(grep -c '^\[[0-9]*/[0-9]*\]' "$SUIVI/sortie"); [ "$faites" -ge 1 ] || faites=1
        texte=$(grep '^\[[0-9]*/[0-9]*\]' "$SUIVI/sortie" | tail -1 | sed 's/^[^ ]* //')
        barre=$(printf '%*s' $(((faites - 1) * 60 / total)) '' | tr ' ' '#')$(printf '%*s' $((60 - (faites - 1) * 60 / total)) '' | tr ' ' '.')
        minutes=$((($(date +%s) - debut) / 60))
        d --title " $titre " --timeout 5 --yes-label "Voir le détail" --no-label Arrêter --extra-button --extra-label "Laisser tourner" --yesno \
            "\n  $barre\n\n  Étape $faites sur $total, depuis $minutes min\n  \Z4${texte:-Préparation}\Zn\n\nVous pouvez fermer le terminal : la création continue.\nRelancez l'Atelier pour revenir ici." 15 74
        case $? in
            0)  journal=$(find "$ISOS" -name '*.log' -newer "$SUIVI/pid" -printf '%T@ %p\n' | sort -n | tail -1 | cut -d' ' -f2-)
                tail -n 200 "${journal:-$SUIVI/sortie}" > "$T/detail"; fichier "Détail" "$T/detail" ;;
            1)  if d --title " Arrêter ? " --defaultno --yesno "\nTout ce qui est fait sera perdu. Arrêter la création ?" 8 74; then
                    agir iso.arreter; return 1
                fi ;;
            3)  return 0 ;;
        esac
    done
    code=$(cat "$SUIVI/code" 2>/dev/null || echo "interrompu")
    if [ "$code" = 0 ] && [ "$travail" = kit ]; then oublier; copier_kit
    elif [ "$code" = 0 ]; then
        # Bilan des scripts (empreintes, mot de passe initial du serveur), affiché puis effacé.
        { echo "À noter, puis à ranger au coffre : cet écran ne sera plus affiché."; echo
          grep -E 'prête|^  (fichier|sha256|antivirus|compte) |ATTENTION' "$SUIVI/sortie"; } > "$T/bilan"
        fichier "C'est prêt" "$T/bilan"
        rm -f "$T/bilan"; oublier
        d --title " Et maintenant ? " --yes-label "Copier sur une clé USB" --no-label "Plus tard" --yesno \
            "\nL'étape suivante est de copier l'ISO sur une clé USB, pour démarrer le poste à installer dessus.\n\nLes ISO restent dans $ISOS" 11 74 && copier_iso
    else
        tail -n 60 "$SUIVI/sortie" > "$T/erreur"; oublier
        fichier "La création a échoué (code $code)" "$T/erreur"
    fi
}
menu_kit() {
    if en_cours; then suivre; return; fi
    if [ -f "$ISOS/kit/barbacane-kit.sha256" ]; then
        d --title " Poste sans Internet " --yes-label "Copier sur une clé" --no-label Retour --extra-button --extra-label "Refaire à neuf" --yesno \
            "\nPréparé le $(date -r "$ISOS/kit/barbacane-kit.sha256" '+%d/%m/%Y'), avec l'antivirus de ce jour-là." 9 74
        case $? in 0) copier_kit; return ;; 3) ;; *) return ;; esac
    else
        d --title " Poste sans Internet " --yes-label Préparer --no-label Retour --yesno \
            "\nL'Atelier va réunir tout ce qu'il faut pour créer les ISO sur un poste Debian 13 sans Internet : programmes, système Debian, antivirus du jour.\n\nDurée : 1 h à 2 h. Clé USB de 4 Go au moins, son contenu est conservé.\nVotre clé de signature n'est pas copiée." 14 74 || return
    fi
    lancer kit.creer
}
copier_kit() {
    choisir_cle "Sur quelle clé ? Son contenu est conservé." || return
    copier kit.copier && message "Clé prête" "Retirez la clé et branchez-la sur le poste sans Internet (Debian 13).\n\nOuvrez-la dans un terminal, en root, et tapez :\n\n  \Z4bash installer.sh\Zn\n\nEnsuite, la commande \Z4barbacane\Zn ouvrira ce menu." 16
}
hasard_port() { shuf -i 20000-60000 -n 1; }
regler_serveur() {
    local IP_BORNES=10.20.0.1/24 IP_ADMIN=10.99.0.1/24 IF_BORNES=enp1s0 IF_ADMIN=enp2s0 COMPTE=barbadmin SOURCE_HEURE=''
    local CA="$CLES/ca-serveur.pem" PORT PORT_ENROLEMENT champs
    PORT=$(hasard_port); PORT_ENROLEMENT=$(hasard_port)
    while [ "$PORT_ENROLEMENT" = "$PORT" ]; do PORT_ENROLEMENT=$(hasard_port); done
    # shellcheck source=/dev/null
    [ -f "$REGLAGES" ] && . "$REGLAGES"
    while :; do
        d --title " Réglages du serveur " --form "\nLes adresses proposées conviennent dans la plupart des cas. Gardez les ports : ils sont tirés au hasard, une fois pour toutes.\nLes cartes réseau portent le nom affiché par « ip link » sur le serveur." 19 76 9 \
            "Adresse côté bornes" 1 1 "$IP_BORNES" 1 32 38 100 \
            "Adresse côté administration" 2 1 "$IP_ADMIN" 2 32 38 100 \
            "Carte réseau des bornes" 3 1 "$IF_BORNES" 3 32 38 100 \
            "Carte réseau d'administration" 4 1 "$IF_ADMIN" 4 32 38 100 \
            "Compte administrateur" 5 1 "$COMPTE" 5 32 38 100 \
            "Serveur d'heure (facultatif)" 6 1 "$SOURCE_HEURE" 6 32 38 100 \
            "Port de service" 7 1 "$PORT" 7 32 38 100 \
            "Port d'enrôlement" 8 1 "$PORT_ENROLEMENT" 8 32 38 100 \
            "Certificat de l'autorité" 9 1 "$CA" 9 32 38 300 || return 1
        mapfile -t champs <<< "$R"
        IP_BORNES=${champs[0]:-} IP_ADMIN=${champs[1]:-} IF_BORNES=${champs[2]:-} IF_ADMIN=${champs[3]:-} COMPTE=${champs[4]:-}
        SOURCE_HEURE=${champs[5]:-} PORT=${champs[6]:-} PORT_ENROLEMENT=${champs[7]:-} CA=${champs[8]:-}
        OPTIONS_SERVEUR=(--type serveur --ip-bornes "$IP_BORNES" --ip-admin "$IP_ADMIN" --carte-bornes "$IF_BORNES" --carte-admin "$IF_ADMIN"
            --compte "$COMPTE" --heure "$SOURCE_HEURE" --port "$PORT" --port-enrolement "$PORT_ENROLEMENT" --ca "$CA")
        # Une faute doit se voir ici, pas après une heure.
        agir iso.creer "${OPTIONS_SERVEUR[@]}" --simuler && return 0
        echec "À corriger"
    done
}
avant_serveur() {
    [ ! -f "$REGLAGES" ] || return 0 # déjà vu
    d --title " Avant de créer le serveur " --yes-label "C'est prêt" --no-label Retour --yesno \
        "\nIl vous faut :\n\n- le \Zbcertificat de l'autorité\ZB (ca-serveur.pem). Il se crée à part, sur un poste sans réseau, avec deux personnes : manuel, §10.5. Copiez-le ici :\n  $CLES/ca-serveur.pem\n- un poste avec une puce \ZbTPM 2.0\ZB et \Zbdeux cartes réseau\ZB : une pour les bornes, une pour l'administration ;\n- le \Zbnom de ces deux cartes\ZB, affiché par « ip link » sur ce poste.\n\nL'écran suivant demande les adresses. La création fabrique l'ISO du serveur et celles de ses bornes." 20 74
}
menu_iso() {
    if en_cours; then suivre; return; fi
    local choix court="30 à 40 min" long="1 h à 2 h"
    [ ! -d "$KIT" ] || court="quelques minutes" long="quelques minutes" # rien à compiler ni à télécharger
    d --title " Créer une ISO " --menu "\nUne ISO est un fichier qui installe un poste tout seul, sans Internet et sans question. Vous la copierez ensuite sur une clé USB.\n\n\ZbBorne autonome\ZB : elle analyse les clés USB, seule, sans réseau. Le plus simple pour commencer.\n\ZbServeur et ses bornes\ZB : plusieurs bornes suivies depuis une Console web. Refait aussi les ISO des bornes.\n\ZbBorne de plus\ZB : pour un serveur déjà créé ici.\n\nQue voulez-vous installer ?" 21 74 3 \
        1 "Une borne autonome, sans réseau        $court" \
        2 "Un serveur et ses bornes connectées    $long" \
        3 "Une borne connectée de plus            $court" || return
    choix=$R
    exiger_cle || return
    case "$choix" in
        1) lancer iso.creer --type autonome ;;
        2) avant_serveur && regler_serveur && lancer iso.creer "${OPTIONS_SERVEUR[@]}" ;;
        3)  # L'adresse et les ports doivent être ceux du serveur déjà installé.
            if [ -f "$REGLAGES" ]; then lancer iso.creer --type connectee
            else message "Serveur inconnu" "Cet Atelier n'a pas encore créé de serveur.\n\nChoisissez d'abord « Un serveur et ses bornes connectées », ou recopiez ici le fichier $REGLAGES du poste qui l'a créé."; fi ;;
    esac
}

# ------------------------------------------------------------------ clés USB
declare -A NUMEROS=()
choisir_cle() { # chemin de la clé dans $R ; jamais un disque interne ni celui du système
    local liste=() chemin taille numero modele
    agir usb.lister --json
    while IFS='|' read -r chemin taille numero modele; do
        [ -n "$chemin" ] || continue
        NUMEROS[$chemin]=$numero; liste+=("$chemin" "$taille   $modele")
    done < <(python3 -Ic 'import json, sys
for c in json.load(sys.stdin)["resultat"]["cles"]:
    o = c["octets"] / 1e9
    print(c["chemin"], f"{o:.0f} Go" if o >= 1 else f"{o * 1000:.0f} Mo", c["numero"], c["modele"], sep="|")' < "$T/resultat")
    if [ "${#liste[@]}" -eq 0 ]; then
        d --title " Clé USB " --yes-label Réessayer --no-label Retour --yesno "\nAucune clé USB trouvée. Branchez-la, attendez 5 secondes, puis choisissez Réessayer.\n\nDans une VM, la clé doit d'abord être donnée à la VM." 11 74 || return 1
        choisir_cle "$1"; return
    fi
    d --title " Clé USB " --menu "\n$1" 14 74 5 "${liste[@]}"
}
copier() { # action et options : copie sur la clé choisie ($R), sans l'effacer
    local cle=$R
    d --title " Copie sur la clé " --infobox "\nCopie en cours. Ne retirez pas la clé..." 7 74
    agir "$1" --cle "$cle" "${@:2}" || { echec "La copie a échoué"; return 1; }
}
apres_copie() { # nom de l'ISO : quoi faire avec la clé
    local suite manuel
    case "$1" in
        *serveur*) manuel=10 suite="Le serveur redémarre seul après 5 min environ : retirez la clé, puis suivez son premier démarrage." ;;
        *connectee*) manuel=12 suite="La borne redémarre seule : retirez la clé, puis saisissez le jeton créé dans la Console." ;;
        *) manuel=4 suite="La borne redémarre seule après 15 min environ : retirez la clé et choisissez le PIN administrateur tout de suite." ;;
    esac
    message "Clé prête" "La copie est identique à l'ISO. Vous pouvez retirer la clé.\n\n\ZbEt maintenant, sur le poste à installer\ZB\n1. Branchez la clé et démarrez dessus : F9 sur HP, F12 sur Dell.\n2. Ne touchez à rien : l'installation part seule après 10 secondes.\n3. $suite\n\n\Z1Le plus grand disque interne de ce poste sera effacé.\Zn\n\nDétail : manuel, §$manuel." 20
}
copier_iso() {
    local liste=() f p iso cle
    en_cours && { message "Création en cours" "Attendez la fin de la création avant de copier une ISO."; return; }
    for f in "$ISOS"/*.iso; do
        [ -f "$f" ] && liste+=("$(basename "$f")" "$(du -h "$f" | cut -f1), $(date -r "$f" '+%d/%m à %H:%M')")
    done
    [ "${#liste[@]}" -gt 0 ] || { message "Aucune ISO" "Il n'y a rien à copier pour l'instant.\n\nChoisissez d'abord « Créer une ISO » : elle apparaîtra ici."; return; }
    d --title " Copier une ISO " --menu "\nLa clé USB servira à démarrer le poste à installer. Il faut une clé d'au moins 4 Go.\n\nQuelle ISO ?" 16 74 5 "${liste[@]}" || return
    iso="$ISOS/$R"
    choisir_cle "Sur quelle clé ? Tout son contenu sera effacé." || return
    cle=$R
    d --title " Dernière vérification " --defaultno --yes-label "Effacer et copier" --no-label Retour --yesno \
        "\nTout le contenu de cette clé va être effacé :\n\n  \Z4$(lsblk -dno PATH,SIZE,MODEL "$cle")\Zn" 11 74 || return
    "$REPO/systeme/barbacane" executer usb.copier-iso --iso "$iso" --cle "$cle" --confirmer "${NUMEROS[$cle]}" 2>&1 > /dev/null \
        | tee "$T/journal" | while read -r f p _; do
            case "$f" in copie) echo "$p" ;; relecture) printf 'XXX\n100\n\nRelecture de la clé, comparaison en cours...\nXXX\n' ;; esac
        done | d --title " Copie sur la clé " --gauge "\nNe retirez pas la clé." 9 74 0
    if [ "${PIPESTATUS[0]}" -eq 0 ]; then apres_copie "$(basename "$iso")"; else echec "La copie a échoué"; fi
}

# ------------------------------------------------------------------ mises à jour
menu_maj() {
    d --title " Mettre à jour " --menu "\nQue voulez-vous mettre à jour ?" 12 74 2 \
        1 "Les bornes     antivirus, Barbacane, règles, images" \
        2 "Le serveur     nouvelle version de Barbacane et de Debian" || return
    case "$R" in 1) maj_bornes ;; 2) maj_serveur ;; esac
}
maj_serveur() {
    local phrase f
    en_cours && { message "Création en cours" "Attendez la fin de la création de l'ISO."; return; }
    if [ ! -f "$CLES/maj-serveur.key" ]; then
        [ ! -f "$CLES/maj-serveur.pub" ] || { message "Clé secrète absente" "Il faut la clé secrète pour signer :\n$CLES/maj-serveur.key\n\nRecopiez-la ici depuis le coffre."; return; }
        d --title " Clé du serveur " --yes-label Créer --no-label Retour --yesno \
            "\nLe serveur a sa propre clé de signature, différente de celle des bornes. Elle se crée une seule fois.\n\nElle sera ajoutée toute seule aux prochaines ISO du serveur. Un serveur déjà installé sans elle doit recevoir la clé publique, par clé USB." 14 74 || return
        phrase_double || return
        if printf '%s\n' "$R" | agir cle.creer --pour serveur; then
            : > "$T/reponse"
            d --title " Clé créée " --yes-label "Copier sur une clé USB" --no-label "Plus tard" --yesno \
                "\nClé secrète : $CLES/maj-serveur.key\nClé publique : $CLES/maj-serveur.pub\n\nCopiez-les sur une clé USB à garder au coffre, avec la phrase de passe à part." 12 74 \
                && choisir_cle "Clé USB à garder au coffre. Son contenu est conservé." && copier cle.copier --pour serveur \
                && message "Copie faite" "Rangez cette clé USB au coffre.\n\nServeur déjà installé : apportez-lui maj-serveur.pub sur une autre clé USB, puis à sa console :\n\n\Z4sudo barbacane executer serveur.maj-cle --fichier usb:maj-serveur.pub\Zn" 16
        else echec "La création a échoué"; return; fi
    fi
    agir maj-serveur.preparer --simuler || { echec "Impossible pour l'instant"; return; }
    d --title " Mettre à jour le serveur " --yes-label Préparer --no-label Retour --yesno \
        "\nL'Atelier signe une mise à jour à partir de l'ISO du serveur créée ici le $(date -r "$ISOS/barbacane-serveur.iso" '+%d/%m/%Y à %H:%M').\n\nCette ISO doit être celle de la nouvelle version : sinon, créez-la d'abord (menu 2)." 12 74 || return
    d --title " Signature " --insecure --passwordbox "\nPhrase de passe de la clé de signature du serveur :" 10 74 || return
    phrase=$R; : > "$T/reponse"
    clear; echo "Préparation de la mise à jour du serveur..."
    printf '%s\n' "$phrase" | "$REPO/systeme/barbacane" executer maj-serveur.preparer 2>&1 | tee "$T/journal"
    [ "${PIPESTATUS[1]}" -eq 0 ] || { fichier "La préparation a échoué" "$T/journal"; return; }
    f=$(find "$ISOS/mises-a-jour-serveur" -name '*.bms' -printf '%T@ %p\n' | sort -n | tail -1 | cut -d' ' -f2-)
    d --title " Mise à jour prête " --yes-label "Copier sur une clé USB" --no-label "Plus tard" --yesno \
        "\n$(basename "$f"), signée et vérifiée.\n\nDossier : $ISOS/mises-a-jour-serveur\n\nDéposez ce fichier et sa signature dans la Console, page Serveur. Ou apportez-les au serveur sur une clé USB." 14 74 || return
    choisir_cle "Sur quelle clé ? Son contenu est conservé." || return
    copier maj-serveur.copier --fichier "$f" \
        && message "Clé prête" "Retirez la clé. Sur le poste d'administration : Console, page Serveur, puis déposez les deux fichiers.\n\nOu branchez-la sur le serveur, puis à sa console :\n\n\Z4sudo barbacane\Zn" 16
}
maj_bornes() {
    local options=() choix phrase f version="Nouvelle version de Barbacane (10 à 40 min)"
    [ ! -d "$KIT" ] || version="Version de Barbacane apportée par la clé"
    [ -f "$SECRETE" ] || { message "Clé secrète absente" "Il faut la clé secrète pour signer :\n$SECRETE\n\nRecopiez-la ici, ou créez-la avec le menu « Clé de signature »."; return; }
    en_cours && { message "Création en cours" "Attendez la fin de la création de l'ISO."; return; }
    d --title " Préparer une mise à jour " --separate-output --no-tags --checklist "\nPour des bornes déjà installées. L'Atelier fabrique un fichier signé, à apporter sur une clé USB ou à déposer dans la Console. L'antivirus est à refaire au moins chaque semaine.\n\nQue doit-elle contenir ? Espace ou clic pour cocher." 21 74 8 \
        antivirus "Antivirus" on barbacane "$version" off \
        badge "Lecture des badges (bornes installées avant la 2.17.0)" off \
        debian "Mises à jour de Debian (demande l'ISO de la borne)" off \
        yaraforge "Règles YARA Forge, gratuites (détection en plus)" off \
        yara "Vos propres règles YARA" off images "Images officielles (ISO Windows, Debian)" off \
        fichiers "Fichiers autorisés, copiés sans analyse" off || return
    choix=" ${R//$'\n'/ } "
    [ -n "${choix// /}" ] || { message "Rien de coché" "Cochez au moins un élément avec la barre d'espace."; return; }
    [[ $choix = *" antivirus "* ]] || options+=(--sans-antivirus)
    [[ $choix != *" barbacane "* ]] || options+=(--version-barbacane)
    if [[ $choix = *" debian "* ]]; then
        d --title " Mises à jour de Debian " --inputbox "\nISO qui a installé la borne (rien à ressortir de la borne) :" 10 74 "$ISOS/barbacane-borne-autonome.iso" || return
        options+=(--debian --iso-borne "$R")
    fi
    [[ $choix != *" yaraforge "* ]] || options+=(--yara-forge)
    if [[ $choix = *" yara "* ]]; then
        d --title " Règles YARA " --inputbox "\nDossier qui contient les fichiers .yar :" 10 74 "$HOME/yara" || return
        options+=(--yara "$R")
    fi
    if [[ $choix = *" images "* ]]; then
        d --title " Images officielles " --inputbox "\nDossier des ISO téléchargées chez l'éditeur :" 10 74 "$HOME/images-officielles" || return
        options+=(--images "$R")
    fi
    if [[ $choix = *" fichiers "* ]]; then
        d --title " Fichiers autorisés " --inputbox "\nDossier des fichiers que les bornes copieront SANS les analyser, reconnus par leur empreinte exacte.\n\nCette liste remplace la précédente. Un dossier vide retire toutes les autorisations." 14 74 "$HOME/fichiers-autorises" || return
        options+=(--fichiers "$R")
    fi
    if [[ $choix = *" badge "* ]]; then
        [[ $choix = *" barbacane "* ]] || { message "Lecture des badges" "Cochez aussi « Nouvelle version de Barbacane » : ses composants vont ensemble."; return; }
        options+=(--badge)
        message "Lecture des badges" "Une borne installée avant la 2.17.0 doit déjà être passée en 2.17.0 : sinon elle prend la nouvelle version, sans le badge. Préparez alors une seconde mise à jour, avec la même case.\n\nBornes autonomes seulement. L'option reste décochée sur la borne."
    fi
    if [[ $choix != *" barbacane "* ]]; then
        d --title " Même version de Barbacane " --yes-label "Continuer" --no-label "Annuler" --yesno "\nLa case « Nouvelle version de Barbacane » n'est pas cochée : les bornes garderont leur version de Barbacane.\n\nC'est normal pour une mise à jour de l'antivirus ou de Debian." 12 74 || return
    fi
    agir maj-borne.preparer "${options[@]}" --simuler || { echec "À corriger"; return; }
    d --title " Signature " --insecure --passwordbox "\nPhrase de passe de votre clé de signature :" 10 74 || return
    phrase=$R; : > "$T/reponse"
    clear; echo "Préparation de la mise à jour..."
    printf '%s\n' "$phrase" | "$REPO/systeme/barbacane" executer maj-borne.preparer "${options[@]}" 2>&1 | tee "$T/journal"
    [ "${PIPESTATUS[1]}" -eq 0 ] || { fichier "La préparation a échoué" "$T/journal"; return; }
    f=$(find "$ISOS/mises-a-jour" -name '*.bcu' -printf '%T@ %p\n' | sort -n | tail -1 | cut -d' ' -f2-)
    d --title " Mise à jour prête " --yes-label "Copier sur une clé USB" --no-label "Plus tard" --yesno "\n$(basename "$f"), signée et vérifiée.\n\nDossier : $ISOS/mises-a-jour" 11 74 || return
    choisir_cle "Sur quelle clé ? Son contenu est conservé." || return
    copier maj-borne.copier --fichier "$f" \
        && message "Clé prête" "Retirez la clé. Sur la borne : Administration, Mettre à jour, puis branchez la clé sur le port ENTRÉE.\n\nPour des bornes connectées, déposez plutôt les deux fichiers dans la Console, page Mises à jour : toutes les bornes les recevront."
}

verifier_export() {
    local cle
    choisir_cle "Sur quelle clé sont les journaux exportés ? Rien n'y est écrit." || return
    cle=$R
    d --title " Empreinte de la borne " --inputbox "\nEmpreinte affichée sur la borne : Administration, Journaux.\n\nElle prouve de quelle borne vient l'export. Laissez vide pour la comparer après." 13 74 || return
    dialog --backtitle "$ENTETE" --title " Vérification " --infobox "\nVérification en cours. Ne retirez pas la clé..." 7 74
    agir export.verifier --cle "$cle" ${R:+--empreinte "$R"} || { echec "Export à ne pas croire"; return; }
    fichier "Export intact" "$T/resultat"
}

# ------------------------------------------------------------------ menu principal
guide() {
    message "Par où commencer ?" "L'Atelier prépare tout ici, sans rien installer sur ce poste.\nLes numéros sont ceux du menu.\n\n\ZbLa première fois\ZB\n1. \ZbClé de signature\ZB : créez-la, puis copiez-la au coffre.\n2. \ZbCréer une ISO\ZB : borne autonome, ou serveur et ses bornes.\n3. \ZbCopier une ISO\ZB sur une clé USB.\nPuis démarrez le poste à installer dessus. \Z1Son disque est effacé.\Zn\n\n\ZbEnsuite, au moins chaque semaine\ZB\n4. \ZbMettre à jour\ZB : l'antivirus surtout.\n\n\ZbSi la clé de signature reste sur un poste sans Internet\ZB\n5. \ZbPoste sans Internet\ZB : remplit ici une clé USB pour ce poste.\n\nTouches : flèches, Tab pour les boutons, Entrée, Échap pour revenir." 23
}
entrees=(0 "Par où commencer ?     les étapes, dans l'ordre"
    1 "Clé de signature       à créer une fois, avant la première ISO"
    2 "Créer une ISO          pour installer une borne ou un serveur"
    3 "Copier une ISO         sur la clé USB qui démarrera le poste"
    4 "Mettre à jour          les bornes (antivirus surtout) ou le serveur")
[ -d "$KIT" ] || entrees+=(5 "Poste sans Internet    facultatif : tout préparer pour un autre poste")
entrees+=(6 "Vérifier un export     journaux d'une borne : signature et contenu")
[ ! -f "$SUIVI/pid" ] || suivre
while :; do
    # L'étape suivante est dite en haut et déjà sélectionnée.
    if en_cours; then suivante=2 etat="Création en cours : choisissez 2 pour la suivre."
    elif [ ! -f "$PUB" ]; then suivante=0 etat="Clé de signature : \Z1à créer\Zn. Première fois ? Commencez par 0."
    elif ! compgen -G "$ISOS/*.iso" > /dev/null; then suivante=2 etat="Clé de signature : en place. Étape suivante : créer une ISO."
    else suivante=3 etat="Clé de signature : en place. ISO prêtes : $(compgen -G "$ISOS/*.iso" | wc -l)."; fi
    d --title " Que voulez-vous faire ? " --ok-label Ouvrir --cancel-label Quitter --default-item "$suivante" --menu "\n$etat" 17 78 7 "${entrees[@]}" || break
    case "$R" in 0) guide ;; 1) menu_cle ;; 2) menu_iso ;; 3) copier_iso ;; 4) menu_maj ;; 5) menu_kit ;; 6) verifier_export ;; esac
done
