#!/bin/sh
# Installateur Debian (busybox) : choisit le plus grand disque interne, jamais un
# périphérique USB (support d'installation, clés). Sans candidat : la question est posée.
media=$(mount | awk '$3 == "/cdrom" { print $1 }')
meilleur='' taille=0 mot=''
for d in $(list-devices disk); do
    n=${d#/dev/}
    case "$media" in "$d"*) continue ;; esac
    case "$(readlink -f "/sys/block/$n")" in */usb*) continue ;; esac
    [ "$(cat "/sys/block/$n/removable" 2>/dev/null)" = 1 ] && continue
    s=$(cat "/sys/block/$n/size" 2>/dev/null || echo 0)
    [ "$s" -gt "$taille" ] && meilleur=$d taille=$s
done
if [ -n "$meilleur" ]; then
    logger -t barbacane "disque d'installation : $meilleur"
    debconf-set partman-auto/disk "$meilleur"
    debconf-set grub-installer/bootdev "$meilleur"
fi

# Image reçue par le réseau (HTTPS Boot, v2.16.0) : personne n'a branché de clé, donc rien n'est effacé sans
# un mot tapé devant ce poste. Un poste resté réglé sur le réseau ne se réinstalle pas tout seul non plus.
case "$media" in /dev/pmem*)
    # Clavier français : l'installateur garde l'américain (« keymap=fr » n'existe plus chez Debian), où A donne Q.
    ckbcomp -layout fr -variant latin9 2>/dev/null | loadkeys 2>/dev/null || true
    if [ -z "$meilleur" ]; then
        logger -t barbacane "installation par le réseau : aucun disque interne"
        cible="aucun disque interne trouvé"
    else
        n=${meilleur#/dev/}
        modele=$(tr -s " " 2>/dev/null < "/sys/block/$n/device/model")
        cible="$meilleur, $((taille / 2097152)) Gio${modele:+, $modele}"
    fi
    until [ "$mot" = EFFACER ] && [ -n "$meilleur" ]; do
        mot=$(sh /cdrom/barbacane/demander-effacer.sh "$cible") || sleep 5
    done
    logger -t barbacane "installation par le réseau : effacement de $meilleur confirmé" ;;
esac

# Borne hors ligne : disque chiffré si le poste a un TPM 2.0 et démarre en UEFI (sans UEFI, le
# PCR 7 ne mesure rien d'utile). Sinon, partitionnement du preseed, en clair, signalé dans
# l'administration de la borne. La borne en ligne a déjà « crypto » dans son preseed.
if [ "$(debconf-get partman-auto/method)" != crypto ] && [ -d /sys/firmware/efi ] \
    && [ "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)" = 2 ]; then
    debconf-set-selections /cdrom/barbacane/chiffrement/partman.cfg
    logger -t barbacane "TPM 2.0 présent : disque chiffré"
fi
