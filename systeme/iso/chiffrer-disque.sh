#!/bin/bash
# Scelle le disque système (LUKS2 créé par l'installateur avec une phrase temporaire) au TPM 2.0
# de la borne (docs/suite/chiffrement-bornes.md). Exécuté dans le système installé (in-target) par
# fin-installation.sh quand le disque est chiffré ; toute erreur arrête l'installation.
#   - borne EN LIGNE : TPM 2.0 EXIGÉ (D9) ; sans lui, l'installation est REFUSÉE. Borne HORS LIGNE
#     sans TPM 2.0 : choisir-disque.sh n'a pas chiffré le disque, ce script n'est pas lancé ;
#   - jeton TPM2 lié au PCR 7 (état du démarrage sécurisé : activé ou non, clés PK/KEK/db/dbx,
#     autorités qui ont vérifié le chargeur) ; choix justifié dans chiffrement-bornes.md §2 ;
#   - phrase temporaire (la même pour toutes les installations d'une ISO) EFFACÉE : reste le TPM ;
#     la clé de secours est créée ensuite (enrôlement, ou administration de la borne hors ligne) ;
#   - initramfs systemd (dracut) : déverrouillage par le TPM ; sinon, demande de la clé de
#     secours sur la console.
set -euo pipefail
journal() { logger -t barbacane "$*" 2>/dev/null || true; echo "barbacane (chiffrement) : $*" > /dev/console 2>/dev/null || true; echo "$*"; }
[ -e /dev/tpmrm0 ] || {
    journal "REFUS : aucun TPM 2.0 (/dev/tpmrm0) : la borne en ligne exige un TPM (D9, disque chiffré déverrouillé par le TPM). Activez le TPM dans le micrologiciel, ou installez la borne HORS LIGNE."
    exit 1
}
nom=$(awk '!/^#/ && NF >= 2 { print $1; exit }' /etc/crypttab)
src=$(awk '!/^#/ && NF >= 2 { print $2; exit }' /etc/crypttab)
[ -n "$nom" ] && [ -n "$src" ] || { journal "ÉCHEC : /etc/crypttab vide (disque non chiffré ?)"; exit 1; }
case "$src" in UUID=*) dev="/dev/disk/by-uuid/${src#UUID=}" ;; *) dev="$src" ;; esac
cryptsetup isLuks --type luks2 "$dev" || { journal "ÉCHEC : $dev n'est pas un volume LUKS2"; exit 1; }
PASSWORD=$(cat /mnt/barbacane-temp/phrase)
export PASSWORD
mkdir -p /run/cryptsetup
cryptsetup luksDump "$dev" | grep -q systemd-tpm2 \
    || systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 "$dev" \
    || { journal "ÉCHEC : le TPM refuse de sceller le disque. Effacez le TPM dans le micrologiciel et recommencez ; pour une borne HORS LIGNE, le désactiver permet d'installer sans chiffrement."; exit 1; }
systemd-cryptenroll --wipe-slot=password "$dev"
unset PASSWORD
journal "disque $(cryptsetup luksUUID "$dev") scellé au TPM (PCR 7), phrase d'installation effacée"
# Pas de « discard » (il révélerait l'occupation du disque).
# tries=0 : autant d'essais que nécessaire (par défaut, une seule faute de frappe imposait de redémarrer).
printf '# Barbacane : disque scellé au TPM (PCR 7) ; clé de secours sinon\n%s %s none luks,tpm2-device=auto,tries=0\n' \
    "$nom" "$src" > /etc/crypttab
# Swap (volume « swap » du disque chiffré) : rouverte à chaque démarrage avec une clé éphémère.
/usr/lib/barbacane/barbacane-swap convertir
cat > /etc/dracut.conf.d/90-barbacane-borne.conf <<'FIN'
# Initramfs systemd : déverrouillage LUKS2 par le TPM (systemd-cryptsetup, tpm2-device=auto).
hostonly="yes"
add_dracutmodules+=" systemd crypt systemd-cryptsetup tpm2-tss lvm "
omit_dracutmodules+=" resume "
FIN
for k in /lib/modules/*; do
    v=${k##*/}
    dracut -f "/boot/initrd.img-$v" "$v"
done
