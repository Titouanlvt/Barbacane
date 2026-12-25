#!/bin/sh
# Fin d'installation (installateur Debian) : paquets Barbacane et dépendances
# depuis l'ISO, fichiers propres à la borne, puis configuration du système installé.
# Le PIN est choisi au premier démarrage.
set -e
X=/cdrom/barbacane
mkdir -p /target/var/cache/barbacane-debs
cp $X/debs/*.deb /target/var/cache/barbacane-debs/
# Disque chiffré : toujours sur la borne en ligne ; sur la borne hors ligne, selon choisir-disque.sh.
chiffre=0
[ "$(debconf-get partman-auto/method)" != crypto ] || chiffre=1
if [ $chiffre = 0 ]; then
    # Outils du disque chiffré inutiles : la borne garde initramfs-tools, que dracut remplacerait.
    while read -r p; do rm -f "/target/var/cache/barbacane-debs/${p}_"*; done < $X/chiffrement/paquets.txt
    # dracut-install reste : initramfs-tools en dépend.
    rm -f /target/var/cache/barbacane-debs/dracut-core_*
fi
# Aucune source apt : sinon apt prend sur la source « cdrom: » ajoutée par l'installateur les
# paquets aussi présents dans le netinst, et sa méthode cdrom attend indéfiniment le disque
# (installation figée à 14 % de « Fin de l'installation »).
in-target sh -c 'apt-get install -y -q --no-install-recommends -o Dir::Etc::SourceList=/dev/null \
    -o Dir::Etc::SourceParts=/nonexistent /var/cache/barbacane-debs/*.deb'
rm -rf /target/var/cache/barbacane-debs
mkdir -p /target/etc/barbacane
[ -f $X/maj.pub ] && cp $X/maj.pub /target/etc/barbacane/maj.pub
[ -f $X/donnees.tar ] && tar -xf $X/donnees.tar -C /target
cp $X/configurer.sh /target/tmp/configurer.sh
in-target bash /tmp/configurer.sh
rm -f /target/tmp/configurer.sh

# Disque scellé au TPM. Phrase temporaire de l'installateur transmise par un fichier en mémoire
# (tmpfs monté dans la cible hors de /run, que in-target remonte), jamais écrite sur disque.
[ $chiffre = 1 ] || { logger -t barbacane "disque NON chiffré (pas de TPM 2.0, ou démarrage sans UEFI)"; exit 0; }
M=/target/mnt/barbacane-temp
mkdir -p $M
mount -t tmpfs -o size=1m,mode=700 tmpfs $M
sed -n 's/^d-i partman-crypto\/passphrase password //p' $X/chiffrement/partman.cfg > $M/phrase
cp $X/chiffrement/chiffrer-disque.sh /target/tmp/chiffrer-disque.sh
r=0
in-target bash /tmp/chiffrer-disque.sh || r=$?
umount $M
rmdir $M
rm -f /target/tmp/chiffrer-disque.sh
[ "$r" = 0 ] || { logger -t barbacane "chiffrement du disque REFUSÉ ou en échec (code $r)"; exit "$r"; }
