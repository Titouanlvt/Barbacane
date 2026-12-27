#!/bin/bash
# Configuration du SERVEUR Barbacane, exécutée dans le système installé (in-target) par
# fin-installation-serveur.sh. Conception et justification de chaque mesure :
# docs/suite/serveur-iso.md. Idempotent autant que possible ; toute erreur arrête l'installation.
set -Eeuo pipefail
# Tout le détail sur la console de l'installateur (diagnostic) et dans un journal du système installé.
exec > >(tee -a /var/log/barbacane-serveur-installation.log > /dev/console) 2>&1
trap 'echo "ÉCHEC de configurer-serveur.sh, ligne $LINENO : $BASH_COMMAND" >&2' ERR
# Garde-fou : jamais sur un hôte Proxmox VE (docs/incident-proxmox.md).
if [ -e /etc/pve ]; then
    echo "REFUS : hôte Proxmox VE détecté (/etc/pve)." >&2
    exit 1
fi
C=/etc/barbacane-serveur
# shellcheck source=/dev/null
. "$C/serveur.conf"
: "${IF_BORNES:?}" "${IP_BORNES:?}" "${IF_ADMIN:?}" "${IP_ADMIN:?}" "${PORT_ADMIN:?}" "${VERSION:?}" "${COMPTE_ADMIN:?}"
# Mode (v2.4.0) : « test » seulement pour une ISO de TEST (--pki-test) ; sinon production.
MODE=${MODE:-production}
case "$MODE" in production|test) ;; *) echo "ÉCHEC : MODE=$MODE" >&2; exit 1 ;; esac
SVC=barbacane-svc
DONNEES=/var/lib/barbacane-serveur
etape() { echo "barbacane-serveur : $*"; }

echo "$VERSION" > "$C/version"
echo "$MODE" > "$C/mode"

# ------------------------------------------------------------------ 0. paquets interdits (réseau, accès distant)
mapfile -t presents < <(dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | awk '$1 == "ii" { print $2 }' \
    | grep -xFf /usr/share/barbacane-serveur/paquets-interdits || true)
if [ "${#presents[@]}" -gt 0 ]; then
    etape "retrait des paquets interdits : ${presents[*]}"
    apt-get purge -y -q -o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/nonexistent "${presents[@]}"
fi

# ------------------------------------------------------------------ 1. disque : TPM 2.0 (D9)
etape "scellement du disque au TPM"
# TPM 2.0 exigé (D9) : disque, clés du serveur (v2.4.0). Aucune installation sans TPM, en
# production comme en test (essais sans TPM : moteur « fichiers » hors ISO, docs/suite/cles-tpm.md).
[ -e /dev/tpmrm0 ] || { echo "REFUS : aucun TPM 2.0 (/dev/tpmrm0) : exigé pour le serveur (D9), clés du serveur dans le TPM (v2.4.0)" >&2; exit 1; }
nom=$(awk '!/^#/ && NF >= 2 { print $1; exit }' /etc/crypttab)
src=$(awk '!/^#/ && NF >= 2 { print $2; exit }' /etc/crypttab)
if [ -z "$nom" ] || [ -z "$src" ]; then echo "ÉCHEC : /etc/crypttab vide (disque non chiffré ?)" >&2; exit 1; fi
case "$src" in UUID=*) dev="/dev/disk/by-uuid/${src#UUID=}" ;; *) dev="$src" ;; esac
cryptsetup isLuks --type luks2 "$dev" || { echo "ÉCHEC : $dev n'est pas un volume LUKS2" >&2; exit 1; }
PASSWORD=$(cat /mnt/barbacane-temp/phrase)
export PASSWORD
mkdir -p /run/cryptsetup
# Clé de secours (si le TPM ou la carte mère est remplacé) : sur le disque chiffré seulement,
# lisible par root ; à transcrire (coffre) puis détruire (barbacane-serveur-etat le rappelle).
if ! cryptsetup luksDump "$dev" | grep -q systemd-recovery; then
    umask 077
    systemd-cryptenroll --recovery-key "$dev" > /root/cle-de-secours-luks.txt
    umask 022
fi
# Scellé au PCR 7 (état du démarrage sécurisé) ; docs/suite/serveur-iso.md §3 (limites).
cryptsetup luksDump "$dev" | grep -q systemd-tpm2 \
    || systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 "$dev"
# La phrase temporaire de l'installateur (identique pour toutes les installations d'une même ISO)
# est effacée : restent le TPM et la clé de secours.
systemd-cryptenroll --wipe-slot=password "$dev"
unset PASSWORD
# Volume ouvert par systemd-cryptsetup dans l'initramfs (dracut) avec le TPM ; pas de « discard »
# (il révélerait l'occupation du disque).
printf '# Barbacane : disque scellé au TPM (systemd-cryptenroll), clé de secours en dernier recours\n%s %s none luks,tpm2-device=auto\n' \
    "$nom" "$src" > /etc/crypttab
cat > /etc/dracut.conf.d/90-barbacane-serveur.conf <<'FIN'
# Initramfs systemd : déverrouillage LUKS2 par le TPM (systemd-cryptsetup, tpm2-device=auto).
hostonly="yes"
add_dracutmodules+=" systemd crypt systemd-cryptsetup tpm2-tss lvm "
FIN
for k in /lib/modules/*; do
    v=${k##*/}
    dracut -f "/boot/initrd.img-$v" "$v"
done

# ------------------------------------------------------------------ 2. réseau : deux interfaces, aucune route par défaut
etape "réseau et pare-feu"
# Compte des services créé d'abord : le pare-feu le nomme (seul compte autorisé vers la cible
# Syslog validée, v2.3.0).
if ! id "$SVC" >/dev/null 2>&1; then
    useradd --system --create-home --home-dir "$DONNEES/svc" --shell /usr/sbin/nologin \
        -c "Services Barbacane (Podman sans root)" "$SVC"
fi
# Liaison bornes : compte à part (v2.11.0, docs/suite/roles-separes.md).
# shellcheck source=/dev/null
. /usr/share/barbacane-serveur/roles.sh
for s in networking NetworkManager wpa_supplicant ssh systemd-resolved; do
    systemctl mask "$s.service" 2>/dev/null || true
done
rm -f /etc/network/interfaces.d/* 2>/dev/null || true
mkdir -p /etc/systemd/network
ecrire_reseau() { # fichier interface adresse rôle
    cat > "$1" <<FIN
# Barbacane : interface « $4 ». Adresse fixe, AUCUNE passerelle (pas de route par défaut, D1).
[Match]
Name=$2

[Network]
Address=$3
DHCP=no
LinkLocalAddressing=no
IPv6AcceptRA=no
LLMNR=no
MulticastDNS=no
FIN
}
ecrire_reseau /etc/systemd/network/10-bornes.network "$IF_BORNES" "$IP_BORNES" bornes
ecrire_reseau /etc/systemd/network/20-admin.network "$IF_ADMIN" "$IP_ADMIN" administration
systemctl enable systemd-networkd.service
# Ports de la passerelle (service mTLS et enrôlement) tirés au hasard à l'installation (D4) :
# 20000–60000, hors ports connus, distincts. Figés à la construction si les ISO des bornes sont
# embarquées (ils sont alors inscrits dans l'ISO générique, contrôlé par build-iso-serveur.sh).
# Port de l'interface web DANS son conteneur : le port d'administration s'il est ≥ 1024, sinon
# 8443. Sur l'hôte, pasta (sous barbacane-svc, sans root) écoute IP_ADMIN:PORT_ADMIN ; pour un port
# < 1024, net.ipv4.ip_unprivileged_port_start est abaissé à CE port seulement (PORT_ADMIN–1023
# deviennent ouvrables sans privilège ; aucun autre service, et le pare-feu n'accepte que
# PORT_ADMIN sur l'interface d'administration). Une redirection nftables vers un port haut a été
# essayée : pasta ne relaie pas les connexions redirigées (banc QEMU du 21/11/2026).
if [ "$PORT_ADMIN" -ge 1024 ]; then PORT_WEB=$PORT_ADMIN; else PORT_WEB=8443; fi
if [ "$PORT_ADMIN" -lt 1024 ]; then
    printf '# Barbacane : interface web (pasta sans root) sur le port d%sadministration %s\nnet.ipv4.ip_unprivileged_port_start = %s\n' "'" "$PORT_ADMIN" "$PORT_ADMIN" \
        > /etc/sysctl.d/91-barbacane-port-admin.conf
fi
tirer_port() { # PORTS_À_ÉVITER…
    local p e
    while :; do
        p=$(shuf -i 20000-60000 -n 1)
        for e in "$@"; do [ "$p" != "$e" ] || continue 2; done
        ! grep -qE "[[:space:]]$p/(tcp|udp)" /etc/services && break
    done
    echo "$p"
}
[ -n "${PORT:-}" ] || PORT=$(tirer_port "${PORT_ENROLEMENT:-}" "$PORT_WEB")
[ -n "${PORT_ENROLEMENT:-}" ] || PORT_ENROLEMENT=$(tirer_port "$PORT" "$PORT_WEB")
[ "$PORT" != "$PORT_ENROLEMENT" ] || { echo "ÉCHEC : ports service et enrôlement identiques" >&2; exit 1; }
if [ "$PORT" = "$PORT_WEB" ] || [ "$PORT_ENROLEMENT" = "$PORT_WEB" ]; then
    echo "ÉCHEC : port de la passerelle égal au port interne de l'interface web ($PORT_WEB)" >&2; exit 1
fi
echo "$PORT_WEB" > "$C/port-web"
echo "$PORT" > "$C/port-passerelle"
echo "$PORT_ENROLEMENT" > "$C/port-enrolement"
ip_bornes=${IP_BORNES%/*}
ip_admin=${IP_ADMIN%/*}
# Modèles rendus par les mêmes fonctions à l'installation et à chaque mise à jour (maj-services.sh).
# shellcheck source=/dev/null
. /usr/share/barbacane-serveur/rendu.sh
ecrire_pare_feu
# Contrôle de syntaxe : impossible dans l'installateur si nf_tables n'y est pas chargé (Netlink) ;
# toute autre erreur arrête l'installation. Le banc QEMU vérifie les règles réellement chargées.
if ! sortie=$(nft -c -f /etc/nftables.conf 2>&1); then
    grep -q 'Netlink' <<<"$sortie" || { echo "$sortie" >&2; exit 1; }
    echo "nftables : contrôle reporté au démarrage (nf_tables absent de l'installateur)"
fi
systemctl enable nftables.service

# ------------------------------------------------------------------ 3. heure de référence (§3.11)
etape "heure (chrony, sans source Internet)"
if [ -n "${SOURCE_HEURE:-}" ]; then
    src_heure="server $SOURCE_HEURE iburst"
else
    src_heure="# aucune source : horloge locale (à régler à la mise en service, docs/suite/serveur-iso.md §6)"
fi
sed "s|@SOURCE_HEURE@|$src_heure|" /usr/share/barbacane-serveur/chrony.conf.modele > /etc/chrony/chrony.conf
rm -f /etc/chrony/sources.d/* /etc/chrony/conf.d/* 2>/dev/null || true
systemctl mask systemd-timesyncd.service 2>/dev/null || true
systemctl enable chrony.service
# Le stunnel du paquet Debian ne sert pas : seul barbacane-installation-https.service l'utilise (v2.16.0).
systemctl mask stunnel4.service stunnel.target 2>/dev/null || true

# ------------------------------------------------------------------ 4. journaux, audit, durcissement
etape "journaux, audit, durcissement"
mkdir -p /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal 2>/dev/null || true
systemctl enable auditd.service
systemctl mask apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
systemctl disable e2scrub_all.timer 2>/dev/null || true
# Paramètres du noyau (guide ANSSI) : appliqués au démarrage (GRUB).
mkdir -p /etc/default/grub.d
# shellcheck disable=SC2016 # « $GRUB_CMDLINE_LINUX » est développé par GRUB, pas ici
echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX @CMDLINE@"' \
    | sed "s|@CMDLINE@|$(cat /usr/share/barbacane-serveur/cmdline-anssi)|" > /etc/default/grub.d/90-barbacane-serveur.cfg
chmod 700 /root
sed -i 's/^UMASK.*/UMASK\t\t027/' /etc/login.defs
passwd -l root >/dev/null

# Compte d'administration système (console seulement, pas d'accès réseau : aucun serveur SSH).
# Mot de passe initial fourni à la construction, à changer à la première connexion.
if ! id "$COMPTE_ADMIN" >/dev/null 2>&1; then
    useradd -m -s /bin/bash -G sudo,systemd-journal,adm -c "Administrateur système Barbacane" "$COMPTE_ADMIN"
fi
usermod -p "$HACHE_ADMIN" "$COMPTE_ADMIN"
chage -d 0 "$COMPTE_ADMIN"
echo 'Defaults logfile=/var/log/sudo.log, use_pty, timestamp_timeout=5' > /etc/sudoers.d/90-barbacane
chmod 440 /etc/sudoers.d/90-barbacane
visudo -cq
verrouillage_comptes

# GRUB verrouillé (même mesure que la borne v1, systeme/iso/configurer.sh) : l'entrée par défaut
# démarre seule, l'édition de la ligne du noyau exige un mot de passe que personne ne connaît.
if [ ! -f /etc/grub.d/01_barbacane ]; then
    mdp=$(head -c 32 /dev/urandom | base64)
    hache=$(printf '%s\n%s\n' "$mdp" "$mdp" | grub-mkpasswd-pbkdf2 | awk '/grub\.pbkdf2/ { print $NF }')
    unset mdp
    [ -n "$hache" ] || { echo "ÉCHEC : hachage du mot de passe GRUB" >&2; exit 1; }
    printf '#!/bin/sh\ncat <<FIN\nset superusers="barbacane"\npassword_pbkdf2 barbacane %s\nFIN\n' "$hache" \
        > /etc/grub.d/01_barbacane
    chmod 700 /etc/grub.d/01_barbacane
    if [ ! -e /etc/grub.d/10_linux.debian ]; then
        dpkg-divert --quiet --local --rename --divert /etc/grub.d/10_linux.debian --add /etc/grub.d/10_linux
        chmod -x /etc/grub.d/10_linux.debian
    fi
    printf '#!/bin/sh\n# Barbacane : entrées Debian « --unrestricted » (démarrage sans mot de passe, édition protégée)\n/bin/sh /etc/grub.d/10_linux.debian "$@" | sed "s/^\\([[:space:]]*\\)menuentry /\\1menuentry --unrestricted /"\n' \
        > /etc/grub.d/10_linux
    chmod 755 /etc/grub.d/10_linux
fi
update-grub

# ------------------------------------------------------------------ 5. services : Podman sans root (D11)
etape "services (Podman sans root)"
grep -q "^$SVC:" /etc/subuid || usermod --add-subuids 200000-265535 --add-subgids 200000-265535 "$SVC"
chmod 750 "$DONNEES/svc"
# Session utilisateur systemd permanente (les conteneurs démarrent sans connexion).
mkdir -p /var/lib/systemd/linger
touch "/var/lib/systemd/linger/$SVC"
H="$DONNEES/svc"
B="$DONNEES/bornes"
install -d -o "$SVC" -g "$SVC" -m 700 "$H/.config" "$H/.config/containers" "$H/.config/containers/systemd" \
    "$H/.config/systemd" "$H/.config/systemd/user" "$H/pki" "$H/web" "$H/tmp-web"
creer_compte_bornes "$B"
droits_registre "$H/etat"
# ISO des bornes (lecture seule, montées dans barbacane-web) : dossier présent même vide.
install -d -m 755 "$DONNEES/iso-bornes"
ecrire_unites "$H" "$VERSION" "$B"
chown -R "$BORNES:$SVC" "$B/.config"
# Racine en lecture seule et sans réseau sortant : storage.conf par défaut (overlay natif).

# ------------------------------------------------------------------ 5 bis. clés dans le TPM (v2.4.0)
# Service des clés (docs/suite/cles-tpm.md) : compte dédié (groupe tss pour /dev/tpmrm0), magasin
# /var/lib/barbacane-cles (blocs du TPM seulement), sockets dans /run/barbacane-cles. Aucune clé
# privée en fichier sur le serveur installé.
etape "clés du serveur dans le TPM (mode $MODE)"
getent group tss >/dev/null || groupadd --system tss
if ! id barbacane-cles >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /var/lib/barbacane-cles --shell /usr/sbin/nologin \
        -G tss -c "Service des clés Barbacane (TPM)" barbacane-cles
fi
K=/etc/barbacane-cles
install -d -m 755 "$K"
cat > "$K/cles.conf" <<FIN
# Écrit par configurer-serveur.sh (v2.4.0). Aucun secret ici.
mode = $MODE
moteur = tpm
tcti = device:/dev/tpmrm0
magasin = /var/lib/barbacane-cles/magasin
etat = /var/lib/barbacane-cles/etat
travail = /run/barbacane-cles/travail
sockets = /run/barbacane-cles
uid_services = $(id -u "$SVC")
uid_passerelle = $(id -u "$BORNES")
uid_racine = 0
ca_bornes = $K/ca-bornes.pem
ca_administrateurs = $K/ca-administrateurs.pem
racine = $K/racine.pem
FIN
chmod 644 "$K/cles.conf"
install -d -o barbacane-cles -g barbacane-cles -m 700 /var/lib/barbacane-cles
# Pendant l'installation, le service ne tourne pas : outil lancé directement, dossier de travail
# en mémoire (tmpfs de fin-installation-serveur.sh).
sed "s|^travail = .*|travail = /mnt/barbacane-temp/tpm|" "$K/cles.conf" > /mnt/barbacane-temp/cles.conf
CL=(env TMPDIR=/mnt/barbacane-temp /usr/local/sbin/barbacane-cles)
if [ -d "$C/pki-test" ]; then
    # ISO de TEST : clés de la PKI de TEST reprises dans le TPM (tpm2_import) puis EFFACÉES.
    "${CL[@]}" importer /mnt/barbacane-temp/cles.conf serveur "$C/pki-test/cle.pem"
    "${CL[@]}" importer /mnt/barbacane-temp/cles.conf ca-bornes "$C/pki-test/cle-ca-bornes.pem"
    [ ! -f "$C/web-test/cle-ca-administrateurs.pem" ] \
        || "${CL[@]}" importer /mnt/barbacane-temp/cles.conf ca-administrateurs "$C/web-test/cle-ca-administrateurs.pem"
fi
"${CL[@]}" initialiser /mnt/barbacane-temp/cles.conf
"${CL[@]}" etat /mnt/barbacane-temp/cles.conf
# PKI : en production, déposée après la cérémonie (barbacane-pki deposer, politique-certification.md
# §8) ; une ISO de TEST embarque la PKI de test (serveur/pki/racine-test.sh), mode « test ».
# shellcheck source=/dev/null
. /usr/share/barbacane-serveur/passerelle-conf.sh
ecrire_conf_passerelle "$H/pki/passerelle.conf" "$PORT" "$PORT_ENROLEMENT" /pki /etat /cles/socket "$MODE"
if [ -d "$C/pki-test" ]; then
    install -m 644 "$C"/pki-test/ca-bornes.pem "$C"/pki-test/racine.pem "$K/"
    install -o "$SVC" -g "$SVC" -m 444 "$C"/pki-test/chaine.pem "$C"/pki-test/ca-bornes.pem "$C"/pki-test/racine.pem "$H/pki/"
    install -o "$SVC" -g "$SVC" -m 660 "$C"/pki-test/crl-bornes.pem "$H/etat/registre/parc/"
    "${CL[@]}" reprendre-crl /mnt/barbacane-temp/cles.conf bornes "$C/pki-test/crl-bornes.pem"
    rm -rf "$C/pki-test"
else
    # Demandes de certificat pour la cérémonie (clés nées dans le TPM) : à copier sur une clé USB.
    install -d -m 755 "$C/demandes"
    "${CL[@]}" demande /mnt/barbacane-temp/cles.conf serveur "serveur $(hostname)" passerelle.barbacane.invalid \
        "$ip_bornes" "$ip_admin" > "$C/demandes/serveur.csr"
    "${CL[@]}" demande /mnt/barbacane-temp/cles.conf ca-bornes "CA bornes $(hostname)" > "$C/demandes/ca-bornes.csr"
    "${CL[@]}" demande /mnt/barbacane-temp/cles.conf ca-administrateurs "CA administrateurs $(hostname)" \
        > "$C/demandes/ca-administrateurs.csr"
fi
droits_pki "$H/pki"
# Vue hôte des mêmes fichiers pour l'outil barbacane-registre (sous barbacane-svc, hors conteneur) :
# socket « console » du service des clés (validation des enrôlements, révocations).
ecrire_conf_passerelle "$H/registre.conf" "$PORT" "$PORT_ENROLEMENT" "$H/pki" "$H/etat" /run/barbacane-cles/console/socket "$MODE"
chown "$SVC:$SVC" "$H/registre.conf"
chmod 400 "$H/registre.conf"
# Clé de mise à jour des bornes (minisign, PUBLIQUE) : sans elle, tout dépôt de paquet est refusé
# (serveur-maj-audit.md §2.1). Fournie à la construction (--cle-maj-bornes) ou déposée ensuite.
if [ -f "$C/cle-maj-bornes.pub" ]; then
    install -o "$SVC" -g "$SVC" -m 440 "$C/cle-maj-bornes.pub" "$H/etat/registre/maj/cle-bornes.pub"
fi

# Clé des mises à jour du SERVEUR (v2.7.0, docs/suite/maj-serveur.md), distincte de celle des bornes :
# fournie à la construction (--cle-maj-serveur) ou posée ensuite (barbacane-maj-serveur cle).
[ ! -f "$C/cle-maj-serveur.pub" ] || chmod 644 "$C/cle-maj-serveur.pub"
systemctl enable barbacane-maj-serveur-reprise.service

# Interface web (barbacane-web, serveur-web.md) : web.conf toujours écrit. Clé d'audit P-384 dans
# le TPM (v2.4.0) : signée par le service des clés pour root seul ; la passerelle et l'interface
# n'en ont que la clé PUBLIQUE (serveur-maj-audit.md §1, séparation des rôles).
# shellcheck source=/dev/null
. /usr/share/barbacane-serveur/web-conf.sh
ecrire_conf_web "$H/web/web.conf" "$PORT_WEB" "$MODE"
install -d -m 700 "$C/audit"
"${CL[@]}" publique /mnt/barbacane-temp/cles.conf audit > "$C/audit/cle-audit.pub"
chmod 644 "$C/audit/cle-audit.pub"
install -o "$SVC" -g "$SVC" -m 444 "$C/audit/cle-audit.pub" "$H/web/cle-audit.pub"
# CA des administrateurs : certificat déposé par la cérémonie en production (barbacane-pki) ; une
# ISO de TEST embarque celle de racine-test.sh (clé reprise dans le TPM ci-dessus) et le compte
# initial lié au certificat admin-01 (build-iso-serveur.sh --pki-test).
if [ -d "$C/web-test" ]; then
    install -m 644 "$C/web-test/ca-administrateurs.pem" "$K/"
    install -o "$SVC" -g "$SVC" -m 444 "$C/web-test/ca-administrateurs.pem" "$C/web-test/crl-administrateurs.pem" "$H/web/"
    install -o "$SVC" -g "$SVC" -m 600 "$C/web-test/comptes" "$H/web/comptes"
    "${CL[@]}" reprendre-crl /mnt/barbacane-temp/cles.conf administrateurs "$C/web-test/crl-administrateurs.pem"
    rm -rf "$C/web-test"
fi
chown -R barbacane-cles:barbacane-cles /var/lib/barbacane-cles
chmod 700 /var/lib/barbacane-cles
chown "$SVC:$SVC" "$H/web/web.conf"
chmod 400 "$H/web/web.conf"
chown -R "$SVC:$SVC" "$H/.config"
systemctl enable barbacane-cles.service barbacane-serveur-etat.service
# v2.3.0 : conservation quotidienne (purge des passages, rotation et purge du journal d'audit
# en segments scellés) et export Syslog (inactif tant qu'aucun réglage n'est validé).
systemctl enable barbacane-conservation.timer barbacane-integrite.timer barbacane-syslog.service \
    barbacane-syslog-pare-feu.service barbacane-syslog-pare-feu.path \
    barbacane-annuaire-pare-feu.service barbacane-annuaire-pare-feu.path barbacane-annuaire.timer \
    barbacane-sante.timer
# v2.10.0 : page Serveur de la Console (plan de sauvegarde, sauvegarde demandée, mise à jour du
# serveur). La minuterie des sauvegardes n'est activée que par un plan.
systemctl enable barbacane-sauvegarde-plan.path barbacane-sauvegarde-demande.path barbacane-maj-depot.path \
    barbacane-maj-console.path barbacane-etat-console.timer
# v2.15.0 : adresses des bornes ; sans effet tant que la Console ne les confie pas à ce serveur.
systemctl enable barbacane-reseau.service barbacane-reseau.path
# v2.16.0 : installation par le réseau, désactivée tant que la Console ne l'active pas.
systemctl enable barbacane-installation.service barbacane-installation.path
# Clé de signature des sauvegardes (propre à ce serveur) : dans le TPM (v2.4.0) ; sa clé PUBLIQUE est
# à consigner hors du serveur. Le certificat de la clé de sauvegarde (destinataire.pem) est déposé
# par l'administrateur, la clé privée restant hors du serveur.
install -d -m 700 "$C/sauvegarde"
"${CL[@]}" publique /mnt/barbacane-temp/cles.conf sauvegarde > "$C/sauvegarde/signature.pub"
chmod 644 "$C/sauvegarde/signature.pub"
# Dernier contrôle : aucune clé privée en fichier sur le système installé (hors magasin du TPM).
if grep -rlE -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' /etc /var/lib/barbacane-serveur /var/lib/barbacane-cles /root 2>/dev/null; then
    echo "ÉCHEC : clé privée en fichier sur le serveur installé (v2.4.0 : toutes dans le TPM)" >&2
    exit 1
fi
# Empreinte du mot de passe initial : inutile après création du compte.
sed -i '/^HACHE_ADMIN=/d' "$C/serveur.conf"

etape "configuration terminée (passerelle : service $PORT, enrôlement $PORT_ENROLEMENT ; interface web : $ip_admin:$PORT_ADMIN, conteneur $PORT_WEB)"
