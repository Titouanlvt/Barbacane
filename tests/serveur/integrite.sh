#!/bin/bash
# Contrôle d'intégrité (AIDE) sur une fausse arborescence : référence, écart, réglage admis, acceptation.
#   sudo tests/serveur/integrite.sh      (paquet aide ; environ 5 secondes)
set -euo pipefail
cd "$(dirname "$0")/../.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
F=serveur/iso/fichiers/usr
# Même script et mêmes règles, déplacés sous $T.
sed -E "s#^(D|CONF)=(/var/lib/barbacane-serveur/integrite|/usr/share/barbacane-serveur/aide.conf)#\1=$T/\1#; s#'/etc/#'$T/etc/#" \
    "$F/local/sbin/barbacane-integrite" > "$T/integrite"
sed -E "s#file:/var/lib/barbacane-serveur/integrite#file:$T/D#; s#^(!?)/#\1$T/#" "$F/share/barbacane-serveur/aide.conf" > "$T/CONF"
mkdir -p "$T"/etc/barbacane-serveur "$T"/etc/sudoers.d "$T"/usr/bin "$T"/boot/{grub,efi} "$T"/var/spool/cron "$T"/root
echo a > "$T/usr/bin/outil"; echo a > "$T/etc/barbacane-serveur/serveur.conf"; echo a > "$T/etc/shadow"; echo a > "$T/etc/hosts"
v() { local r=0; bash "$T/integrite" "$@" > "$T/sortie" 2>&1 || r=$?; echo "$r"; }
attendre() { [ "$2" = "$3" ] || { echo "ÉCHEC : $1 : code $2, attendu $3" >&2; cat "$T/sortie" >&2; exit 1; }; echo "ok : $1"; }
ecarts() { cut -d' ' -f3 "$T/D/etat"; }
attendre "première référence" "$(v verifier)" 0
attendre "rien n'a changé" "$(v verifier)" 0
echo b > "$T/etc/shadow"
attendre "mot de passe changé : ignoré" "$(v verifier)" 0
echo a > "$T/boot/efi/NvVars"
attendre "variables UEFI d'une VM apparues : vu" "$(v verifier)" 3
attendre "variables UEFI admises" "$(v reference)" 0
echo bb > "$T/boot/efi/NvVars"
attendre "variables UEFI réécrites : ignoré" "$(v verifier)" 0
chmod 666 "$T/etc/shadow"
attendre "mots de passe ouverts à tous : vu" "$(v verifier)" 3
chmod 644 "$T/etc/shadow"
echo b > "$T/etc/barbacane-serveur/serveur.conf"
attendre "réglage changé : vu" "$(v verifier)" 3
echo b > "$T/usr/bin/outil"; echo 'x ALL=(ALL) NOPASSWD: ALL' > "$T/etc/sudoers.d/intrus"; rm "$T/etc/hosts"
attendre "réglage admis" "$(v reglages)" 0
attendre "programme, droit ajouté et fichier retiré toujours signalés" "$(v verifier)" 3
[ "$(ecarts)" = 3 ] || { echo "ÉCHEC : $(ecarts) écarts, attendu 3" >&2; cat "$T/sortie" >&2; exit 1; }
grep -q "etc/sudoers.d/intrus" "$T/sortie"
if grep -q "serveur.conf" "$T/sortie"; then echo "ÉCHEC : réglage admis encore signalé" >&2; exit 1; fi
attendre "nouvelle référence" "$(v reference)" 0
attendre "plus d'écart" "$(v verifier)" 0
[ "$(ecarts)" = 0 ]
echo "contrôle d'intégrité : OK"
