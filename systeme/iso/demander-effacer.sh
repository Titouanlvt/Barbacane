#!/bin/sh
# Installateur Debian : pose la question d'effacer.templates et rend la réponse (choisir-disque.sh, v2.16.0).
#   demander-effacer.sh DISQUE
set -e
# shellcheck source=/dev/null
. /usr/share/debconf/confmodule
db_x_loadtemplatefile /cdrom/barbacane/effacer.templates barbacane
db_settitle barbacane/titre
db_set barbacane/effacer ''
db_fset barbacane/effacer seen false
db_subst barbacane/effacer CIBLE "$1"
db_input critical barbacane/effacer || true
db_go || true
db_get barbacane/effacer
echo "$RET"
