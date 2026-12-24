# shellcheck shell=sh
# Serveur Barbacane (v2.10.0) : rappel à la connexion, tant que la mise en service n'est pas finie.
if [ -s /run/barbacane-a-faire ]; then
    printf '\n  Barbacane : %s étape(s) à terminer. Tapez :  sudo barbacane\n\n' "$(wc -l < /run/barbacane-a-faire)"
fi
