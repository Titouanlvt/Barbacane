#!/bin/bash
# Dépôt de la clé de secours (v2.15.0) : un lien posé par l'agent dans son dossier ne fait rien écrire ailleurs.
# Vraie fonction du script, compte « nobody » à la place de l'agent. root, sans borne.
set -euo pipefail
cd "$(dirname "$0")/../.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
chmod 755 "$W"; install -d -o nobody -g nogroup "$W/agent"; echo intact > "$W/a-root"; chmod 600 "$W/a-root"
{ echo 'set -euo pipefail'; echo "E=$W/agent; D=\$E/demande; S=\$E/secours.json"
  sed -n '/^deposer() {/,/^}/p' systeme/secours/barbacane-secours \
      | sed 's/=barbacane-agent --regid=barbacane-agent/=nobody --regid=nogroup/'
  echo "deposer '{\"n\":\"essai\"}'"; } > "$W/f.sh"
grep -q 'reuid=nobody' "$W/f.sh"
essai() { # $1 : nom, $2 : ce que l'agent a posé
    rm -rf "$W/agent/secours.json"*; touch "$W/agent/demande"
    eval "$2"
    bash "$W/f.sh" 2>/dev/null || true
    if [ "$(cat "$W/a-root") $(stat -c %U:%a "$W/a-root")" != "intact root:600" ]; then echo "ÉCHEC : $1"; exit 1; fi
    echo "OK : $1"
}
essai normal ":"
[ "$(cat "$W/agent/secours.json")" = '{"n":"essai"}' ]
[ "$(stat -c %U:%a "$W/agent/secours.json")" = nobody:600 ] && [ ! -e "$W/agent/demande" ]
essai "lien temporaire" "ln -s $W/a-root $W/agent/secours.json.tmp"
essai "lien à l'arrivée" "ln -s $W/a-root $W/agent/secours.json"
# Course gagnée par l'agent : le lien est posé APRÈS le « rm », juste avant l'écriture.
sed -i "s#&& cat >#\&\& ln -s $W/a-root \"\$1.tmp\" \&\& cat >#" "$W/f.sh"; grep -q 'ln -s' "$W/f.sh"
essai "lien posé pendant l'écriture" ":"
echo "Dépôt de la clé de secours : OK"
