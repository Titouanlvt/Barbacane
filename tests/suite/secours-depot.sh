#!/bin/bash
# Dépôt de la clé de secours (v2.15.0), compte « nobody » à la place de l'agent. root, sans borne :
#   1. un lien posé par l'agent dans son dossier ne fait rien écrire ailleurs (vraie fonction du script) ;
#   2. la clé gardée par le serveur ouvre TOUJOURS le disque : vrai script, vrai volume LUKS2 (fichier), échecs et
#      coupures compris. Une phrase remplace le TPM.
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
[ "$(stat -c %U:%a "$W/agent/secours.json")" = nobody:600 ]
essai "lien temporaire" "ln -s $W/a-root $W/agent/secours.json.tmp"
essai "lien à l'arrivée" "ln -s $W/a-root $W/agent/secours.json"
# Course gagnée par l'agent : le lien est posé APRÈS le « rm », juste avant l'écriture.
sed -i "s#&& cat >#\&\& ln -s $W/a-root \"\$1.tmp\" \&\& cat >#" "$W/f.sh"; grep -q 'ln -s' "$W/f.sh"
essai "lien posé pendant l'écriture" ":"

# 2. Vrai script sur un vrai volume.
rm -rf "$W/agent"; install -d -o nobody -g nogroup "$W/agent"; mkdir "$W/bin"
A=$W/agent; V=$W/volume; N=$W/root/emplacement
truncate -s 40M "$V"; printf phrase-essai > "$W/phrase"
cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 "$V" "$W/phrase"
cat > "$W/bin/systemd-cryptenroll" <<FIN
#!/bin/bash
a=(); for x in "\$@"; do [ "\$x" = --unlock-tpm2-device=auto ] && { [ ! -e "$W/tpm-refuse" ] || exit 1; x=--unlock-key-file=$W/phrase; }; a+=("\$x"); done
exec /usr/bin/systemd-cryptenroll "\${a[@]}"
FIN
cat > "$W/bin/barbacane-agent" <<FIN
#!/bin/bash
case \$1 in
    verifier-cle-secours) [ ! -e "$W/attestation-fausse" ] && echo 00 ;;
    sceller-secours) [ ! -e "$W/scellement-refuse" ] && cat ;;
esac
FIN
chmod 755 "$W/bin/"*
sed -e "s#^export PATH=#export PATH=$W/bin:#" -e "s#^E=.*#E=$A#" -e "s#^N=.*#N=$N#" -e "s#^dev=.*#dev=$V#" \
    -e 's/=barbacane-agent --regid=barbacane-agent/=nobody --regid=nogroup/' -e 's/^journal() {.*/journal() { echo "$*" >\&2; }/' \
    systeme/secours/barbacane-secours > "$W/secours"
echec() { echo "ÉCHEC : $1"; exit 1; }
passer() { bash "$W/secours" 2>"$W/dit" || true; [ ! -e "$A/secours-demande.json" ] || echec "demande laissée en place"; }
creer() { touch "$A/secours-demande.json"; passer; }
confirmer() { sha256sum < "$1" | cut -c1-64 | tr -d '\n' > "$A/secours-confirme"; }
recevoir() { cp "$A/secours.json" "$W/serveur"; confirmer "$W/serveur"; passer; [ ! -e "$A/secours-confirme" ] || echec "confirmation laissée"; }
nombre() { systemd-cryptenroll "$V" | grep -c recovery || true; }
ouvre() { tr -d '\n' < "$1" | cryptsetup open --test-passphrase --key-file - "$V" 2>/dev/null; }
verifier() { # NOMBRE DE CLÉS, essai
    ouvre "$W/serveur" || echec "$2 : la clé du serveur n'ouvre plus le disque"
    [ "$(nombre)" = "$1" ] || echec "$2 : $(nombre) clés de secours, $1 attendues"
    echo "OK : $2"
}
creer; recevoir; verifier 1 "première clé"
cp "$W/serveur" "$W/vue"; rm "$A/secours.json"
creer; verifier 2 "nouvelle clé créée, pas encore reçue : celle du serveur ouvre toujours"
recevoir; verifier 1 "nouvelle clé reçue"
! ouvre "$W/vue" || echec "l'ancienne clé ouvre encore"
touch "$W/scellement-refuse"; rm "$A/secours.json"; creer; rm "$W/scellement-refuse"
verifier 1 "scellement échoué : rien de changé"
touch "$A/secours-demande.json"; chown root "$A"; passer; chown nobody "$A"
verifier 1 "remise à l'agent impossible : rien de changé"
touch "$W/tpm-refuse"; creer; rm "$W/tpm-refuse"; verifier 1 "TPM qui n'ouvre pas : rien de changé"
touch "$W/attestation-fausse"; creer; rm "$W/attestation-fausse"; verifier 1 "attestation fausse : rien de changé"
# Coupure entre la création et la remise : clé orpheline, effacée après la suivante.
systemd-cryptenroll --unlock-key-file="$W/phrase" --recovery-key "$V" >/dev/null 2>&1
verifier 2 "coupure pendant la création"
creer; verifier 3 "reprise après la coupure"; recevoir; verifier 1 "reprise reçue, clé orpheline effacée"
confirmer "$W/serveur"; passer; verifier 1 "confirmation répétée : sans effet"
echo "31 $(sha256sum < "$W/serveur" | cut -c1-64)" > "$N"; confirmer "$W/serveur"; passer; verifier 1 "emplacement noté absent du disque : rien d'effacé"
ln -s "$W/a-root" "$A/secours-demande.json"; passer; verifier 1 "demande qui est un lien : retirée"
[ "$(cat "$W/a-root")" = intact ] || echec "fichier de root touché"
# Le serveur accuse une clé pendant que la suivante se crée : la suivante n'efface pas la sienne.
rm "$A/secours.json"; creer; cp "$A/secours.json" "$W/serveur"; creer; confirmer "$W/serveur"; passer
verifier 3 "accusé d'un dépôt déjà remplacé : rien d'effacé"; recevoir; verifier 1 "puis dernier dépôt reçu"
# Borne 2.14.0 : ancienne clé effacée, dépôt perdu. Le paquet retire le dépôt, l'agent en demande un neuf.
systemd-cryptenroll --unlock-key-file="$W/phrase" --recovery-key --wipe-slot=recovery "$V" >/dev/null 2>&1
! ouvre "$W/serveur" || echec "clé périmée attendue"
rm "$A/secours.json"; creer; recevoir; verifier 1 "borne 2.14.0 à la clé périmée, après la mise à jour"

# 3. Arrêt brutal (kill -9 de tout le groupe) avant CHAQUE commande du script, création puis effacement : la clé du
# serveur ouvre toujours, et la reprise finit avec une seule clé.
sed 's/^set -euo pipefail$/&\nset -T; P=0; trap '"'P=\$((P+1)); [ \$P != \$COUPURE ] || kill -9 0'"' DEBUG/' "$W/secours" > "$W/coupe"
grep -q 'kill -9 0' "$W/coupe"
# État de départ : une clé, connue du serveur.
cp "$V" "$W/v0"; cp "$W/serveur" "$W/s0"
for phase in creation effacement; do
    if [ "$phase" = effacement ]; then
        cp "$W/v0" "$V"; rm -f "$A/secours.json"; creer; cp "$A/secours.json" "$W/serveur"
        cp "$V" "$W/v0"; cp "$W/serveur" "$W/s0"; cp "$N" "$W/n0"; cp -p "$A/secours.json" "$W/d0"
    fi
    k=1
    while :; do
        cp "$W/v0" "$V"; cp "$W/s0" "$W/serveur"; rm -f "$A"/secours* "$N"
        if [ "$phase" = creation ]; then touch "$A/secours-demande.json"
        else cp "$W/n0" "$N"; cp -p "$W/d0" "$A/secours.json"; confirmer "$W/serveur"; fi
        r=0; { COUPURE=$k setsid -w bash "$W/coupe" >/dev/null; } 2>/dev/null || r=$?
        ouvre "$W/serveur" || echec "$phase, coupure $k : la clé du serveur n'ouvre plus"
        # Remise complète : le serveur la reçoit ; elle ouvre aussi.
        if [ -s "$A/secours.json" ]; then ouvre "$A/secours.json" || echec "$phase, coupure $k : dépôt remis qui n'ouvre pas"; fi
        [ "$r" != 0 ] || break
        # Redémarrage : une demande restée en place est reprise ; sinon l'agent représente son dépôt ou redemande.
        [ ! -e "$A/secours-demande.json" ] || passer
        [ -s "$A/secours.json" ] || creer
        recevoir; ouvre "$W/serveur" || echec "$phase, coupure $k : reprise"
        # Coupure après la création mais avant la note : la clé orpheline part à la création suivante.
        [ "$(nombre)" = 1 ] || echec "$phase, coupure $k : $(nombre) clés après la reprise"
        k=$((k + 1))
    done
    [ "$k" -gt 10 ] || echec "$phase : $k coupures seulement"
    echo "OK : $phase, arrêt brutal avant chacune des $((k - 1)) commandes"
done
echo "Dépôt de la clé de secours : OK"
