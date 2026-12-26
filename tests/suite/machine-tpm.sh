#!/bin/bash
# Reconnaissance d'une machine réinstallée (v2.15.0) avec de VRAIS TPM 2.0 logiciels (swtpm) :
#   - le vrai script root barbacane-machine donne la même clé après redémarrage et effacement du TPM
#     (TPM2_Clear), une autre sur une autre puce ; demandes piégées refusées ;
#   - les essais de l'agent contre une vraie passerelle, signés par ces TPM.
# Prérequis : swtpm, tpm2-tools, openssl, python3, cargo.
#   tests/suite/machine-tpm.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
for o in swtpm tpm2_createprimary openssl; do
    command -v "$o" >/dev/null || { echo "prérequis absent : $o" >&2; exit 2; }
done
W=$(mktemp -d "${TMPDIR:-/tmp}/machine-tpm-XXXXXX")
arreter() { local f=$W/tpm$1/pid; if [ -f "$f" ]; then kill "$(cat "$f")" 2>/dev/null || true; sleep 0.5; fi; }
trap 'arreter 1; arreter 2; rm -rf "$W"' EXIT
P1=$((20000 + RANDOM % 10000)) P2=$((40000 + RANDOM % 10000))
demarrer() { # NUMÉRO PORT
    mkdir -p "$W/tpm$1"
    swtpm socket --tpmstate "dir=$W/tpm$1" --tpm2 --server "type=tcp,port=$2" --ctrl "type=tcp,port=$(($2 + 1))" \
        --flags not-need-init,startup-clear --daemon --pid "file=$W/tpm$1/pid"
    sleep 0.5
}
ko=0
verifier() { if [ "$2" = "$3" ]; then echo "OK    $1"; else echo "ÉCHEC $1 : « $2 » au lieu de « $3 »"; ko=1; fi; }
E1=$(printf 'borne 1' | sha256sum | cut -d' ' -f1)
S=$W/sortie; mkdir "$S"
signer() { # PORT ; demande dans $W/demande ; renvoie la clé
    rm -f "$S/machine.json"
    BARBACANE_DEMANDE=$W/demande BARBACANE_SORTIE=$S BARBACANE_TCTI=swtpm:port=$1 systeme/machine/barbacane-machine 2>> "$W/journal" || return 1
    [ -f "$S/machine.json" ] && sed 's/.*"cle":"\([0-9a-f]*\)".*/\1/' "$S/machine.json"
}
demarrer 1 "$P1"; demarrer 2 "$P2"

printf %s "$E1" > "$W/demande"; c1=$(signer "$P1")
verifier "clé P-256 de 91 octets" "${#c1}" 182
octets() { python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))'; }
octets <<< "$c1" > "$W/cle.der"
sed 's/.*"signature":"\([0-9a-f]*\)".*/\1/' "$S/machine.json" | octets > "$W/sig"
printf 'barbacane-machine-v1 %s' "$E1" > "$W/enonce"
verifier "signature vérifiée par openssl" "$(openssl dgst -sha256 -verify "$W/cle.der" -keyform DER -signature "$W/sig" "$W/enonce")" "Verified OK"
verifier "demande retirée" "$([ -e "$W/demande" ] && echo oui || echo non)" non
arreter 1; demarrer 1 "$P1"
printf %s "$E1" > "$W/demande"; verifier "même clé après redémarrage" "$(signer "$P1")" "$c1"
TPM2TOOLS_TCTI=swtpm:port=$P1 tpm2_clear -c p
printf %s "$E1" > "$W/demande"; verifier "même clé après effacement du TPM" "$(signer "$P1")" "$c1"
printf %s "$E1" > "$W/demande"; c2=$(signer "$P2")
verifier "autre puce, autre clé" "$([ -n "$c2" ] && [ "$c2" != "$c1" ] && echo oui)" oui
for d in "" "${E1}0" "${E1^^}" "\$(id)" "${E1:0:63}"; do
    printf %s "$d" > "$W/demande"; verifier "demande mal formée refusée (${#d} caractères)" "$(signer "$P1" || echo refus)" refus
done
printf %s "$E1" > "$W/cible"; ln -s "$W/cible" "$W/demande"
verifier "lien symbolique ignoré" "$(signer "$P1" || echo rien)" rien
printf %s "$E1" > "$W/demande"; verifier "TPM absent : échec sans réponse" "$(signer 1 || echo refus)" refus

BARBACANE_ESSAI_TCTI="swtpm:port=$P1 swtpm:port=$P2" cargo test -q -p barbacane-agent --test passerelle machine -- --test-threads=1 || ko=1
exit $ko
