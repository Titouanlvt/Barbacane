#!/bin/bash
# Scénarios de mise à jour de bout en bout : barbacane-update-prepare produit un
# paquet, barbacane-admind (dry_run) l'applique via sa socket.
# Valide / signature invalide / version plus ancienne / paquet corrompu.
# Prérequis : minisign, zstd, python3, `cargo build -p barbacane-admind`.
set -euo pipefail
B="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"
trap 'kill "$PID" 2>/dev/null || true; rm -rf "$T"' EXIT
mkdir -p "$T"/{etat,import,clamav,yara,cles,src/clamav}

minisign -G -W -p "$T/cles/maj.pub" -s "$T/cles/maj.key" >/dev/null
minisign -G -W -p "$T/cles/autre.pub" -s "$T/cles/autre.key" >/dev/null
printf 'ClamAV-VDB:20 Oct 2026 08-00 +0000:27800:0:90:x:y:z:0' > "$T/src/clamav/daily.cld"

cat > "$T/admind.toml" <<EOF
socket = "$T/admin.sock"
socket_group = "$(id -gn)"
state_dir = "$T/etat"
analyzer_config = "$T/analyzer.toml"
analyzer_url = "http://127.0.0.1:9"
import_dir = "$T/import"
clamav_dir = "$T/clamav"
yara_dir = "$T/yara"
listes_dir = "$T/listes"
update_pubkey = "$T/cles/maj.pub"
journal_dir = "$T/journal"
journald_conf = "$T/journald.conf"
dry_run = true
EOF
echo 246813 | "$B/target/debug/barbacane-admind" -c "$T/admind.toml" --set-pin >/dev/null
"$B/target/debug/barbacane-admind" -c "$T/admind.toml" 2>"$T/admind.log" &
PID=$!
for _ in $(seq 50); do [ -S "$T/admin.sock" ] && break; sleep 0.1; done

req() { python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode()); print(s.makefile().readline().strip())' "$T/admin.sock" "$1"; }
TOK=$(req '{"op":"login","pin":"246813"}' | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["token"])')

prepare() { # version clé [options]
    rm -rf "$T/out"
    "$B/borne/update/barbacane-update-prepare" --cle "$T/cles/$2.key" --sortie "$T/out" --version "$1" \
        --clamav "$T/src/clamav" --yara "$B/tests/fixtures/yara" "${@:3}" >/dev/null
}
deposer() { rm -f "$T"/import/*; cp "$T"/out/* "$T/import/"; }
appliquer() { req "{\"op\":\"apply_update\",\"token\":\"$TOK\"}"; }
ok() { echo "OK : $1"; }
attendu() { # motif réponse
    echo "$2" | grep -q "$1" || { echo "ÉCHEC : attendu « $1 », obtenu : $2" >&2; exit 1; }
}

# Règles YARA Forge : filtre (licences, règles trop larges) et refus d'un paquet douteux.
python3 -I - "$T" <<'EOF'
import sys, zipfile
def source(licence, *regles):
    return f"/*\n * YARA Rule Set\n * LICENSE\n * {licence}\n */\n" + "".join(
        f'rule {nom}\n{{\n\tmeta:\n\t\t{meta}\n\tcondition:\n\t\tfalse\n}}\n' for nom, meta in regles)
m = 'score = 75'
corps = (source("MIT License", *((f"A_{i}", m) for i in range(3000)), ("A_Tool_X", m))
         + source("NO LICENSE SET", ("B_1", m), ("MALPEDIA_1", 'malpedia_license = "CC BY-SA 4.0"\n\t\tscore = 80'))
         + source("Redistribution and use in source and binary forms", ("DITEKSHEN_INDICATOR_1", m), ("DITEKSHEN_MALWARE_1", m))
         + source("Licence inconnue", ("C_1", m))
         + source("Apache License", ("D_70", "score = 70"), ("D_SANS_NOTE", 'author = "x"'),
                  ("CAPE_Themida_1", m), ("CAPE_X", f'{m}\n\t\tcape_options = "bp0=$a"')))
for nom, n, texte in ("bon", 3010, corps), ("tronque", 3010, corps[:-6000]), ("vide", 0, ""):
    with zipfile.ZipFile(f"{sys.argv[1]}/{nom}.zip", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("packages/core/yara-rules-core.yar", f"/*\n * Creation Date: 2026-12-20\n * Number of Rules: {n}\n */\n" + texte)
EOF
forge() { "$B/borne/update/barbacane-yara-forge" "$T/$1" --zip "$T/$1.zip"; }
attendu "3002 règles gardées sur 3010 (2 sans licence reconnue, 6 trop larges ou peu sûres)" "$(forge bon)"
for f in tronque vide; do
    if forge "$f" 2>/dev/null || [ -e "$T/$f" ]; then echo "ÉCHEC : paquet YARA Forge $f accepté" >&2; exit 1; fi
done
if grep -E '^rule (B_1|C_1|A_Tool_X|DITEKSHEN_INDICATOR_1|D_70|D_SANS_NOTE|CAPE_Themida_1|CAPE_X)$' "$T/bon/yara-forge-core.yar"; then echo "ÉCHEC : règle gardée à tort" >&2; exit 1; fi
ok "règles YARA Forge filtrées, paquet abîmé refusé"

prepare 100 maj --yara "$T/bon"; deposer; R=$(appliquer); attendu '"version":100' "$R"; ok "paquet valide appliqué"
if [ ! -f "$T/clamav/daily.cld" ] || [ ! -f "$T/yara/test.yar" ] || [ ! -f "$T/yara/yara-forge-core.yar" ]; then echo "ÉCHEC : fichiers non installés" >&2; exit 1; fi
prepare 99 maj; deposer; attendu "retour arrière" "$(appliquer)"; ok "version plus ancienne refusée"
prepare 101 autre; deposer; attendu "signature invalide" "$(appliquer)"; ok "signature d'une autre clé refusée"
prepare 102 maj; deposer
python3 -I -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[len(b)//2]^=1; open(p,"wb").write(b)' "$T"/import/*.bcu
attendu "signature invalide" "$(appliquer)"; ok "paquet corrompu refusé"
prepare 103 maj; deposer; rm "$T"/import/*.minisig; attendu "signature" "$(appliquer)"; ok "signature absente refusée"
attendu '"update_version":100' "$(req '{"op":"status"}')"; ok "version installée inchangée après les refus"
A="$T/listes/fichiers-autorises.sha256"; H=$(printf 'ab%.0s' $(seq 32))
H2=$(printf 'cd%.0s' $(seq 32)); printf '%s\n' "$H  outil interne.exe" "$H2  retiré ensuite.exe" > "$T/permis"
prepare 103 maj --fichiers-autorises "$T/permis"; deposer; attendu "fichiers autorisés sans analyse : 2 " "$(appliquer)"
echo "$H  outil interne.exe" > "$T/permis"
prepare 104 maj --fichiers-autorises "$T/permis"; deposer; attendu "fichiers autorisés sans analyse : 1 " "$(appliquer)"
grep -qx "$H  outil interne.exe" "$A"; ok "fichier autorisé sans analyse"
if grep -q "$H2" "$A"; then echo "ÉCHEC : fichier retiré de la liste toujours autorisé" >&2; exit 1; fi
[ "$(ls -A "$T/yara")" = test.yar ] || { echo "ÉCHEC : anciennes règles YARA toujours là : $(ls "$T/yara")" >&2; exit 1; }
ok "règles YARA remplacées, anciennes retirées"
echo "abcd  court" > "$T/faux"
if (prepare 105 maj --fichiers-autorises "$T/faux") 2>/dev/null; then echo "ÉCHEC : empreinte invalide acceptée" >&2; exit 1; fi
ok "empreinte invalide refusée"
: > "$T/permis"; prepare 105 maj --fichiers-autorises "$T/permis"; deposer; attendu "sans analyse : 0 " "$(appliquer)"
if grep -q "$H" "$A"; then echo "ÉCHEC : autorisation toujours là" >&2; exit 1; fi
ok "liste vide : autorisations retirées"

# Nouvelle version de Barbacane avec l'agent des bornes connectées : format 2, une borne autonome ne l'installe pas.
mkdir -p "$T/version"
for p in barbacane barbacane-agent; do
    mkdir -p "$T/p-$p/DEBIAN"; chmod 755 "$T/p-$p/DEBIAN"
    printf 'Package: %s\nVersion: 1\nArchitecture: all\nMaintainer: x <x@x>\nDescription: x\n' "$p" > "$T/p-$p/DEBIAN/control"
    dpkg-deb -b "$T/p-$p" "$T/version/${p}_1_all.deb" >/dev/null
done
manifeste() { rm -rf "$T/lu"; mkdir "$T/lu"; zstd -qdc "$T"/out/*.bcu | tar -x -C "$T/lu"; cat "$(find "$T/lu" -name manifest.json)"; }
prepare 106 maj --debs "$T/version"; manifeste | grep -q '"format": 2'
rm "$T/version/barbacane-agent_1_all.deb"; prepare 106 maj --debs "$T/version" 2> "$T/avis"; manifeste | grep -q '"format": 1'
[ "$(grep -c 'aucun paquet barbacane' "$T/avis")" = 0 ]
prepare 106 maj 2> "$T/avis"; grep -q 'aucun paquet barbacane' "$T/avis"; ok "paquet sans barbacane annoncé"
ok "agent des bornes connectées : jamais installé sur une borne autonome"

# Dépendance nouvelle, absente des bornes installées : refusée ici plutôt que par toutes les bornes (défaut de la 2.17.0).
nouveau() { # nom, champs en plus : paquet vide dans $T/version
    mkdir -p "$T/n/DEBIAN"; chmod 755 "$T/n/DEBIAN"
    printf 'Package: %s\nVersion: 1\nArchitecture: all\nMaintainer: x <x@x>\nDescription: x\n%b' "$1" "${2:-}" > "$T/n/DEBIAN/control"
    dpkg-deb -b "$T/n" "$T/version/${1}_1_all.deb" >/dev/null
}
nouveau barbacane 'Depends: cage, libc6 (>= 2.39), pcscd\n'
if (prepare 107 maj --debs "$T/version") 2> "$T/avis"; then echo "ÉCHEC : dépendance absente acceptée" >&2; exit 1; fi
grep -q 'barbacane demande pcscd' "$T/avis"; ok "dépendance absente des bornes : refusée à la préparation"
nouveau barbacane; nouveau barbacane-badge 'Depends: pcscd\n'
prepare 107 maj --debs "$T/version"; manifeste | grep -q '"format": 2'
mkdir "$T/badge"; if (prepare 107 maj --debs "$T/version" --badge "$T/badge") 2>/dev/null; then echo "ÉCHEC : badge vide accepté" >&2; exit 1; fi
mv "$T/version" "$T/garde"; mkdir "$T/version"
while read -r p; do nouveau "$p"; done < <(grep -v '^#' "$B/systeme/badge/paquets.txt")
mv "$T"/version/*.deb "$T/badge/"; rm -rf "$T/version"; mv "$T/garde" "$T/version"
prepare 108 maj --debs "$T/version" --badge "$T/badge"; deposer; attendu "composants ajoutés, option décochée" "$(appliquer)"
prepare 109 maj --debs "$T/version"; deposer; R=$(appliquer); attendu '"version":109' "$R"
if grep -q "lecture des badges" <<< "$R"; then echo "ÉCHEC : badge annoncé sans ses composants" >&2; exit 1; fi
ok "badge : ajouté seulement si la mise à jour porte tous ses composants"

# Paquets Debian calculés depuis l'ISO de la borne (dépôts simulés) : ni paquet absent de l'ISO, ni paquet déjà à jour.
if grep -q '^VERSION_CODENAME=trixie$' /etc/os-release; then
    mkdir -p "$T/bin" "$T/iso/pool" "$T/iso/barbacane/debs" "$T/vrai/DEBIAN"
    chmod 755 "$T/vrai/DEBIAN"
    touch "$T"/iso/pool/{noyau_1_amd64,noyau-1_1_amd64,ajour_2%3a5_all,retire_1_all,pool_1_all}.deb "$T/iso/barbacane/debs/barbacane_2.12.0-1_amd64.deb"
    xorriso -as mkisofs -quiet -R -o "$T/borne.iso" "$T/iso" 2>/dev/null
    printf 'Package: x\nVersion: 1\nArchitecture: all\nMaintainer: x <x@x>\nDescription: x\n' > "$T/vrai/DEBIAN/control"
    dpkg-deb -b "$T/vrai" "$T/x.deb" >/dev/null
    cat > "$T/bin/apt-cache" <<'EOF'
#!/bin/bash
p() { printf 'Package: %s\nVersion: %s\nArchitecture: %s\n%s\n' "$@"; }
p noyau 1:2 amd64 $'Depends: noyau-2 (= 2), absent | virtuel\n'
p noyau-1 1 amd64 ''; p noyau-2 2 amd64 ''; p ajour 2:5 all ''; p pas-sur-la-borne 9 all ''
p pool 1 all ''
p fournisseur 1 all $'Provides: virtuel (= 1)\n'
EOF
    cat > "$T/bin/apt-get" <<EOF
#!/bin/bash
[[ " \$* " == *" download "* ]] || exit 0
for a in "\${@##* }"; do case "\$a" in *=[0-9]*) cp "$T/x.deb" "\${a%%=*}_1_all.deb"; echo "\$a" >> "$T/telecharges" ;; esac; done
EOF
    chmod +x "$T"/bin/*
    # Nouvelle version jointe : usbsas-hid demande un nom que seul barbacane fournit (défaut trouvé en essayant la 2.17.0).
    rm -rf "$T/out" "$T/version"; mkdir -p "$T/version"
    for p in "barbacane Provides" "usbsas-hid Depends"; do
        # « pool » : dans l'ISO, mais jamais posé par l'installateur (comme polkitd) ; il doit être joint.
        printf 'Package: %s\nVersion: 1\nArchitecture: all\nMaintainer: x <x@x>\nDescription: x\n%s: usbsas-kiosk%s\n' "${p% *}" "${p#* }" "$([ "${p#* }" = Provides ] || echo ", pool")" > "$T/vrai/DEBIAN/control"
        dpkg-deb -b "$T/vrai" "$T/version/${p% *}_1_all.deb" >/dev/null
    done
    PATH="$T/bin:$PATH" "$B/borne/update/barbacane-update-prepare" --cle "$T/cles/maj.key" --sortie "$T/out" --version 110 \
        --sans-clamav --iso-borne "$T/borne.iso" --debs "$T/version" > "$T/sortie" 2>&1 || { cat "$T/sortie" >&2; exit 1; }
    [ "$(sort "$T/telecharges" | tr '\n' ' ')" = "fournisseur=1 noyau-2=2 noyau=1:2 pool=1 " ] || { echo "ÉCHEC : paquets choisis"; cat "$T/telecharges"; exit 1; } >&2
    grep -q "ISO absents des sources de ce poste.*retire" "$T/sortie"; grep -q '"format": 2' "$T/sortie"
    deposer; attendu '"version":110' "$(appliquer)"; ok "mises à jour Debian calculées depuis l'ISO, sans rien ressortir de la borne"
else
    echo "NON ESSAYÉ : mises à jour depuis l'ISO de la borne (Debian 13 seulement)"
fi
echo "Tous les scénarios de mise à jour passent."
