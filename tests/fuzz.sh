#!/bin/bash
# Fuzzing du code qui lit les clés inconnues : cibles de l'amont (noyau/*/fuzz) et de la borne (borne/fuzz).
#
#   tests/fuzz.sh                  toutes les cibles, 60 s chacune
#   DUREE=3600 tests/fuzz.sh ntfs  une seule cible, une heure
#
# Outils (dans bu, jamais sur l'hôte) : rustup toolchain nightly, cargo-fuzz, clang, e2fsprogs,
# xorriso, python3, 7zip, libudev-dev. Code de sortie non nul dès qu'une cible trouve un défaut ;
# l'entrée fautive est dans <crate>/fuzz/artifacts/<cible>/ : NE PAS la publier avant correction.
set -euo pipefail
cd "$(dirname "$0")/.."

DUREE=${DUREE:-60}
PARALLELE=${PARALLELE:-$(nproc)}
JOURNAUX=${JOURNAUX:-$(mktemp -d)}
C_INSTRUMENTE="-fsanitize=fuzzer-no-link,address"

# dossier cible options libFuzzer (c : code C instrumenté, dossier de construction à part)
CIBLES="
noyau/usbsas-fsrw ext4 - -max_len=98304
noyau/usbsas-fsrw fat - -max_len=73728
noyau/usbsas-fsrw fat_writer - -max_len=8192 -len_control=0
noyau/usbsas-fsrw iso9660 - -max_len=98304
noyau/usbsas-fsrw ntfs - -max_len=147456
noyau/usbsas-fsrw fatfs c -max_len=49152 -close_fd_mask=2
noyau/usbsas-fsrw ntfs3g c -max_len=8192 -len_control=0
noyau/usbsas-dev2scsi partitions - -max_len=40960
noyau/usbsas-mass-storage scsi - -max_len=1024
noyau/usbsas-mass-storage descriptors c -max_len=1024
noyau/usbsas-files2tar tar - -max_len=2048
noyau/usbsas-files2tar tar_reader - -max_len=8192
noyau/usbsas-hid report - -max_len=1024
noyau/usbsas-usbdev props - -max_len=1024
borne analyseur - -max_len=4096
borne optique - -max_len=4096
"

choisies() {
    local crate cible reste
    while read -r crate cible reste; do
        [ -n "$crate" ] || continue
        if [ $# -eq 0 ] || [[ " $* " == *" $cible "* ]]; then echo "$crate $cible $reste"; fi
    done <<<"$CIBLES"
}

fuzz() { # crate c|- sous-commande arguments…
    local crate=$1 sous=$3 cible_c=()
    if [ "$2" = c ]; then
        export CC=clang CFLAGS="$C_INSTRUMENTE"
        cible_c=(--target-dir target/c)
    fi
    shift 3
    cd "$crate/fuzz"
    cargo +nightly fuzz "$sous" --fuzz-dir . "${cible_c[@]}" "$@"
}

graines() { # crate
    cd "$1/fuzz"
    if [ -x gen_corpus.sh ]; then ./gen_corpus.sh; fi
    for e in examples/*_corpus.rs; do
        [ -e "$e" ] && [ ! -x gen_corpus.sh ] && cargo run --quiet --example "$(basename "$e" .rs)"
    done
    return 0
}

lancer() { # crate cible c|- options…
    local crate=$1 cible=$2 c=$3; shift 3
    if (ASAN_OPTIONS=detect_leaks=0 fuzz "$crate" "$c" run "$cible" -- "$@" -timeout=10 \
        -rss_limit_mb=2048 -max_total_time="$DUREE" -print_final_stats=1) >"$JOURNAUX/$cible.log" 2>&1; then
        echo "ok    $cible ($(grep -o 'number_of_executed_units: .*' "$JOURNAUX/$cible.log" | grep -o '[0-9]*') essais)"
    else
        echo "ÉCHEC $cible : $JOURNAUX/$cible.log"
        return 1
    fi
}
export -f fuzz lancer
export DUREE JOURNAUX C_INSTRUMENTE

LISTE=$(choisies "$@")
[ -n "$LISTE" ] || { echo "cible inconnue : $*" >&2; exit 2; }

# Constructions et graines : un processus par crate (et par mode), en parallèle.
pids=()
while read -r crate c; do
    ( if [ "$c" = - ] || ! grep -q "^$crate [^ ]* - " <<<"$LISTE"; then graines "$crate"; fi ) \
        >"$JOURNAUX/graines-${crate//\//_}-$c.log" 2>&1 &
    pids+=($!)
    ( while read -r cr cible m _; do
        if [ "$cr $m" = "$crate $c" ]; then (fuzz "$crate" "$c" build "$cible"); fi
      done <<<"$LISTE" ) >"$JOURNAUX/construction-${crate//\//_}-$c.log" 2>&1 &
    pids+=($!)
done < <(awk '{print $1, $3}' <<<"$LISTE" | sort -u)
for p in "${pids[@]}"; do
    wait "$p" || { echo "construction ou graines en échec : voir $JOURNAUX" >&2; exit 1; }
done

# shellcheck disable=SC2016
xargs -P "$PARALLELE" -L 1 bash -c 'lancer "$@"' _ <<<"$LISTE"
