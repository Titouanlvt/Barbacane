# shellcheck shell=bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Parcours de mise à jour (v2.7.0) du banc QEMU serveur : mises à jour signées et retour arrière (sourcé par
# tests/serveur/qemu-serveur.sh, serveur AVANT démarré, comptes admin-01 et admin-02 connectés) :
#   clé publique posée (serveur 2.6.0 : amorçage depuis l'ISO), paquets altéré ou signé par une autre
#   clé refusés, AVANT → APRES, anti-retour, retour à AVANT, version en panne (retour automatique), coupure de courant en
#   pleine mise à jour (reprise au démarrage), retour avec données restaurées, redémarrage final.
#   Après chaque étape : borne de test servie, compte connecté, registre et journal d'audit intacts.
# Variables : MAJ_ISO (ISO APRES de banc, mêmes réglages), W, PKI, MDP_WEB, MDP_ADMIN,
#   AVANT (version du serveur installé) et APRES (version de MAJ_ISO).
# preparer_maj est appelé avant le démarrage de la VM (disque « maj.img »).
AVANT=${AVANT:-2.10.1} APRES=${APRES:-2.11.0}
ESSAI=${APRES%.*}.$((${APRES##*.} + 1))   # version d'essai, juste après APRES

preparer_maj() {
    local D=$W/maj-paquets X=$W/maj-variante depot
    depot=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
    rm -rf "$D" "$X" "$W/maj-cles"; mkdir -p "$D" "$W/maj-cles"
    minisign -G -W -f -p "$W/maj-cles/serveur.pub" -s "$W/maj-cles/serveur.key" >/dev/null
    minisign -G -W -f -p "$W/maj-cles/autre.pub" -s "$W/maj-cles/autre.key" >/dev/null
    cp "$W/maj-cles/serveur.pub" "$D/cle.pub"
    "$depot/serveur/maj/barbacane-maj-serveur-prepare" --cle "$W/maj-cles/serveur.key" --iso "$MAJ_ISO" \
        --version 10 --donnees-lisibles "$AVANT" --sortie "$D" > "$W/maj-prepare.log" 2>&1
    mv "$D/barbacane-serveur-10.bms" "$D/n10.bms"; mv "$D/barbacane-serveur-10.bms.minisig" "$D/n10.bms.minisig"
    # Un octet changé au milieu, signature d'origine ; puis bonne archive, mauvaise clé.
    cp "$D/n10.bms" "$D/altere.bms"; cp "$D/n10.bms.minisig" "$D/altere.bms.minisig"
    python3 -I -c 'import sys; f=open(sys.argv[1],"r+b"); f.seek(5000000); o=f.read(1); f.seek(5000000); f.write(bytes([o[0]^1]))' "$D/altere.bms"
    mkdir -p "$X/base"; tar -I zstd -xf "$D/n10.bms" -C "$X/base"; rm -rf "$X/base/debs"
    variante 11 "$APRES" "$AVANT" serveur x 'sed -i "s|^Exec=.*|Exec=/pki/absente.conf|" usr/share/barbacane-serveur/barbacane-passerelle.container' panne
    variante 12 "$ESSAI" "$ESSAI" serveur x "echo $ESSAI > usr/share/barbacane-serveur/logiciel" n12
    variante 13 "$APRES" "$AVANT" autre x 'true' autrecle
    qemu-img create -q -f raw "$W/maj.img" 8G
    mkfs.ext4 -q -F -d "$D" "$W/maj.img"
    rm -rf "$X" "$D"
}
# variante N LOGICIEL LISIBLES CLE _ COMMANDE NOM : paquet n10 modifié (sans les .deb), signé par CLE
variante() {
    local V="$W/maj-variante/v" F="$W/maj-variante/f"
    rm -rf "$V" "$F"; cp -a "$W/maj-variante/base" "$V"; mkdir "$F"
    tar -xpf "$V/fichiers.tar" -C "$F"
    (cd "$F" && eval "$6")
    tar --sort=name --owner=0 --group=0 --numeric-owner -cf "$V/fichiers.tar" -C "$F" .
    python3 -I - "$V" "$1" "$2" "$3" <<'PY'
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1]); m = json.loads((p / "manifest.json").read_text())
m.update(version=int(sys.argv[2]), logiciel=sys.argv[3], donnees_lisibles_depuis=sys.argv[4])
m["fichiers"] = {str(f.relative_to(p)): hashlib.sha256(f.read_bytes()).hexdigest()
                 for f in sorted(p.rglob("*")) if f.is_file() and f.name != "manifest.json"}
(p / "manifest.json").write_text(json.dumps(m, indent=1))
PY
    tar -C "$V" --owner=0 --group=0 --numeric-owner --sort=name -cf - . | zstd -q -3 -T0 -o "$W/maj-paquets/$7.bms"
    minisign -S -s "$W/maj-cles/$4.key" -m "$W/maj-paquets/$7.bms" -t "barbacane-maj-serveur version $1" >/dev/null
}

# sain ÉTAPE LOGICIEL : le serveur rend tous ses services avec les données d'origine
sain() {
    local r c j="$W/cookies-maj" csrf code code2 vu=0 etat=1
    racine "barbacane-maj-serveur etat"
    grep -q "^logiciel : $2" "$SORTIE" && ! grep -q ALERTE "$SORTIE" || { etat=0; echec "$1 : état : $(cat "$SORTIE")"; }
    for _ in $(seq 30); do
        for c in 47001 47005; do
            r=$(essai_tls "$c" -cert "$W/borne-test/cert.pem" -key "$W/borne-test/cle.pem" -CAfile "$PKI/racine/cert.pem" \
                -verify_return_error -verify_hostname passerelle.barbacane.invalid)
            grep -q '"etat":"ok"' <<<"$r" && { vu=1; break 2; }
        done
    done
    [ "$vu" = 1 ] || echec "$1 : borne enrôlée avant la mise à jour non servie : $(tail -n 2 <<<"$r")"
    rm -f "$j"
    requete "${A1[0]}" "${A1[1]}" "$j" "$W/cx-maj.html" /connexion >/dev/null
    csrf=$(champ "$W/cx-maj.html" csrf)
    code=$(requete "${A1[0]}" "${A1[1]}" "$j" /dev/null /connexion "csrf=$csrf" identifiant=admin-01 "mot_de_passe=$(head -n 1 "$MDP_WEB" | tr -d '\r\n')")
    code2=$(requete "${A1[0]}" "${A1[1]}" "$j" "$W/comptes-maj.html" /comptes)
    [ "$code" = 303 ] && [ "$code2" = 200 ] && grep -q admin-02 "$W/comptes-maj.html" && grep -q '>lect<\|lect' "$W/comptes-maj.html" \
        || echec "$1 : Console : connexion $code, comptes $code2"
    # shellcheck disable=SC2016 # développé dans la VM
    # Le binaire qui tourne est celui des fichiers installés (pas une ancienne image de même étiquette).
    racine 'cd /; for n in passerelle web; do c=barbacane-svc; [ $n = web ] || ! grep -q "BORNES=barbacane-bornes" /usr/local/sbin/barbacane-serveur-etat || c=barbacane-bornes; p=$(pgrep -u $c -x "$(printf "barbacane-$n" | cut -c1-15)" | head -1); a=$(sha256sum < /proc/$p/exe); b=$(tar -xOf /usr/share/barbacane-serveur/images/$n.tar $(tar -tf /usr/share/barbacane-serveur/images/$n.tar | grep "barbacane-$n$") | sha256sum); [ "$a" = "$b" ] || { echo "$n : $a / $b"; exit 1; }; done'
    [ "$RC" = 0 ] || { etat=0; echec "$1 : binaire en service différent des fichiers installés : $(cat "$SORTIE")"; }
    racine "barbacane-registre supervision; barbacane-audit verifier /var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl /etc/barbacane-serveur/audit/cle-audit.pub" 300
    [ "$RC" = 0 ] && grep -q borne-banc "$SORTIE" && [ "$etat$vu$code2" = 11200 ] \
        && ok "$1 : serveur $2, borne de test servie (mTLS), admin-01 connecté, comptes et registre gardés, journal d'audit intègre" \
        || echec "$1 : registre ou audit ($RC) : $(tail -n 5 "$SORTIE")"
}
apres_demarrage() { # LIGNE : attend la fin d'un démarrage puis se reconnecte
    attendre_console '=== BARBACANE-ETAT FIN' 600 "$1" || { echec "serveur non redémarré"; return 1; }
    [ -z "${2:-}" ] || attendre_console "$2" 900 "$1" || echec "« $2 » jamais vu au démarrage"
    printf '%s\n' "$NOUVEAU" > "$W/mdp-suite"
    # shellcheck disable=SC2034 # lu par connexion_console
    MDP_ADMIN="$W/mdp-suite"
    connexion_console && racine "mount -o ro /dev/vdc /mnt"
}

parcours_maj() {
    local n
    connexion_console || return 1
    borne_de_test || return 1
    if [ "$AVANT" = 2.6.0 ]; then   # pas encore d'outil de mise à jour
        racine "mount -o ro /dev/vdc /mnt && mkdir -p /run/iso && mount -o ro /dev/vdd /run/iso && bash /run/iso/barbacane/amorcer-maj.sh /mnt/cle.pub; r=\$?; umount /run/iso; exit \$r"
        [ "$RC" = 0 ] && grep -q "^logiciel : $AVANT" "$SORTIE" && ok "amorçage d'un serveur $AVANT depuis l'ISO $APRES (outil et clé publique posés)" \
            || { echec "amorçage : $(cat "$SORTIE")"; return 1; }
    else
        racine "mount -o ro /dev/vdc /mnt && barbacane-maj-serveur cle /mnt/cle.pub && barbacane-maj-serveur etat"
        [ "$RC" = 0 ] && grep -q "^logiciel : $AVANT" "$SORTIE" && ok "clé publique des mises à jour posée sur un serveur $AVANT" \
            || { echec "clé publique : $(cat "$SORTIE")"; return 1; }
    fi
    racine "barbacane-maj-serveur cle /mnt/cle.pub"
    [ "$RC" != 0 ] && ok "seconde clé posée à la main : refusée" || echec "clé remplacée sans signature"
    racine "barbacane-maj-serveur appliquer /mnt/altere.bms" 300
    [ "$RC" != 0 ] && ok "paquet altéré d'un bit : refusé ($(tail -n 1 "$SORTIE"))" || echec "paquet altéré accepté"
    racine "barbacane-maj-serveur appliquer /mnt/autrecle.bms" 300
    [ "$RC" != 0 ] && ok "paquet signé par une autre clé : refusé ($(tail -n 1 "$SORTIE"))" || echec "autre clé acceptée"
    racine "barbacane-maj-serveur verifier /mnt/n10.bms" 300
    [ "$RC" = 0 ] && ok "$(head -n 1 "$SORTIE")" || echec "vérification : $(cat "$SORTIE")"
    sain "après les refus" "$AVANT"

    racine "barbacane-maj-serveur appliquer /mnt/n10.bms" 2400
    cp "$SORTIE" "$W/maj-appliquer-1.txt"
    [ "$RC" = 0 ] && ok "mise à jour $AVANT → $APRES appliquée ($(grep -h 'paquets Debian :' "$SORTIE"))" || echec "$AVANT → $APRES : $(tail -n 15 "$SORTIE")"
    sain "$AVANT → $APRES" "$APRES"
    # v2.14.0 : le pare-feu installé par la mise à jour a l'ensemble de l'annuaire, vide, et sa règle.
    racine "nft list set inet barbacane annuaire; nft list ruleset | grep '@annuaire.* accept'"
    [ "$RC" = 0 ] && ! grep -q elements "$SORTIE" && ok "mise à jour : règle de l'annuaire présente, aucune cible ouverte" \
        || echec "mise à jour : règle de l'annuaire : $(cat "$SORTIE")"
    # v2.16.0 : installation par le réseau posée par la mise à jour, mais fermée.
    racine "nft list set inet barbacane installation && nft list ruleset | grep '@installation.* accept' && ! ss -Htln | grep '10.0.2.15:443 '"
    [ "$RC" = 0 ] && ! grep -q elements "$SORTIE" && ok "mise à jour : installation par le réseau fermée (aucun poste autorisé, rien en écoute)" \
        || echec "mise à jour : installation par le réseau : $(cat "$SORTIE")"
    racine "barbacane-maj-serveur appliquer /mnt/n10.bms" 300
    [ "$RC" != 0 ] && grep -q 'version installée 10' "$SORTIE" && ok "même paquet rejoué : refusé ($(tail -n 1 "$SORTIE"))" || echec "paquet rejoué : $(tail -n 2 "$SORTIE")"

    racine "barbacane-maj-serveur revenir" 60
    [ "$RC" != 0 ] || echec "retour sans --confirmer accepté"
    racine "barbacane-maj-serveur revenir --confirmer" 900
    [ "$RC" = 0 ] && ok "retour demandé à la $AVANT, données gardées" || echec "retour à la $AVANT : $(tail -n 15 "$SORTIE")"
    sain "retour à la $AVANT" "$AVANT"
    racine "barbacane-maj-serveur appliquer /mnt/n10.bms" 2400
    [ "$RC" = 0 ] || echec "seconde application : $(tail -n 15 "$SORTIE")"
    sain "de nouveau $APRES" "$APRES"

    racine "barbacane-maj-serveur appliquer /mnt/panne.bms" 1800
    cp "$SORTIE" "$W/maj-panne.txt"
    [ "$RC" != 0 ] && grep -q 'retour automatique' "$SORTIE" && ok "version dont la passerelle ne démarre pas : retour automatique" \
        || echec "version en panne : code $RC : $(tail -n 15 "$SORTIE")"
    sain "après une version en panne" "$APRES"

    n=$(lignes_console)
    serie "barbacane-maj-serveur appliquer /mnt/n12.bms"
    attendre_console 'maj-serveur : configuration' 600 "$n" || echec "mise à jour n12 non commencée"
    n=$(lignes_console); mon mon.sock system_reset
    apres_demarrage "$n" 'contrôle : OK' || return 1
    ok "coupure en pleine mise à jour : opération annulée seule au démarrage"
    sain "après la coupure" "$APRES"

    racine "barbacane-maj-serveur appliquer /mnt/n12.bms" 1200
    [ "$RC" = 0 ] || echec "$APRES → $ESSAI : $(tail -n 15 "$SORTIE")"
    sain "$APRES → $ESSAI (version d'essai)" "$ESSAI"
    racine "barbacane-maj-serveur revenir --confirmer" 60
    [ "$RC" != 0 ] && grep -q 'restaurer-donnees' "$SORTIE" && ok "retour vers une version qui ne lit pas les données : refusé sans accord explicite" \
        || echec "retour sans accord : $(cat "$SORTIE")"
    sain "après ce refus" "$ESSAI"
    racine "barbacane-maj-serveur revenir --confirmer --restaurer-donnees && ls -l /var/lib/barbacane-serveur/maj-serveur/apres-12/donnees.tar" 900
    [ "$RC" = 0 ] && ok "retour avec données restaurées ; données plus récentes gardées à part" || echec "retour avec données : $(tail -n 15 "$SORTIE")"
    sain "retour avec données restaurées" "$APRES"

    n=$(lignes_console); serie "reboot"
    apres_demarrage "$n" || return 1
    sain "après un redémarrage (disque ouvert par le TPM)" "$APRES"
    racine "grep -c maj-serveur /var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl; tail -n 3 /var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl; journalctl -b -p err --no-pager | tail -n 20; uname -r"
    cp "$SORTIE" "$W/maj-fin.txt"
}
