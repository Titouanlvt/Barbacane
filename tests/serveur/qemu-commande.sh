# shellcheck shell=bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Parcours v2.10.0 du banc QEMU serveur (sourcé par tests/serveur/qemu-serveur.sh, console série en
# root, admin-01 et admin-02 connectés) : commande « barbacane » ; support de sauvegarde sur un
# disque USB virtuel, plan réglé et sauvegarde demandée depuis la Console, relus par root ; préréglage
# et état daté ; mise à jour du serveur déposée, vérifiée puis appliquée depuis la Console ;
# administrateur seul ; écritures frauduleuses d'une Console compromise refusées par root.
# Variables : W, U, A1, A2, S1, S2, ISO_BANC (ISO installée, d'où vient le paquet d'essai).
# preparer_commande est appelé avant le démarrage de la VM (disque USB « sauvegarde.img »).

SPOOL=/var/lib/barbacane-serveur/svc/etat/registre/serveur

preparer_commande() {
    local depot X=$W/commande-paquet
    depot=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
    qemu-img create -q -f raw "$W/sauvegarde.img" 512M
    qemu-img create -q -f raw "$W/apport.img" 64M
    rm -rf "$X"; mkdir -p "$X/apport"
    minisign -G -W -f -p "$X/apport/maj-serveur.pub" -s "$X/maj.key" >/dev/null
    minisign -G -W -f -p "$X/autre.pub" -s "$X/autre.key" >/dev/null
    "$depot/serveur/maj/barbacane-maj-serveur-prepare" --cle "$X/maj.key" --iso "$ISO_BANC" --version 20 \
        --sans-paquets --sortie "$X" > "$X/prepare.log" 2>&1
    # Même contenu, version affichée supérieure : 2.10.0 → 2.10.1.
    mkdir "$X/p" "$X/f"; tar -I zstd -xf "$X/barbacane-serveur-20.bms" -C "$X/p"; tar -xpf "$X/p/fichiers.tar" -C "$X/f"
    LOGICIEL=$(cat "$X/f/usr/share/barbacane-serveur/logiciel"); ESSAI=${LOGICIEL%.*}.$((${LOGICIEL##*.} + 1))
    echo "$ESSAI" > "$X/f/usr/share/barbacane-serveur/logiciel"
    tar --sort=name --owner=0 --group=0 --numeric-owner -cf "$X/p/fichiers.tar" -C "$X/f" .
    python3 -I - "$X/p" "$ESSAI" <<'PY'
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1]); m = json.loads((p / "manifest.json").read_text())
m.update(version=21, logiciel=sys.argv[2])
m["fichiers"] = {str(f.relative_to(p)): hashlib.sha256(f.read_bytes()).hexdigest()
                 for f in sorted(p.rglob("*")) if f.is_file() and f.name != "manifest.json"}
(p / "manifest.json").write_text(json.dumps(m, indent=1))
PY
    tar -C "$X/p" --owner=0 --group=0 --numeric-owner -cf - . | zstd -q -f -o "$X/bon.bms"
    cp "$X/bon.bms" "$X/autre.bms"
    for s in maj:bon autre:autre; do minisign -S -s "$X/${s%:*}.key" -m "$X/${s#*:}.bms" -t "barbacane-maj-serveur version 21" >/dev/null; done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -subj "/CN=Sauvegardes TEST" \
        -addext "keyUsage=critical,keyAgreement" -keyout "$X/destinataire.cle.pem" -out "$X/apport/destinataire.pem" 2>/dev/null
    mkfs.ext4 -q -F -d "$X/apport" "$W/apport.img"
    rm -rf "$X/p" "$X/f"
    # shellcheck disable=SC2034,SC2054 # lu par qemu-serveur.sh ; virgules de la syntaxe QEMU
    USB=(-drive "file=$W/sauvegarde.img,if=none,id=sauv,format=raw" -device "usb-storage,drive=sauv,serial=SAUV-0001"
        -drive "file=$W/apport.img,if=none,id=apport,format=raw" -device usb-storage,drive=apport,serial=APPORT-0001)
}
# j EXPRESSION : vrai si l'expression Python (r : résultat JSON de la dernière commande) l'est
j() { python3 -Ic "import json,sys; t=open('$SORTIE').read(); r=json.loads(t[t.index('{'):]); sys.exit(0 if ($1) else 1)" 2>/dev/null; }
sortie() { tail -n 8 "$SORTIE" | tr '\n' ' ' | cut -c1-500; }
page_serveur() { requete "${A1[@]}" "$W/serveur.html" /serveur; }
attendre_page() { # MOTIF DÉLAI_S [MDP] : la page Serveur finit par le montrer ; avec MDP, admin-01 se reconnecte
    local _ code   # si la Console a redémarré (sessions fermées : redirection vers la connexion)
    for _ in $(seq $(($2 / 5))); do
        code=$(page_serveur)
        [ -n "${3:-}" ] && [ "$code" = 303 ] && { S1=$(reconnecter "${A1[@]}" admin-01 "$3"); page_serveur >/dev/null; }
        grep -q "$1" "$W/serveur.html" 2>/dev/null && return 0; sleep 5
    done
    return 1
}
# a_deux ROUTE CHAMPS… : demandé par admin-01, validé par admin-02 (code dans CV, page dans v.html)
a_deux() {
    local d
    requete "${A1[@]}" "$W/d.html" "$1" "csrf=$S1" "${@:2}" >/dev/null; d=$(champ "$W/d.html" demande)
    CV=$(requete "${A2[@]}" "$W/v.html" /validations/valider "csrf=$S2" "demande=$d" retour=serveur)
}
deposer() { # PAQUET → code HTTP
    curl --silent --max-time 900 --insecure --cert "${A1[0]}" --key "${A1[1]}" -b "${A1[2]}" -o "$W/depot.html" -w '%{http_code}' \
        -F "csrf=$S1" -F "fichier=@$1" -F "signature=@$1.minisig" "$U/serveur/maj/depot" 2>/dev/null || true
}

parcours_commande() {
    local X=$W/commande-paquet code dsauv dapport mdp
    echo "== commande barbacane"
    mdp=$(head -n 1 "$MDP_WEB" | tr -d '\r\n') # reconnecter : qemu-pins.sh
    S1=$(reconnecter "${A1[@]}" admin-01 "$mdp"); S2=$(reconnecter "${A2[@]}" admin-02 "Phrase de passe du banc, deuxième administrateur")
    racine "barbacane executer serveur.etat --json"
    [ "$RC" = 0 ] && j "r['resultat']['version'] == '$LOGICIEL'" && ok "barbacane : état du serveur lu en JSON ($LOGICIEL)" || echec "serveur.etat ($RC) : $(sortie)"
    racine "barbacane chercher sauvegarder; barbacane executer inconnue; echo code=\$?"
    grep -q sauvegarde.lancer "$SORTIE" && grep -q 'code=2' "$SORTIE" && ok "barbacane : recherche, action inconnue refusée" || echec "recherche : $(sortie)"
    racine "barbacane chercher | true; barbacane executer site.lister --json"
    ! grep -q 'panicked\|Broken pipe' "$SORTIE" && grep -q '"a_prevoir"' "$SORTIE" && ok "sortie fermée par le lecteur : aucun message ; comptes à prévoir donnés par site.lister" || echec "sortie fermée : $(sortie)"
    racine "barbacane executer sauvegarde.lister-disques --json"
    dsauv=$(python3 -Ic "import json; t=open('$SORTIE').read(); print([d['disque'] for d in json.loads(t[t.index('{'):])['resultat']['disques'] if not d['volumes']][0])" 2>/dev/null)
    dapport=$(python3 -Ic "import json; t=open('$SORTIE').read(); print([d['volumes'][0] for d in json.loads(t[t.index('{'):])['resultat']['disques'] if d['volumes']][0])" 2>/dev/null)
    j "len(r['resultat']['disques']) == 2 and not any('vda' in d['disque'] for d in r['resultat']['disques'])" \
        && ok "seuls les disques USB sont proposés ($dsauv, $dapport)" || echec "disques : $(sortie)"
    racine "barbacane executer serveur.maj-cle --fichier usb:maj-serveur.pub --cle $dapport && barbacane executer sauvegarde.destinataire --fichier usb:destinataire.pem --cle $dapport"
    # Le parcours journal en a déjà posé un : remplacement refusé sans l'empreinte de l'ancien.
    code=$(sed -n 's/.*--confirmer \([0-9a-f]*\).*/\1/p' "$SORTIE" | head -1)
    [ "$RC" = 3 ] && racine "barbacane executer sauvegarde.destinataire --fichier usb:destinataire.pem --cle $dapport --confirmer $code"
    [ "$RC" = 0 ] && ok "clé publique des mises à jour et certificat de sauvegarde posés depuis une clé USB" || echec "clé USB ($RC) : $(sortie)"
    racine "barbacane executer sauvegarde.preparer-support --disque $dsauv --nom coffre-1"
    [ "$RC" = 3 ] && ok "support : sans confirmation, rien n'est effacé (code 3)" || echec "support sans confirmation : $RC $(sortie)"
    racine "barbacane executer sauvegarde.preparer-support --disque $dsauv --nom coffre-1 --confirmer $dsauv"
    [ "$RC" = 0 ] && ok "support de sauvegarde « coffre-1 » préparé" || echec "support ($RC) : $(sortie)"

    echo "== sauvegardes depuis la Console"
    a_deux /serveur/sauvegarde frequence=lundi heure=03:15 garder=5
    sleep 5
    racine "systemctl is-enabled barbacane-sauvegarde.timer; systemctl show -p TimersCalendar --value barbacane-sauvegarde.timer; cat $SPOOL/plan"
    [ "$CV" = 200 ] && grep -q '^enabled' "$SORTIE" && grep -q 'Mon \*-\*-\* 03:15:00' "$SORTIE" \
        && ok "plan réglé à deux dans la Console, posé dans systemd par root" || echec "plan ($CV) : $(sortie)"
    code=$(requete "${A1[@]}" "$W/s.html" /serveur/sauvegarder "csrf=$S1")
    attendre_page 'Mio, sur coffre-1' 180 && [ "$code" = 200 ] && ok "sauvegarde demandée dans la Console, faite par root, résultat affiché" \
        || echec "sauvegarde demandée ($code) : $(sed 's/<[^>]*>/ /g' "$W/serveur.html" | tr -s ' \n' ' ' | cut -c1-600)"
    racine "barbacane executer sauvegarde.lancer --json"
    [ "$RC" = 0 ] && ok "sauvegarde.lancer : seconde sauvegarde réussie" || echec "sauvegarde.lancer ($RC) : $(sortie)"
    racine "mkdir -p /run/s && mount -o ro $dsauv /run/s && ls /run/s/barbacane; umount /run/s"
    [ "$(grep -c '\.cms$' "$SORTIE")" = 2 ] && ok "deux archives chiffrées sur le support" || echec "archives : $(sortie)"

    echo "== préréglage et état daté"
    a_deux /serveur/preregle profil=dr
    code=$(requete "${A1[@]}" "$W/etat-dr.md" '/serveur/reglages/etat?profil=dr')
    racine "barbacane executer prereglage.comparer --json"
    [ "$CV$code" = 200200 ] && grep -q 'ÉCART' "$W/etat-dr.md" && grep -q "$LOGICIEL" "$W/etat-dr.md" && [ "$RC" = 0 ] \
        && ok "préréglage Diffusion Restreinte appliqué à deux, état daté exporté, même comparaison en commande" || echec "préréglage : $CV $code $RC $(sortie)"

    echo "== Console compromise : ce que root refuse"
    # shellcheck disable=SC2016 # développé dans la VM
    racine 'S='"$SPOOL"'; R() { runuser -u barbacane-svc -- sh -c "$1"; }; cp -p $S/plan /run/plan
        R "echo \"quotidien 02:30 14; touch /run/intrus\" > $S/plan"; sleep 4; systemctl show -p TimersCalendar --value barbacane-sauvegarde.timer
        R "cat > $S/plan" < /run/plan; R "printf %064d 7 > $S/maj-demande"; sleep 4
        R "rm -f $S/depot/paquet.bms; mkdir -p $S/depot; ln -s /etc/shadow $S/depot/paquet.bms; echo x > $S/depot/paquet.bms.minisig; date > $S/maj-depot"; sleep 6
        ls /run/intrus 2>&1; ls /var/cache/barbacane-serveur; R "rm -f $S/depot/paquet.bms"; systemctl reset-failed; barbacane-maj-serveur etat'
    grep -q 'Mon \*-\*-\* 03:15:00' "$SORTIE" && ! grep -qE '^/run/intrus|^paquet.bms' "$SORTIE" && grep -q "^logiciel : $LOGICIEL" "$SORTIE" \
        && ok "plan piégé, demande sans paquet et lien vers /etc/shadow : refusés par root, rien n'a changé" || echec "écritures frauduleuses : $(cat "$SORTIE")"

    echo "== mise à jour du serveur depuis la Console"
    code=$(deposer "$X/autre.bms")
    attendre_page 'Dernier paquet déposé refusé' 180 && [ "$code" = 200 ] && ok "paquet signé par une autre clé : refusé, dit dans la Console" || echec "autre clé ($code)"
    code=$(deposer "$X/bon.bms")
    attendre_page 'Signature vérifiée' 300 && [ "$code" = 200 ] && ok "paquet $ESSAI déposé, signature vérifiée par root" || echec "dépôt ($code)"
    a_deux /serveur/maj "sha256=$(champ "$W/serveur.html" sha256)"
    [ "$CV" = 200 ] || echec "validation de la mise à jour : $CV"
    attendre_page "Dernière mise à jour : $ESSAI" 1500 "$mdp" && ok "serveur mis à jour en $ESSAI depuis la Console, revenue seule (reconnexion demandée)" \
        || echec "mise à jour : $(sed 's/<[^>]*>/ /g' "$W/serveur.html" | tr -s ' \n' ' ' | cut -c1-800)"
    racine "barbacane-maj-serveur etat; systemctl --failed --no-legend"
    grep -q "^logiciel : $ESSAI" "$SORTIE" && ! grep -q '●\|failed' "$SORTIE" && ok "version $ESSAI en service, aucune unité en échec" || echec "après la mise à jour : $(sortie)"

    echo "== administrateur seul"
    S1=$(reconnecter "${A1[@]}" admin-01 "$mdp"); S2=$(reconnecter "${A2[@]}" admin-02 "Phrase de passe du banc, deuxième administrateur")
    requete "${A1[@]}" "$W/d.html" /serveur/administrateur-seul "csrf=$S1" "mot_de_passe=$mdp" >/dev/null
    page_serveur >/dev/null; code=$(champ "$W/d.html" demande)
    grep -q '<b>Administrateur seul</b>' "$W/serveur.html" && echec "administrateur seul sans l'accord du second"
    CV=$(requete "${A2[@]}" "$W/v.html" /validations/valider "csrf=$S2" "demande=$code" retour=serveur)
    page_serveur >/dev/null
    [ "$CV" = 200 ] && grep -q '<b>Administrateur seul</b>' "$W/serveur.html" && ok "administrateur seul : accordé par admin-02, bandeau affiché" \
        || echec "administrateur seul : $CV"
    requete "${A1[@]}" "$W/d.html" /serveur/preregle "csrf=$S1" profil=nis2 >/dev/null; code=$(champ "$W/d.html" demande)
    CV=$(requete "${A1[@]}" "$W/v.html" /validations/valider "csrf=$S1" "demande=$code" retour=reglages mot_de_passe=faux)
    code=$(requete "${A1[@]}" "$W/v.html" /validations/valider "csrf=$S1" "demande=$code" retour=reglages "mot_de_passe=$mdp")
    [ "$CV$code" = 400200 ] && ok "administrateur seul : mot de passe faux refusé, bon mot de passe accepté" || echec "confirmation seule : $CV $code"
    code=$(requete "${A1[@]}" "$W/v.html" /serveur/double-validation "csrf=$S1" x=)
    racine "grep -o 'validation-seul:preregle[^\"]*\|double-validation-[a-z]*' $SPOOL/../audit.jsonl | sort | uniq -c; barbacane executer journal.verifier"
    [ "$code$RC" = 2000 ] && [ "$(grep -c 'double-validation-desactivee\|double-validation-retablie\|validation-seul' "$SORTIE")" = 3 ] \
        && ok "double validation rétablie ; tout est au journal, chaîne intègre" || echec "retour à la double validation : $code $RC $(sortie)"
}
