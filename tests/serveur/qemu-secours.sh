# shellcheck shell=bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Parcours v2.5.0 du banc QEMU serveur (sourcé par tests/serveur/qemu-serveur.sh après le parcours
# journal : borne de test enrôlée dans $W/borne-test, admin-01 et admin-02 connectés) :
#   la borne de test obtient la clé d'échange du serveur (mTLS) avec son attestation, y chiffre une
#   clé de secours (outil de la borne : barbacane-agent sceller-secours) et la dépose ; dans la
#   Console : page « Disques des bornes », téléchargement refusé sans double validation,
#   auto-validation refusée, validation par admin-02, clé remise au seul demandeur (admin-01) une
#   fois, identique à la clé déposée ; tout est au journal d'audit, jamais la clé.
# Variables : W, PKI, A1, A2, S1, S2, requete, champ (qemu-serveur.sh), AGENT (binaire
# barbacane-agent de la 2.5.0 sur la machine du banc).

parcours_secours() {
    local B=$W/borne-test hote=passerelle.barbacane.invalid r spki p cle depot code jeton d
    [ -x "${AGENT:-}" ] || { echec "secours : AGENT (barbacane-agent) absent"; return 1; }
    [ -s "$B/cert.pem" ] || { echec "secours : borne de test non enrôlée"; return 1; }
    cle=$(head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n' | tr '0-9a-f' 'cbdefghijklnrtuv' | sed 's/.\{8\}/&-/g;s/-$//')
    for p in 47001 47005; do
        r=$(curl --silent --show-error --max-time 30 --cacert "$PKI/racine/cert.pem" --cert "$B/cert.pem" --key "$B/cle.pem" \
            --resolve "$hote:$p:127.0.0.1" -H 'Content-Type: application/json' --data '{"version":1}' \
            "https://$hote:$p/secours/cle" 2>>"$W/secours-curl.err" || true)
        grep -q '"attestation"' <<<"$r" && break
    done
    spki=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["spki"])' "$r" 2>/dev/null || true)
    [ -n "$spki" ] && ok "clé d'échange du serveur (née dans le TPM) remise à la borne avec son attestation" \
        || { echec "secours : clé d'échange non obtenue : $(head -c 300 <<<"$r") ; curl : $(tail -n 2 "$W/secours-curl.err" | tr '\n' ' ')"; return 1; }
    printf '%s\n' "$r" > "$B/secours-demande.json"
    depot=$(printf '%s\n' "$cle" | "$AGENT" sceller-secours "$spki" 0b4a3d6e-1f2a-4c5d-8e9f-a0b1c2d3e4f5)
    r=$(curl --silent --max-time 30 --cacert "$PKI/racine/cert.pem" --cert "$B/cert.pem" --key "$B/cle.pem" \
        --resolve "$hote:$p:127.0.0.1" -H 'Content-Type: application/json' --data "$depot" \
        "https://$hote:$p/secours/depot" 2>/dev/null || true)
    grep -q '"heure_serveur"' <<<"$r" && ok "clé de secours chiffrée déposée par la borne de test (mTLS)" \
        || { echec "secours : dépôt refusé : $r"; return 1; }
    # Console : la borne apparaît « Chiffré ».
    code=$(requete "${A1[@]}" "$W/disques.html" /disques)
    [ "$code" = 200 ] && grep -q 'Chiffré (LUKS2, TPM)' "$W/disques.html" && ! grep -q "$cle" "$W/disques.html" \
        && ok "Console « Disques des bornes » : disque de la borne de test chiffré, clé déposée (jamais affichée)" \
        || echec "page Disques des bornes : HTTP $code"
    local borne; borne=$(champ "$W/disques.html" borne)
    code=$(requete "${A1[@]}" "$W/tele-0.txt" /disques/telecharger "csrf=$S1" "jeton=$(printf '%032d' 0)")
    [ "$code" = 404 ] && ok "téléchargement de la clé de secours SANS double validation : refusé (404)" || echec "téléchargement sans validation : HTTP $code"
    code=$(requete "${A1[@]}" "$W/sec-demande.html" /disques/demander "csrf=$S1" "borne=$borne")
    d=$(champ "$W/sec-demande.html" demande)
    [ "$code" = 200 ] && [ -n "$d" ] && ok "clé de secours demandée par admin-01" || { echec "demande de clé de secours : HTTP $code"; return 1; }
    code=$(requete "${A1[@]}" "$W/sec-auto.html" /validations/valider "csrf=$S1" "demande=$d")
    [ "$code" = 400 ] && ok "auto-validation par le demandeur refusée (400)" || echec "auto-validation : HTTP $code"
    code=$(requete "${A2[@]}" "$W/sec-val.html" /validations/valider "csrf=$S2" "demande=$d")
    [ "$code" = 200 ] && ! grep -q "$cle" "$W/sec-val.html" && ok "validation par admin-02 : clé déchiffrée par le service des clés, rien de remis au validateur" \
        || echec "validation par admin-02 : HTTP $code"
    requete "${A2[@]}" "$W/disques-2.html" /disques >/dev/null
    grep -q 'name="jeton"' "$W/disques-2.html" && echec "clé de secours proposée au validateur" || ok "aucune remise pour le validateur"
    requete "${A1[@]}" "$W/disques-1.html" /disques >/dev/null
    jeton=$(champ "$W/disques-1.html" jeton)
    code=$(requete "${A2[@]}" "$W/tele-2.txt" /disques/telecharger "csrf=$S2" "jeton=$jeton")
    [ "$code" = 404 ] && ok "jeton du demandeur inutilisable par un autre administrateur (404)" || echec "jeton d'admin-01 accepté pour admin-02 : HTTP $code"
    code=$(requete "${A1[@]}" "$W/tele-1.txt" /disques/telecharger "csrf=$S1" "jeton=$jeton")
    [ "$code" = 200 ] && grep -q "^$cle\$" "$W/tele-1.txt" && ok "clé de secours remise au demandeur, identique à la clé chiffrée par la borne" \
        || echec "téléchargement par le demandeur : HTTP $code"
    code=$(requete "${A1[@]}" "$W/tele-3.txt" /disques/telecharger "csrf=$S1" "jeton=$jeton")
    [ "$code" = 404 ] && ok "remise unique : second téléchargement refusé (404)" || echec "second téléchargement : HTTP $code"
    printf '%s\n' "$cle" > "$W/secours-cle-banc.txt"
}

# Contrôles du journal (console série en root : après connexion_console du parcours journal).
parcours_secours_audit() {
    local cle; cle=$(cat "$W/secours-cle-banc.txt" 2>/dev/null) || { echec "secours : parcours non fait"; return 1; }
    racine "grep -c . /var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl; grep -o 'cle-secours[a-z-]*:[^\"]*\\|secours-deposee:[^\"]*\\|validation-refusee:auto-validation:[^\"]*\\|demande:cle-secours:[^\"]*' /var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl | tail -n 12; grep -c '$cle' /var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl /var/lib/barbacane-serveur/svc/etat/registre/secours/*.json; journalctl -q -o cat -u barbacane-cles | grep 'clé de secours' | tail -n 2"
    cp "$SORTIE" "$W/audit-secours.txt"
    for a in "secours-deposee:" "demande:cle-secours:" "validation-refusee:auto-validation:" "cle-secours-ouverte:" "cle-secours-telechargee:" "cle-secours-refusee"; do
        grep -q "$a" "$SORTIE" || { echec "audit : « $a » absent"; return 1; }
    done
    ok "journal d'audit : dépôt, demande, auto-validation refusée, ouverture, téléchargement, refus"
    grep -q 'rôle=console.*ouverture d.une clé de secours' "$SORTIE" && ok "ouverture journalisée par le service des clés (socket « console »)" || echec "ouverture non journalisée par le service des clés"
    grep -qE ':[1-9][0-9]*$' <(grep -E 'audit.jsonl:|\.json:' "$SORTIE") && echec "clé de secours en clair dans l'audit ou le registre" || ok "aucune copie en clair de la clé de secours dans l'audit ni le registre du serveur"
}
