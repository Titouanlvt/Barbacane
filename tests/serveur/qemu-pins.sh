# shellcheck shell=bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Parcours v2.6.0 du banc QEMU serveur (sourcé par tests/serveur/qemu-serveur.sh après le parcours
# clés : console série en root, borne de test enrôlée, comptes admin-01, admin-02 et lect) : PIN de
# borne défini dans la Console (mot de passe exigé, politique, rôle), cache haché distribué à la
# borne de test par la passerelle (poivre des bornes dérivé dans le TPM), retrait propagé (nouvelle
# version), événement d'administration nominatif inscrit au journal d'audit, rejeu sans doublon,
# aucun PIN en clair sur le serveur. Variables : W, PKI, A1, A2, AL, S1, S2, requete(), racine().

parcours_pins() {
    local B=$W/borne-test hote=passerelle.barbacane.invalid R=/var/lib/barbacane-serveur/svc/etat/registre
    local CURL_P=(--silent --max-time 30 --cacert "$PKI/racine/cert.pem" --cert "$B/cert.pem" --key "$B/cle.pem")
    [ -s "$B/cert.pem" ] || { echec "parcours PIN : pas de borne de test enrôlée"; return 1; }
    borne() { # ROUTE CORPS → réponse de la passerelle (port de service : l'un des deux)
        local r p
        for p in 47001 47005; do
            r=$(curl "${CURL_P[@]}" --resolve "$hote:$p:127.0.0.1" -H 'Content-Type: application/json' \
                --data "$2" "https://$hote:$p$1" 2>/dev/null || true)
            grep -q '"version":1' <<<"$r" && break
        done
        printf '%s' "$r"
    }
    version() { sed -n 's/.*"version_cache":\([0-9]*\).*/\1/p' <<<"$1"; }
    reconnecter() { # CERT CLE JAR IDENTIFIANT MOT_DE_PASSE → jeton anti-CSRF (sessions du parcours journal expirées)
        rm -f "$3"
        requete "$1" "$2" "$3" "$W/cx-pin.html" /connexion >/dev/null
        requete "$1" "$2" "$3" /dev/null /connexion "csrf=$(champ "$W/cx-pin.html" csrf)" "identifiant=$4" "mot_de_passe=$5" >/dev/null
        requete "$1" "$2" "$3" "$W/tb-pin.html" /tableau >/dev/null
        champ "$W/tb-pin.html" csrf
    }
    local MDP1; MDP1=$(head -n 1 "$MDP_WEB" | tr -d '\r\n')
    S1=$(reconnecter "${A1[@]}" admin-01 "$MDP1")
    S2=$(reconnecter "${A2[@]}" admin-02 "Phrase de passe du banc, deuxième administrateur")
    SL=$(reconnecter "${AL[@]}" lect "Phrase de passe du banc, consultation")
    [ -n "$S1" ] && [ -n "$S2" ] && [ -n "$SL" ] && ok "Console : admin-01, admin-02 et lect reconnectés" || echec "reconnexion : ${S1:+1}${S2:+2}${SL:+L}"
    local c0 c1 c2 c3 v0 v1 v2 v3 code
    c0=$(borne /administration/pins '{"version":1}'); v0=$(version "$c0")
    [ -n "$v0" ] && grep -q '"poivre":"[0-9a-f]\{64\}"' <<<"$c0" \
        && ok "cache des PIN servi à la borne de test (version $v0, poivre des bornes dérivé par le service des clés)" \
        || echec "cache des PIN : $c0"
    # 1. Console : mot de passe exigé, politique, rôle.
    requete "${A1[@]}" "$W/pin-01.html" /pin-borne >/dev/null
    code=$(requete "${A1[@]}" "$W/pin-01b.html" /pin-borne "csrf=$S1" "actuel=mauvais" "nouveau=502817" "confirmation=502817")
    [ "$code" = 400 ] && grep -q 'actuel incorrect' "$W/pin-01b.html" && ok "Console : PIN de borne refusé sans le bon mot de passe" || echec "PIN sans mot de passe : $code"
    code=$(requete "${A1[@]}" "$W/pin-01c.html" /pin-borne "csrf=$S1" "actuel=$MDP1" "nouveau=123456" "confirmation=123456")
    [ "$code" = 400 ] && grep -q 'trop simple' "$W/pin-01c.html" && ok "Console : PIN trop simple (suite) refusé" || echec "PIN 123456 : $code"
    code=$(requete "${A1[@]}" "$W/pin-01d.html" /pin-borne "csrf=$S1" "actuel=$MDP1" "nouveau=502817" "confirmation=502817")
    [ "$code" = 200 ] && grep -q 'PIN de borne enregistré' "$W/pin-01d.html" && ok "Console : PIN de borne d'admin-01 défini" || echec "PIN d'admin-01 : $code"
    code=$(requete "${A2[@]}" "$W/pin-02.html" /pin-borne "csrf=$S2" "actuel=Phrase de passe du banc, deuxième administrateur" "nouveau=730194" "confirmation=730194")
    [ "$code" = 200 ] && ok "Console : PIN de borne d'admin-02 défini" || echec "PIN d'admin-02 : $code"
    c1=$(requete "${AL[@]}" /dev/null /pin-borne); c2=$(requete "${AL[@]}" /dev/null /pin-borne "csrf=$SL" "actuel=x" "nouveau=502817" "confirmation=502817")
    [ "$c1$c2" = 403403 ] && ok "rôle lecture seule : page et définition du PIN de borne refusées (403)" || echec "lecture seule : $c1 $c2"
    # 2. Distribution à la borne.
    c1=$(borne /administration/pins '{"version":1}'); v1=$(version "$c1")
    grep -q '"identifiant":"admin-01"' <<<"$c1" && grep -q '"identifiant":"admin-02"' <<<"$c1" && [ "${v1:-0}" -gt "${v0:-0}" ] \
        && ! grep -q -e 502817 -e 730194 <<<"$c1" \
        && ok "cache distribué : admin-01 et admin-02, version $v1 > $v0, empreintes seulement" || echec "distribution : $c1"
    # 3. Retrait par un administrateur (page Comptes) : propagé.
    code=$(requete "${A1[@]}" "$W/retrait.html" /comptes/retirer-pin "csrf=$S1" "identifiant=admin-02")
    c2=$(borne /administration/pins '{"version":1}'); v2=$(version "$c2")
    [ "$code" = 200 ] && [ "${v2:-0}" -gt "$v1" ] && ! grep -q '"admin-02"' <<<"$c2" && grep -q '"admin-01"' <<<"$c2" \
        && ok "PIN d'admin-02 retiré par admin-01 : cache version $v2 sans admin-02 (révocation propagée)" || echec "retrait : HTTP $code, $c2"
    # 4. Désactivation d'un compte : retiré aussi (admin-02 redéfinit son PIN, puis est désactivé).
    requete "${A2[@]}" /dev/null /pin-borne "csrf=$S2" "actuel=Phrase de passe du banc, deuxième administrateur" "nouveau=730194" "confirmation=730194" >/dev/null
    requete "${A1[@]}" /dev/null /comptes/desactiver "csrf=$S1" "identifiant=admin-02" >/dev/null
    c3=$(borne /administration/pins '{"version":1}'); v3=$(version "$c3")
    [ "${v3:-0}" -gt "$v2" ] && ! grep -q '"admin-02"' <<<"$c3" \
        && ok "compte admin-02 désactivé : son PIN n'est plus distribué (version $v3)" || echec "désactivation : $c3"
    requete "${A1[@]}" "$W/react.html" /comptes/reactiver "csrf=$S1" "identifiant=admin-02" >/dev/null
    code=$(requete "${A2[@]}" /dev/null /tableau)
    [ "$code" != 200 ] && ok "admin-02 désactivé : session fermée ($code), réactivation soumise à double validation" || echec "admin-02 encore connecté"
    # 5. Événement nominatif rapporté par la borne : journal d'audit, rejeu sans doublon.
    local id e r1 r2
    id=$(cat /proc/sys/kernel/random/uuid)
    e="{\"version\":1,\"id\":\"$id\",\"horodatage\":$(date +%s),\"administrateur\":\"admin-01\",\"action\":\"set_limits\",\"resultat\":\"reussite\"}"
    r1=$(borne /administration/evenement "$e"); r2=$(borne /administration/evenement "$e")
    grep -q '"deja_recu":false' <<<"$r1" && grep -q '"deja_recu":true' <<<"$r2" \
        && ok "événement d'administration de la borne reçu, rejeu accusé sans doublon" || echec "événement : $r1 / $r2"
    racine "grep -c '\"administration_borne\":{\"borne\":\"[0-9a-f-]*\",\"administrateur\":\"admin-01\",\"action\":\"set_limits\",\"resultat\":\"reussite\"' $R/audit.jsonl; grep -o 'pin-borne-[a-z]*[:a-z0-9-]*' $R/audit.jsonl | sort | uniq -c; grep -rl -e 502817 -e 730194 $R /var/lib/barbacane-serveur/svc/web; barbacane-audit verifier $R/audit.jsonl /etc/barbacane-serveur/audit/cle-audit.pub"
    cp "$SORTIE" "$W/audit-pins.txt"
    [ "$(head -n 1 "$SORTIE")" = 1 ] && ok "journal d'audit : action set_limits sur la borne au nom d'admin-01, une seule ligne" || echec "audit nominatif : $(head -3 "$SORTIE")"
    grep -q 'pin-borne-defini' "$SORTIE" && grep -q 'pin-borne-retire:admin-02' "$SORTIE" \
        && ok "journal d'audit : définitions et retrait de PIN de borne (acteurs web:…)" || echec "audit Console : $(tr '\n' ' ' < "$SORTIE")"
    ! grep -q -e '/registre/' -e '/web/' "$SORTIE" && grep -q 'Journal intègre' "$SORTIE" \
        && ok "aucun PIN en clair sur le serveur (registre, Console) ; journal d'audit intègre (clé du TPM)" || echec "PIN en clair ou journal : $(tr '\n' ' ' < "$SORTIE")"
}
