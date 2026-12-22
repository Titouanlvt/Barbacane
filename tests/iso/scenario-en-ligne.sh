# shellcheck shell=bash
# shellcheck disable=SC2154 # W, PS, ok, echec, PINS_ESSAI : qemu-chiffrement.sh
# Scénario de la borne EN LIGNE (sourcé par tests/iso/qemu-chiffrement.sh ; ancien qemu-en-ligne.sh,
# impossible depuis la v2.5.0 : une borne en ligne ne s'installe plus sans TPM) :
#   agent connecté ; même root ne joint ni un autre port, ni le serveur hors agent ;
#   un rapport de passage (analyse factice, op « serveur_passage » d'admind) arrive au serveur ;
#   PIN d'administration nominatifs (v2.6.0) : transition (PIN partagé), PIN nominatifs publiés →
#   ancien PIN refusé, action journalisée au nom de l'administrateur, PIN révoqué refusé,
#   verrouillage par administrateur ; aucun PIN en clair, ni au serveur ni sur la borne.
# PINS_ESSAI : exemple « pins-essai » (serveur/passerelle/examples).
SOCKET=$W/cles/sockets/console/socket

poser_en_ligne() { # disque de la borne monté sur $W/rw
    cat > "$W/rw/etc/systemd/system/diag-en-ligne.service" <<'FIN'
[Service]
Type=simple
ExecStart=/bin/bash -c 'while :; do { date -u; systemctl is-active barbacane-agent nftables systemd-networkd; ip -4 -br addr; nft list ruleset; ss -tnp; cat /run/barbacane-agent/etat.json; ls -l /var/lib/barbacane-agent; systemctl show barbacane-agent -p IPAddressAllow -p IPAddressDeny -p User -p CapabilityBoundingSet; for c in "10.0.2.2/22" "10.0.2.2/43117" "10.0.2.3/53"; do if timeout 5 bash -c "echo > /dev/tcp/${c%%/*}/${c##*/}" 2>/dev/null; then echo "SORTIE root vers $c : OUVERTE"; else echo "SORTIE root vers $c : bloquée"; fi; done; journalctl -b -u barbacane-agent --no-pager | tail -n 20; } > /var/log/diag-en-ligne.tmp 2>&1; mv /var/log/diag-en-ligne.tmp /var/log/diag-en-ligne.txt; sleep 20; done'
[Install]
WantedBy=multi-user.target
FIN
    sed -i "s|10.0.2.2/43117|10.0.2.2/$PS|" "$W/rw/etc/systemd/system/diag-en-ligne.service"
    ln -sf ../diag-en-ligne.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-en-ligne.service"
    # Rapport de passage (test uniquement) : une fois l'agent connecté, un rapport d'analyse
    # factice (1 EICAR, 1 sain) est placé là où l'analyseur écrit, puis l'op « serveur_passage »
    # est envoyée à admind comme le ferait l'interface (perl-base : pas de socat sur la borne).
    PASSAGE=$(cat /proc/sys/kernel/random/uuid)
    cat > "$W/rw/usr/local/sbin/diag-passage.sh" <<FIN
#!/bin/bash
id=$PASSAGE
until grep -q '"mode": "connectee"' /run/barbacane-agent/etat.json 2>/dev/null; do sleep 10; done
install -d -m 0750 /var/lib/barbacane/rapports
r=/var/lib/barbacane/rapports/20261121-\$id.json
printf '%s' '{"id":"'\$id'","status":"scanned","files":[{"size":68,"sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","verdict":"INFECTED","signature":"Eicar-Test-Signature"},{"size":6,"sha256":"e1f6f3b4a1f1e0b7a2d3b9f4a6b9b5f1a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5","verdict":"CLEAN","signature":null}]}' > "\$r"
req='{"op":"serveur_passage","id":"'\$id'","vendorid":1921,"productid":21889,"serial":"4C530001"}'
perl -MIO::Socket::UNIX -e '\$s = IO::Socket::UNIX->new(Peer => "/run/barbacane/admin.sock") or die "socket : \$!"; print \$s \$ARGV[0], "\\n"; print scalar <\$s>' "\$req" > /var/log/diag-passage.txt 2>&1
ls -l /var/lib/barbacane-agent >> /var/log/diag-passage.txt 2>&1
FIN
    chmod 755 "$W/rw/usr/local/sbin/diag-passage.sh"
    cat > "$W/rw/etc/systemd/system/diag-passage.service" <<'FIN'
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/diag-passage.sh
[Install]
WantedBy=multi-user.target
FIN
    ln -sf ../diag-passage.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-passage.service"
    cat > "$W/rw/usr/local/sbin/diag-admin.sh" <<'FIN'
#!/bin/bash
# Scénario PIN nominatifs (test uniquement) : op d'admind comme l'interface, résultats dans
# /var/log/diag-admin.txt (jetons masqués, aucun PIN écrit).
exec > /var/log/diag-admin.txt 2>&1
op() { perl -MIO::Socket::UNIX -e '$s = IO::Socket::UNIX->new(Peer => "/run/barbacane/admin.sock") or die "socket : $!"; print $s $ARGV[0], "\n"; print scalar <$s>' "$1"; }
jeton() { sed -n 's/.*"token":"\([0-9a-f]*\)".*/\1/p' <<<"$1"; }
P=/var/lib/barbacane-agent/pins-administrateurs.json
attendre() { for _ in $(seq 240); do if eval "$1"; then return 0; fi; sleep 5; done; echo "DÉLAI : $1"; return 1; }
res() { if [ "$2" = 0 ]; then echo "RESULTAT $1 OK"; else echo "RESULTAT $1 KO"; fi; }
attendre 'grep -q "\"mode\": \"connectee\"" /run/barbacane-agent/etat.json'
# 1. Transition : aucun PIN nominatif reçu, PIN partagé (posé à la première saisie).
s=$(op '{"op":"status"}'); r=$(op '{"op":"login","pin":"135790"}'); t=$(jeton "$r")
grep -q '"pin_mode":"transition"' <<<"$s" && [ -n "$t" ]; res transition $?
op "{\"op\":\"logout\",\"token\":\"$t\"}" >/dev/null
# 2. PIN nominatifs publiés par le serveur : ancien PIN refusé.
attendre 'grep -q "\"bob\"" $P'
s=$(op '{"op":"status"}'); r=$(op '{"op":"login","pin":"135790"}')
grep -q '"pin_mode":"nominatif"' <<<"$s" && grep -q '"error"' <<<"$r" && [ ! -e /var/lib/barbacane/admin/pin ]; res partage_refuse $?
# 3. alice : mauvais PIN refusé, bon PIN accepté, action à son nom.
r1=$(op '{"op":"login","identifiant":"alice","pin":"502818"}')
r=$(op '{"op":"login","identifiant":"alice","pin":"502817"}'); t=$(jeton "$r")
r2=$(op "{\"op\":\"set_preferences\",\"token\":\"$t\",\"theme\":\"nuit\"}")
op "{\"op\":\"logout\",\"token\":\"$t\"}" >/dev/null
grep -q '"error"' <<<"$r1" && grep -q '"administrateur":"alice"' <<<"$r" && grep -q '"message"' <<<"$r2"; res alice $?
# 4. bob accepté, puis révoqué par le serveur : refusé.
r=$(op '{"op":"login","identifiant":"bob","pin":"730194"}'); t=$(jeton "$r")
[ -n "$t" ]; res bob $?
op "{\"op\":\"logout\",\"token\":\"$t\"}" >/dev/null
attendre '! grep -q "\"bob\"" $P'
r=$(op '{"op":"login","identifiant":"bob","pin":"730194"}')
grep -q '"error"' <<<"$r"; res revoque_refuse $?
# 5. Verrouillage d'alice après 5 échecs : même le bon PIN est refusé.
for _ in 1 2 3 4; do op '{"op":"login","identifiant":"alice","pin":"000000"}' >/dev/null; done
r1=$(op '{"op":"login","identifiant":"alice","pin":"000000"}'); r=$(op '{"op":"login","identifiant":"alice","pin":"502817"}')
echo "$r1"; echo "$r"
grep -q 'verrouill' <<<"$r1" && grep -q 'verrouill' <<<"$r"; res verrouillage $?
ls -l /var/lib/barbacane-agent
echo FIN-ADMIN
FIN
    chmod 755 "$W/rw/usr/local/sbin/diag-admin.sh"
    cat > "$W/rw/etc/systemd/system/diag-admin.service" <<'FIN'
[Service]
Type=simple
ExecStart=/usr/local/sbin/diag-admin.sh
[Install]
WantedBy=multi-user.target
FIN
    ln -sf ../diag-admin.service "$W/rw/etc/systemd/system/multi-user.target.wants/diag-admin.service"
}

jouer_en_ligne() { # borne démarrée avec le réseau
    local A m recu
    recu=0
    for _ in $(seq 30); do
        if grep -qs "$PASSAGE" "$W/registre/passages/index.jsonl"; then recu=1; break; fi
        sleep 10
    done
    if [ "$recu" = 1 ]; then
        grep "$PASSAGE" "$W/registre/passages/index.jsonl"
        ok "rapport de passage $PASSAGE reçu par le serveur"
        if grep -rqs 'Eicar\|20261121-' "$W/registre/passages/"; then
            echec "nom de fichier ou signature transmis au serveur"
        else ok "aucun nom de fichier ni nom de menace côté serveur"; fi
    else echec "aucun rapport de passage reçu"; fi
    A=$W/registre/audit.jsonl
    attendre_audit() { # MOTIF : 20 min au plus
        for _ in $(seq 120); do grep -qs -- "$1" "$A" && return 0; sleep 10; done
        echec "délai dépassé, absent du journal d'audit : $1"; return 1
    }
    echo "== PIN nominatifs (v2.6.0)"
    if attendre_audit '"administrateur":"pin-partage","action":"connexion","resultat":"reussite"'; then
        ok "transition : connexion par le PIN partagé rapportée au serveur (« pin-partage »)"
        "$PINS_ESSAI" "$W/registre" "$SOCKET" 1 alice:502817 bob:730194 && echo "publication : alice, bob (version 1)"
    fi
    if attendre_audit '"administrateur":"bob","action":"connexion","resultat":"reussite"'; then
        "$PINS_ESSAI" "$W/registre" "$SOCKET" 2 alice:502817 && echo "publication : bob révoqué (version 2)"
    fi
    attendre_audit '"administrateur":"alice","action":"connexion_verrouillee","resultat":"echec"' || true
    sleep 70   # dernier battement : événements restants transmis
    for m in '"administrateur":"pin-partage","action":"pin_partage_retire","resultat":"reussite"' \
             '"administrateur":"alice","action":"connexion","resultat":"echec"' \
             '"administrateur":"alice","action":"connexion","resultat":"reussite"' \
             '"administrateur":"alice","action":"set_preferences","resultat":"reussite"' \
             '"administrateur":"alice","action":"logout","resultat":"reussite"' \
             '"administrateur":"bob","action":"connexion","resultat":"reussite"' \
             '"administrateur":"inconnu","action":"connexion","resultat":"echec"' \
             '"administrateur":"alice","action":"connexion_verrouillee","resultat":"echec"'; do
        if grep -q -- "\"administration_borne\":{\"borne\":\"[0-9a-f-]*\",$m" "$A"; then ok "journal d'audit du serveur : $m"
        else echec "journal d'audit du serveur : $m absent"; fi
    done
    if grep -rqs -e 502817 -e 730194 -e 135790 "$W/registre"; then echec "PIN en clair côté serveur"
    else ok "aucun PIN en clair côté serveur (registre, journal)"; fi
}

inspecter_en_ligne() { # disque de la borne éteinte monté sur $W/rw
    local d c e k J
    cp "$W/rw/var/log/diag-en-ligne.txt" "$W/diag-en-ligne.txt" || true
    cat "$W/diag-en-ligne.txt" || true
    cp "$W/rw/var/log/diag-passage.txt" "$W/diag-passage.txt" || true
    cat "$W/diag-passage.txt" || true
    cp "$W/rw/var/log/diag-admin.txt" "$W/diag-admin.txt" || true
    cat "$W/diag-admin.txt" || true
    for e in transition partage_refuse alice bob revoque_refuse verrouillage; do
        if grep -q "^RESULTAT $e OK" "$W/diag-admin.txt"; then ok "borne : $e"
        else echec "borne : $e"; fi
    done
    if grep -rqs -e 502817 -e 730194 -e 135790 "$W/rw/var/lib/barbacane" "$W/rw/var/lib/barbacane-agent"; then
        echec "PIN en clair sur la borne"
    else ok "aucun PIN en clair sur la borne (état d'admind, dossier de l'agent)"; fi
    d="$W/diag-en-ligne.txt"
    if grep -q '"mode": "connectee"' "$d"; then ok "agent connecté (etat.json)"; else echec "agent non connecté"; fi
    for c in "10.0.2.2/22" "10.0.2.2/$PS" "10.0.2.3/53"; do
        if grep -q "SORTIE root vers $c : bloquée" "$d"; then ok "sortie root vers $c bloquée"
        else echec "sortie root vers $c non bloquée"; fi
    done
    if grep -q 'IPAddressAllow=10.0.2.2/32' "$d"; then ok "service restreint à 10.0.2.2/32"; else echec "IPAddressAllow"; fi
    if grep -qE '^-rw------- .* cle\.pem$' "$d"; then ok "clé de la borne 0600"; else echec "clé de la borne"; fi
    J=(journalctl -D "$W/rw/var/log/journal" --no-pager)
    "${J[@]}" -o short -u barbacane-kiosk > "$W/kiosque.log" || true
    k=$(grep -c "Started barbacane-kiosk.service" "$W/kiosque.log" || true)
    if [ "$k" -ge 1 ] && [ "$k" -le 2 ]; then ok "interface démarrée ($k)"; else echec "interface ($k démarrages)"; fi
    rm -f "$W"/rw/etc/systemd/system/multi-user.target.wants/diag-{en-ligne,passage,admin}.service
}
