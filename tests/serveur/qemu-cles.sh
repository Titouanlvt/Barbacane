# shellcheck shell=bash
# shellcheck disable=SC2015 # « test && ok || echec » : ok ne peut pas échouer
# Parcours v2.4.0 du banc QEMU serveur (sourcé par tests/serveur/qemu-serveur.sh après le parcours
# journal : console série en root, borne de test enrôlée, sauvegardes faites) : clés du serveur dans
# le TPM (swtpm), aucune clé privée en fichier sur tout le disque installé, signatures faites par le
# TPM, passerelle sans accès à la CA (socket de son rôle seulement), émission journalisée par le
# service des clés, journal d'audit vérifiable avec la clé du TPM, refus de la PKI de TEST en
# production. Variables : W, PKI, racine(), SORTIE, RC (qemu-journal.sh).

parcours_cles() {
    local CL=/usr/local/sbin/barbacane-cles CONF=/etc/barbacane-cles/cles.conf
    local R=/var/lib/barbacane-serveur/svc/etat/registre
    # 1. Recherche sur TOUT le disque installé (hors pseudo-systèmes de fichiers).
    racine "grep -rIlE -- '-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----' / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude-dir=run 2>/dev/null; true" 900
    cp "$SORTIE" "$W/recherche-cles-privees.txt"
    # /root/coffre : clé de SAUVEGARDE créée par le banc (parcours journal) pour pouvoir relire les
    # sauvegardes ; en exploitation, elle n'est jamais sur le serveur (poste hors ligne, coffre).
    local hors_usr; hors_usr=$(grep -v '^/usr/' "$SORTIE" | grep -v '^/root/coffre/destinataire\.cle\.pem$' || true)
    [ "$RC" = 0 ] && [ -z "$hors_usr" ] \
        && ok "aucune clé privée en fichier sur le disque installé (recherche sur /, $(grep -c '^/usr/' "$SORTIE" || true) fichier(s) d'exemple de paquets sous /usr, voir recherche-cles-privees.txt)" \
        || echec "clé privée en fichier : $hors_usr (code $RC)"
    racine "ls -la $R/utilisateurs $R/quarantaine $R/syslog /etc/barbacane-serveur/audit /etc/barbacane-serveur/sauvegarde /var/lib/barbacane-serveur/svc/pki /var/lib/barbacane-serveur/svc/web 2>&1"
    cp "$SORTIE" "$W/fichiers-secrets.txt"
    grep -qE 'poivre-pin|cle-pseudonyme|cle-quarantaine|client\.cle\.pem|cle-audit\.pem|signature\.cle\.pem|cle-ca|[^-]cle\.pem' "$SORTIE" \
        && echec "secret de la 2.3.0 encore en fichier : $(grep -E 'poivre|pseudonyme|cle-' "$SORTIE" | tr '\n' ' ')" \
        || ok "aucun secret en fichier (poivre des PIN, pseudonymes, quarantaine, audit, sauvegarde, TLS, CA)"
    # 2. Clés dans le TPM.
    racine "$CL etat $CONF"
    cp "$SORTIE" "$W/etat-cles.txt"
    local n_tpm n_scel
    n_tpm=$(grep -cP '^(serveur|ca-bornes|ca-administrateurs|audit|sauvegarde|syslog-client|secours)\tTpm\t' "$SORTIE" || true)
    n_scel=$(grep -cP '^(pseudonyme|poivre-pin|quarantaine)\tScellee\t' "$SORTIE" || true)
    [ "$n_tpm" = 7 ] && [ "$n_scel" = 3 ] && grep -q 'moteur tpm' "$SORTIE" && grep -qP '^secours\tTpm\tNeeDansLeTpm' "$SORTIE" \
        && ok "10 clés dans le TPM : 6 de signature (TLS, CA bornes et administrateurs reprises de la PKI de TEST ; audit, sauvegarde, Syslog nées dans le TPM), clé d'échange des clés de secours des bornes née dans le TPM (v2.5.0), 3 secrets scellés" \
        || echec "clés du TPM : $(tr '\n' ' ' < "$SORTIE")"
    grep -qP '^audit\tTpm\tNeeDansLeTpm' "$SORTIE" && ok "clé d'audit née dans le TPM (non exportable)" || echec "clé d'audit : $(grep audit "$SORTIE")"
    racine "ps -o user:20=,args= -C barbacane-cles; ls -l /dev/tpmrm0; ls -ld /run/barbacane-cles/*/socket"
    grep -q '^barbacane-cles .*barbacane-cles servir' "$SORTIE" && ok "service des clés exécuté par le compte dédié barbacane-cles" \
        || echec "service des clés : $(head -2 "$SORTIE")"
    # 3. Signatures faites par le TPM : poignées de main TLS, émission, CRL, audit.
    racine "journalctl -q -o cat -u barbacane-cles | grep -E 'signatures TLS|émission borne|CRL|REFUS' | tail -n 12"
    cp "$SORTIE" "$W/journal-cles.txt"
    grep -q 'signatures TLS' "$SORTIE" && ok "poignées de main TLS signées par le service des clés : $(grep 'signatures TLS' "$SORTIE" | tail -1 | sed 's/.*signatures/signatures/')" \
        || echec "aucune signature TLS par le service des clés"
    grep -q 'rôle=console.*émission borne série=' "$SORTIE" \
        && ok "enrôlement de la borne de test signé par la CA émettrice du service des clés, journalisé : $(grep 'émission borne' "$SORTIE" | head -1 | sed 's/.*rôle=/rôle=/')" \
        || echec "émission de la borne non vue dans le journal du service des clés"
    racine "diff <($CL publique $CONF audit) /etc/barbacane-serveur/audit/cle-audit.pub && barbacane-audit verifier $R/audit.jsonl /etc/barbacane-serveur/audit/cle-audit.pub"
    [ "$RC" = 0 ] && grep -q 'Journal intègre' "$SORTIE" \
        && ok "journal d'audit vérifié avec la clé publique du TPM : $(grep 'Journal intègre' "$SORTIE")" || echec "journal d'audit : $(head -3 "$SORTIE")"
    # 4. Passerelle : aucune clé, socket de son rôle seulement ; émission refusée.
    racine "cd / && runuser -u barbacane-bornes -- env XDG_RUNTIME_DIR=/run/user/\$(id -u barbacane-bornes) podman inspect -f '{{range .Mounts}}{{.Source}}={{.Destination}} {{end}}' barbacane-passerelle"
    grep -q '/run/barbacane-cles/passerelle=/cles' "$SORTIE" && ! grep -q 'console' "$SORTIE" \
        && ok "conteneur de la passerelle : seule la socket « passerelle » du service des clés est montée" \
        || echec "montages de la passerelle : $(cat "$SORTIE")"
    racine "cd /tmp && openssl ecparam -name prime256v1 -genkey -noout -out b.cle && openssl req -new -key b.cle -sha256 -subj /CN=b -out b.csr && chmod 644 b.csr && runuser -u barbacane-bornes -- $CL essai-emission /run/barbacane-cles/passerelle/socket /tmp/b.csr; echo code=\$?; rm -f b.cle b.csr"
    grep -q 'non permise' "$SORTIE" && grep -q 'code=1' "$SORTIE" \
        && ok "socket « passerelle » : émission d'un certificat de borne REFUSÉE (la passerelle n'a pas accès à la CA)" \
        || echec "socket passerelle : $(cat "$SORTIE")"
    racine "$CL appel /run/barbacane-cles/racine/socket '{\"op\":\"signer\",\"cle\":\"ca-bornes\",\"message\":\"00\"}'; runuser -u barbacane-svc -- $CL appel /run/barbacane-cles/racine/socket '{\"op\":\"etat\"}'; echo fin"
    grep -q 'non permise' "$SORTIE" && grep -q 'compte non admis' "$SORTIE" \
        && ok "aucune signature brute par une clé de CA ; socket « racine » refusée au compte des services" \
        || echec "rôles du service des clés : $(cat "$SORTIE")"
    # Rôles séparés (v2.11.0) : chaque compte n'a que sa socket ; la Liaison bornes ne lit ni les comptes ni la Console.
    racine "runuser -u barbacane-bornes -- $CL appel /run/barbacane-cles/console/socket '{\"op\":\"etat\"}'; runuser -u barbacane-svc -- $CL appel /run/barbacane-cles/passerelle/socket '{\"op\":\"etat\"}'; for f in $R/administrateurs/comptes.json $R/serveur /var/lib/barbacane-serveur/svc/web; do runuser -u barbacane-bornes -- test -r \$f && echo LISIBLE \$f; done; runuser -u barbacane-bornes -- touch $R/essai && echo ECRIT; echo fin"
    [ "$(grep -c 'compte non admis' "$SORTIE")" = 2 ] && ! grep -q 'LISIBLE\|ECRIT' "$SORTIE" \
        && ok "rôles séparés : sockets refusées d'un compte à l'autre, comptes et Console illisibles par la Liaison bornes" \
        || echec "rôles séparés : $(cat "$SORTIE")"
    # 5. Production : la PKI de TEST est refusée au démarrage (puis retour au mode test).
    racine "sed -i 's/^mode = test\$/mode = production/' $CONF && systemctl restart barbacane-cles; sleep 4; systemctl is-active barbacane-cles; journalctl -q -o cat -u barbacane-cles -n 30 | grep -m1 'PKI de TEST'; sed -i 's/^mode = production\$/mode = test/' $CONF && systemctl reset-failed barbacane-cles; systemctl restart barbacane-cles; sleep 3; systemctl is-active barbacane-cles"
    cp "$SORTIE" "$W/production-refus.txt"
    grep -q 'PKI de TEST' "$SORTIE" && [ "$(tail -n 1 "$SORTIE")" = active ] \
        && ok "mode production : service des clés refusé avec la CA de la PKI de TEST ($(grep -m1 'PKI de TEST' "$SORTIE" | cut -c1-120)) ; mode test rétabli" \
        || echec "refus de la PKI de TEST en production : $(tr '\n' ' ' < "$SORTIE")"
    # 6. Sauvegarde signée par le TPM (format 2), vérifiée avec la clé publique consignée.
    racine "mount /dev/vdb /mnt/support 2>/dev/null; barbacane-sauvegarde creer --destination /mnt/support >/dev/null && a=\$(ls -t /mnt/support/*.cms | head -1) && barbacane-sauvegarde verifier --archive \$a --cle-privee /root/coffre/destinataire.cle.pem --signataire /etc/barbacane-serveur/sauvegarde/signature.pub; umount /mnt/support" 300
    grep -q 'archive authentique et intègre' "$SORTIE" \
        && ok "sauvegarde signée par la clé du TPM (format 2), vérifiée avec signature.pub : $(grep 'authentique' "$SORTIE")" \
        || echec "sauvegarde format 2 : $(tail -3 "$SORTIE")"
}
