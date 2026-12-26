# shellcheck shell=bash
# Serveur Barbacane : deux comptes pour les services (v2.11.0, docs/suite/roles-separes.md), sourcé par
# configurer-serveur.sh (installation) et par maj-services.sh (mise à jour). Root, services arrêtés.
#   barbacane-svc      Console, outil barbacane-registre, export Syslog ; propriétaire du registre
#   barbacane-bornes   Liaison bornes seule (exposée au réseau des bornes) ; même groupe
# Ce fichier sert aussi de marque : l'unité de barbacane-bornes ne démarre que s'il existe (une version
# antérieure, remise par un retour arrière, lance la passerelle sous barbacane-svc).
SVC=barbacane-svc BORNES=barbacane-bornes

#   creer_compte_bornes DOSSIER
creer_compte_bornes() {
    local h=$1 debut
    id "$BORNES" >/dev/null 2>&1 || useradd --system --gid "$SVC" --no-create-home --home-dir "$h" \
        --shell /usr/sbin/nologin -c "Liaison bornes Barbacane (Podman sans root)" "$BORNES"
    if ! grep -q "^$BORNES:" /etc/subuid || ! grep -q "^$BORNES:" /etc/subgid; then
        # Après la dernière plage attribuée : jamais de recouvrement avec un autre compte.
        debut=$(cat /etc/subuid /etc/subgid | awk -F: '{ f = $2 + $3; if (f > m) m = f } END { print (m > 265536) ? m : 265536 }')
        usermod --add-subuids "$debut-$((debut + 65535))" --add-subgids "$debut-$((debut + 65535))" "$BORNES"
    fi
    install -d -o "$BORNES" -g "$SVC" -m 700 "$h" "$h/.config" "$h/.config/containers" \
        "$h/.config/containers/systemd" "$h/.config/systemd" "$h/.config/systemd/user"
    install -d -m 755 /var/lib/systemd/linger
    touch "/var/lib/systemd/linger/$BORNES"
}

# Range FICHIER dans SOUS-DOSSIER, un lien restant à sa place ; rejouable, sans instant où l'ancien
# chemin ne mène plus aux données. Un vrai fichier retrouvé à l'ancienne place (écrit par la version
# précédente après un retour arrière) est le plus récent.
ranger() { # DOSSIER FICHIER SOUS-DOSSIER (relatif à DOSSIER)
    local d=$1 f=$2 s=$3
    if [ -f "$d/$f" ] && [ ! -L "$d/$f" ]; then
        rm -f "$d/$s/.$f.neuf"
        cp -p "$d/$f" "$d/$s/.$f.neuf"
        sync "$d/$s/.$f.neuf"
        mv -fT "$d/$s/.$f.neuf" "$d/$s/$f"
    fi
    rm -f "$d/.$f.lien"
    ln -s "$s/$f" "$d/.$f.lien"
    mv -fT "$d/.$f.lien" "$d/$f"
}

# Droits du registre, fermés par défaut : la Liaison bornes n'a que ce qui est nommé ici.
droits_registre() { # DOSSIER_ETAT
    local e=$1 r=$1/registre f
    install -d -m 750 "$e" "$r" "$r/audit-segments" "$r/maj" "$r/maj/paquets" "$r/quarantaine" \
        "$r/modules-retires"
    install -d -m 700 "$r/serveur" "$r/syslog" "$r/annuaire" "$r/checkmk"
    install -d -m 710 "$r/administrateurs"
    install -d -m 770 "$r/parc" "$r/maj/suivi" "$r/passages" "$r/utilisateurs" "$r/quarantaine/elements" \
        "$r/secours" "$r/administration-bornes"
    ranger "$r" registre.json parc
    ranger "$r/maj" etat.json suivi
    ranger "$e" crl-bornes.pem registre/parc
    # Créés d'avance : la Liaison bornes ne peut rien créer dans ces dossiers.
    for f in registre.verrou journal.jsonl audit.jsonl audit.jsonl.verrou maj/etat.verrou quarantaine/verrou; do
        [ -e "$r/$f" ] || install -m 660 /dev/null "$r/$f"
    done
    chown -R -h "$SVC:$SVC" "$e"
    # Rien d'exécutable ni de lisible par d'autres ; find ne suit aucun lien.
    find "$r" -type f -exec chmod 600 {} +
    # Partagés : écrits par les deux comptes.
    find "$r/parc" "$r/maj/suivi" "$r/passages" "$r/utilisateurs" "$r/quarantaine/elements" "$r/secours" \
        "$r/administration-bornes" \( -type d -exec chmod 770 {} + \) -o \( -type f -exec chmod 660 {} + \)
    # Secrets d'avant la v2.4.0 (absents d'un serveur à TPM) : jamais ouverts.
    for f in utilisateurs/poivre-pin utilisateurs/cle-pseudonyme; do [ ! -f "$r/$f" ] || chmod 600 "$r/$f"; done
    for f in registre.verrou journal.jsonl audit.jsonl audit.jsonl.verrou maj/etat.verrou quarantaine/verrou; do
        chmod 660 "$r/$f"
    done
    # Lus par la Liaison bornes, écrits par la Console seule.
    find "$r/maj/paquets" "$r/audit-segments" "$r/modules-retires" -type f -exec chmod 640 {} +
    for f in maj/cle-bornes.pub maj/plancher.json maj/plancher.json.minisig quarantaine/etat.json \
        administrateurs/pins-bornes.json conservation.json profil; do
        [ ! -f "$r/$f" ] || chmod 640 "$r/$f"
    done
}

# Certificats et passerelle.conf (aucune clé) : lus par la Liaison bornes.
droits_pki() { # DOSSIER_PKI
    chown -R -h "$SVC:$SVC" "$1"
    chmod 750 "$1"
    find "$1" -type f -exec chmod 440 {} +
}
