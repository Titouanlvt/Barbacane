#!/bin/bash
# Cérémonie de la RACINE de la PKI de PRODUCTION Barbacane (politique-certification.md §8, décision
# de l'utilisateur du 01/12/2026) : poste HORS LIGNE démarré sur un live Debian, deux détenteurs
# présents, clés USB : deux « coffres » (clé racine chiffrée, en double exemplaire, rangés au coffre
# en deux lieux) et une clé de « transfert » (demandes du serveur, certificats signés, procès-verbal).
# Aucun jeton matériel ni HSM : la clé racine n'existe en clair qu'en mémoire (tmpfs), le temps
# de la cérémonie.
#
#   ceremonie-racine.sh initialiser NOM COFFRE1 COFFRE2 TRANSFERT
#       racine P-384 (10 ans) et CA « serveur » P-384 (3 ans) ; clés chiffrées (PKCS#8, scrypt,
#       AES-256) par une phrase en DEUX moitiés (une par détenteur) sur les deux coffres, relues
#       et vérifiées ; CRL de la racine (1 an) ; certificats publics sur TRANSFERT
#   ceremonie-racine.sh signer COFFRE TRANSFERT
#       signe les demandes du serveur (TRANSFERT/demandes : ca-bornes.csr, ca-administrateurs.csr,
#       serveur.csr, produites par « barbacane-pki demandes ») : CA intermédiaires (3 ans) par la
#       racine, certificat du serveur (1 an) par la CA serveur ; résultat dans TRANSFERT/signes
#       (racine.pem, ca-bornes.pem, ca-administrateurs.pem, serveur-chaine.pem) pour « barbacane-pki
#       deposer ». Renouvellement : même commande avec de nouvelles demandes (mêmes clés du TPM).
#   ceremonie-racine.sh revoquer COFFRE TRANSFERT racine|ca-serveur SERIE MOTIF
#       révoque une CA intermédiaire (racine) ou un certificat de serveur (ca-serveur) et publie
#       la CRL correspondante dans TRANSFERT/signes
#   ceremonie-racine.sh crl COFFRE TRANSFERT      republie les CRL (racine 1 an, CA serveur 1 an)
#
# Phrases : deux lignes sur l'entrée standard (moitié du détenteur 1 puis du détenteur 2, 12 caractères
# au moins chacune, saisies sans écho sur un terminal). DETENTEURS="Nom 1, Nom 2" (procès-verbal).
# Le poste doit n'avoir AUCUNE interface réseau autre que « lo » : refus sinon.
set -Eeuo pipefail
umask 077
export LC_ALL=C.UTF-8
VERSION_SCRIPT=2.4.0
MOTIFS="unspecified keyCompromise CACompromise affiliationChanged superseded cessationOfOperation"
PV=''
erreur() {
    echo "CÉRÉMONIE : ÉCHEC : $*" >&2
    [ -z "$PV" ] || echo "CÉRÉMONIE INTERROMPUE ($(date -u '+%H:%M:%S') UTC) : $*" >> "$PV"
    exit 1
}
CMD=${1:-}; [ $# -gt 0 ] && shift
[ -n "$CMD" ] || { sed -n '2,32p' "$0"; exit 2; }
command -v openssl >/dev/null || erreur "openssl absent du poste"

# ------------------------------------------------------------------ poste hors ligne
interfaces=$(find /sys/class/net -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null | grep -vx lo || true)
[ -z "$interfaces" ] || erreur "interface(s) réseau présente(s) : $interfaces — retirer la carte ou la désactiver dans le micrologiciel"
[ -z "$(ip route 2>/dev/null)" ] || erreur "route réseau présente"

# Mémoire seulement (tmpfs) pour les clés en clair.
T=$(mktemp -d -p /dev/shm ceremonie.XXXXXX)
nettoyer() { find "$T" -type f -exec shred -u -z {} + 2>/dev/null; rm -rf "$T"; }
trap nettoyer EXIT
phrases() { # → $T/phrase (fichier en mémoire, jamais sur un support)
    local p1 p2
    if [ -t 0 ]; then
        read -rsp "Moitié de phrase du détenteur 1 : " p1; echo
        read -rsp "Moitié de phrase du détenteur 2 : " p2; echo
    else
        IFS= read -r p1 || true; IFS= read -r p2 || true
    fi
    [ "${#p1}" -ge 12 ] && [ "${#p2}" -ge 12 ] || erreur "chaque moitié de phrase : 12 caractères au moins"
    printf '%s|%s' "$p1" "$p2" > "$T/phrase"
}
empreinte() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
pv() { echo "$*" >> "$PV"; echo "$*"; }

conf() { # configuration openssl (profils de la politique de certification §3)
    cat > "$T/openssl.cnf" <<FIN
[ ca ]
default_ca = ca_choisie
[ ca_choisie ]
dir = \$ENV::CA_DIR
database = \$dir/index.txt
new_certs_dir = \$dir/emis
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha384
default_crl_days = 365
policy = politique
unique_subject = no
copy_extensions = none
[ politique ]
commonName = supplied
organizationName = supplied
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = inutilise
[ v3_racine ]
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[ v3_ca_bornes ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
nameConstraints = critical, permitted;DNS:.bornes.barbacane.invalid
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ v3_ca_serveur ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
nameConstraints = critical, permitted;DNS:passerelle.barbacane.invalid
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ v3_ca_administrateurs ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ v3_serveur ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = \$ENV::SAN
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ crl_ext ]
authorityKeyIdentifier = keyid:always
FIN
    export OPENSSL_CONF="$T/openssl.cnf" SAN="DNS:inutilise.invalid" CA_DIR="$T"
}
nouvelle_base() { mkdir -p "$1/emis"; : > "$1/index.txt"; openssl rand -hex 16 > "$1/serial"; echo 01 > "$1/crlnumber"; }
chiffrer() { # CLÉ_CLAIRE SORTIE
    openssl pkcs8 -topk8 -in "$1" -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 16 -v2 aes-256-cbc \
        -passout "file:$T/phrase" -out "$2"
}
dechiffrer() { # CLÉ_CHIFFRÉE SORTIE (tmpfs)
    openssl pkcs8 -in "$1" -passin "file:$T/phrase" -out "$2" 2>/dev/null \
        || erreur "déchiffrement de $(basename "$1") impossible (phrase erronée ou support abîmé)"
}
meme_cle() { # CLÉ CERTIFICAT
    [ "$(openssl pkey -in "$1" -pubout -outform DER | sha256sum)" = "$(openssl x509 -in "$2" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum)" ]
}
debut_pv() { # TRANSFERT ACTION
    mkdir -p "$1/proces-verbaux"
    PV="$1/proces-verbaux/pv-$(date -u +%Y%m%dT%H%M%SZ)-$2.txt"
    : > "$PV"
    pv "PROCÈS-VERBAL DE CÉRÉMONIE — PKI Barbacane de PRODUCTION — $2"
    pv "Date (UTC) : $(date -u '+%Y-%m-%d %H:%M:%S')    script ceremonie-racine.sh $VERSION_SCRIPT (SHA-256 $(sha256sum "$0" | cut -d' ' -f1))"
    pv "Détenteurs présents : ${DETENTEURS:-« à compléter à la main »}"
    pv "Poste : $(uname -srm), démarrage : $(tr -d '\0' < /proc/cmdline | cut -c1-160)"
    pv "Contrôles du poste : aucune interface réseau hors « lo », aucune route ; clés en clair en mémoire seulement ($T, tmpfs)"
    pv "$(openssl version)"
}
fin_pv() {
    pv ""
    pv "Signatures des détenteurs :     1. ______________________     2. ______________________"
    pv "Fin de la cérémonie : mémoire effacée (shred), poste à éteindre ; coffres rangés en deux lieux."
    sha256sum "$PV" | cut -d' ' -f1 > "$PV.sha256"
}
copier_base() { # SOURCE CIBLE : base des CA (publique) synchronisée
    rm -rf "$2/base"; cp -a "$1/base" "$2/base"
}

case "$CMD" in
initialiser)
    [ $# = 4 ] || erreur "initialiser NOM COFFRE1 COFFRE2 TRANSFERT"
    NOM=$1 C1=$2 C2=$3 X=$4
    [[ "$NOM" =~ ^[A-Za-z0-9\ ._-]{1,40}$ ]] || erreur "NOM : 1 à 40 caractères (lettres, chiffres, espace . _ -)"
    grep -qi test <<<"$NOM" && erreur "NOM : « TEST » est réservé à la PKI de test (refusée en production)"
    for d in "$C1" "$C2" "$X"; do [ -d "$d" ] && [ -w "$d" ] || erreur "$d : support monté en écriture attendu"; done
    [ "$(stat -c %d "$C1")" != "$(stat -c %d "$C2")" ] || erreur "les deux coffres doivent être deux supports distincts"
    for d in "$C1" "$C2"; do [ ! -e "$d/racine.cle.chiffree.pem" ] || erreur "$d contient déjà une racine"; done
    debut_pv "$X" initialisation; phrases; conf
    mkdir -p "$T/base/racine" "$T/base/ca-serveur" "$X/signes"
    nouvelle_base "$T/base/racine"; nouvelle_base "$T/base/ca-serveur"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out "$T/racine.cle.pem"
    openssl req -new -x509 -sha384 -days 3650 -key "$T/racine.cle.pem" -extensions v3_racine \
        -subj "/CN=Racine Barbacane $NOM/O=Barbacane" -out "$T/racine.pem"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out "$T/ca-serveur.cle.pem"
    openssl req -new -sha384 -key "$T/ca-serveur.cle.pem" -subj "/CN=CA serveur Barbacane $NOM/O=Barbacane" -out "$T/ca-serveur.csr"
    CA_DIR="$T/base/racine" openssl ca -batch -notext -keyfile "$T/racine.cle.pem" -cert "$T/racine.pem" \
        -extensions v3_ca_serveur -days 1095 -in "$T/ca-serveur.csr" -out "$T/ca-serveur.pem" 2>/dev/null
    CA_DIR="$T/base/racine" openssl ca -gencrl -keyfile "$T/racine.cle.pem" -cert "$T/racine.pem" -crldays 365 \
        -crlexts crl_ext -out "$T/crl-racine.pem" 2>/dev/null
    CA_DIR="$T/base/ca-serveur" openssl ca -gencrl -keyfile "$T/ca-serveur.cle.pem" -cert "$T/ca-serveur.pem" -crldays 365 \
        -crlexts crl_ext -out "$T/crl-ca-serveur.pem" 2>/dev/null
    chiffrer "$T/racine.cle.pem" "$T/racine.cle.chiffree.pem"
    chiffrer "$T/ca-serveur.cle.pem" "$T/ca-serveur.cle.chiffree.pem"
    for d in "$C1" "$C2"; do
        cp "$T/racine.cle.chiffree.pem" "$T/ca-serveur.cle.chiffree.pem" "$T/racine.pem" "$T/ca-serveur.pem" "$d/"
        copier_base "$T" "$d"
        sync -f "$d" 2>/dev/null || sync
    done
    # Relecture de CHAQUE coffre : déchiffrement et correspondance avec les certificats.
    for d in "$C1" "$C2"; do
        dechiffrer "$d/racine.cle.chiffree.pem" "$T/relu-r.pem"; dechiffrer "$d/ca-serveur.cle.chiffree.pem" "$T/relu-s.pem"
        if ! { meme_cle "$T/relu-r.pem" "$d/racine.pem" && meme_cle "$T/relu-s.pem" "$d/ca-serveur.pem"; }; then
            erreur "$d : relecture différente de l'original"
        fi
        shred -u -z "$T/relu-r.pem" "$T/relu-s.pem"
        pv "Coffre $d : clés relues et vérifiées (racine.cle.chiffree.pem SHA-256 $(sha256sum "$d/racine.cle.chiffree.pem" | cut -d' ' -f1))"
    done
    cp "$T/racine.pem" "$T/ca-serveur.pem" "$T/crl-racine.pem" "$T/crl-ca-serveur.pem" "$X/signes/"
    pv ""
    pv "Racine : CN=Racine Barbacane $NOM, O=Barbacane ; ECDSA P-384 ; 10 ans"
    pv "EMPREINTE SHA-256 DE LA RACINE (à lire à voix haute, à publier hors bande) : $(empreinte "$T/racine.pem")"
    pv "CA serveur : $(empreinte "$T/ca-serveur.pem") (3 ans, nameConstraints : DNS passerelle.barbacane.invalid)"
    pv "CRL de la racine : 1 an ($(openssl crl -in "$T/crl-racine.pem" -noout -nextupdate))"
    pv "Clés chiffrées : PKCS#8, scrypt (N=2^14, r=8, p=16 : 16 Mio, coût équivalent à N=2^18 ; limite mémoire d’openssl), AES-256-CBC ; phrase en deux moitiés (une par détenteur)"
    fin_pv
    ;;
signer)
    [ $# = 2 ] || erreur "signer COFFRE TRANSFERT"
    CF=$1 X=$2
    for f in racine.cle.chiffree.pem ca-serveur.cle.chiffree.pem racine.pem ca-serveur.pem base/racine/index.txt; do
        [ -f "$CF/$f" ] || erreur "coffre $CF incomplet ($f)"
    done
    for f in ca-bornes ca-administrateurs serveur; do [ -f "$X/demandes/$f.csr" ] || erreur "$X/demandes/$f.csr absent"; done
    debut_pv "$X" signature; phrases; conf
    cp -a "$CF/base" "$T/base"
    dechiffrer "$CF/racine.cle.chiffree.pem" "$T/racine.cle.pem"
    dechiffrer "$CF/ca-serveur.cle.chiffree.pem" "$T/ca-serveur.cle.pem"
    if ! { meme_cle "$T/racine.cle.pem" "$CF/racine.pem" && meme_cle "$T/ca-serveur.cle.pem" "$CF/ca-serveur.pem"; }; then
        erreur "clés du coffre ≠ certificats"
    fi
    pv "Racine utilisée : $(empreinte "$CF/racine.pem")"
    for c in ca-bornes ca-administrateurs serveur; do
        f="$X/demandes/$c.csr"
        openssl req -in "$f" -noout -verify 2>/dev/null || erreur "$c.csr : signature invalide"
        courbe=$(openssl req -in "$f" -noout -text | sed -n 's/.*NIST CURVE: //p')
        case "$c:$courbe" in ca-*:P-384|serveur:P-256) ;; *) erreur "$c.csr : courbe ${courbe:-?} inattendue (CA : P-384, serveur : P-256, D6)" ;; esac
        pv "Demande $c : SHA-256 de la clé publique $(openssl req -in "$f" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)"
    done
    [ ! -f "$X/demandes/empreintes-cles.txt" ] || pv "Empreintes annoncées par le serveur : $(tr '\n' ';' < "$X/demandes/empreintes-cles.txt")"
    sujet() { openssl req -in "$1" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= //p' | head -1; }
    mkdir -p "$X/signes"
    for c in ca-bornes ca-administrateurs; do
        cn=$(sujet "$X/demandes/$c.csr"); [[ "$cn" =~ ^[A-Za-z0-9\ ._:-]{1,64}$ ]] || erreur "$c : nom commun refusé"
        grep -qi test <<<"$cn" && erreur "$c : « TEST » refusé en production"
        CA_DIR="$T/base/racine" openssl ca -batch -notext -keyfile "$T/racine.cle.pem" -cert "$CF/racine.pem" \
            -extensions "v3_${c//-/_}" -days 1095 -subj "/CN=$cn/O=Barbacane" -in "$X/demandes/$c.csr" -out "$X/signes/$c.pem" 2>/dev/null
        pv "$c : CN=$cn ; 3 ans ; série $(openssl x509 -in "$X/signes/$c.pem" -noout -serial | cut -d= -f2) ; $(empreinte "$X/signes/$c.pem")"
    done
    san=$(openssl req -in "$X/demandes/serveur.csr" -noout -text | sed -n '/X509v3 Subject Alternative Name/{n;p;}' \
        | tr -d ' ' | sed 's/IPAddress:/IP:/g' || true)
    [ -n "$san" ] && [[ "$san" =~ ^[A-Za-z0-9.:,-]+$ ]] || erreur "serveur.csr : noms (SAN) absents ou refusés"
    cn=$(sujet "$X/demandes/serveur.csr"); [[ "$cn" =~ ^[A-Za-z0-9\ ._:-]{1,64}$ ]] || erreur "serveur : nom commun refusé"
    SAN=$san CA_DIR="$T/base/ca-serveur" openssl ca -batch -notext -keyfile "$T/ca-serveur.cle.pem" -cert "$CF/ca-serveur.pem" \
        -extensions v3_serveur -days 365 -md sha384 -subj "/CN=$cn/O=Barbacane" -in "$X/demandes/serveur.csr" -out "$T/serveur.pem" 2>/dev/null
    cat "$T/serveur.pem" "$CF/ca-serveur.pem" > "$X/signes/serveur-chaine.pem"
    cp "$CF/racine.pem" "$X/signes/racine.pem"
    openssl verify -CAfile "$CF/racine.pem" -untrusted "$CF/ca-serveur.pem" "$T/serveur.pem" >/dev/null || erreur "chaîne du serveur invalide"
    for c in ca-bornes ca-administrateurs; do openssl verify -CAfile "$CF/racine.pem" "$X/signes/$c.pem" >/dev/null || erreur "$c invalide"; done
    pv "serveur : CN=$cn ; noms $san ; 1 an ; série $(openssl x509 -in "$T/serveur.pem" -noout -serial | cut -d= -f2)"
    copier_base "$T" "$CF"; sync -f "$CF" 2>/dev/null || sync
    pv "Base des CA mise à jour sur le coffre $CF : recopier le dossier « base » sur le second coffre."
    pv "Sur le serveur : sudo barbacane-pki deposer <clé de transfert>/signes"
    fin_pv
    ;;
revoquer|crl)
    if [ "$CMD" = revoquer ]; then
        [ $# = 5 ] || erreur "revoquer COFFRE TRANSFERT racine|ca-serveur SERIE MOTIF"
        CF=$1 X=$2 QUI=$3 SERIE=$4 MOTIF=$5
        case "$QUI" in racine|ca-serveur) ;; *) erreur "racine ou ca-serveur" ;; esac
        [[ "$SERIE" =~ ^[0-9A-Fa-f]{2,40}$ ]] || erreur "série hexadécimale attendue"
        grep -qw -- "$MOTIF" <<<"$MOTIFS" || erreur "motif : $MOTIFS"
    else
        [ $# = 2 ] || erreur "crl COFFRE TRANSFERT"
        CF=$1 X=$2
    fi
    debut_pv "$X" "$CMD"; phrases; conf
    cp -a "$CF/base" "$T/base"
    dechiffrer "$CF/racine.cle.chiffree.pem" "$T/racine.cle.pem"
    dechiffrer "$CF/ca-serveur.cle.chiffree.pem" "$T/ca-serveur.cle.pem"
    mkdir -p "$X/signes"
    if [ "$CMD" = revoquer ]; then
        cle="$T/$QUI.cle.pem"; cert="$CF/$QUI.pem"
        f=$(find "$T/base/$QUI/emis" -iname "$SERIE.pem" | head -1)
        [ -n "$f" ] || erreur "série $SERIE inconnue de $QUI"
        CA_DIR="$T/base/$QUI" openssl ca -keyfile "$cle" -cert "$cert" -revoke "$f" -crl_reason "$MOTIF" 2>/dev/null
        pv "Révocation par $QUI : série $SERIE, motif $MOTIF"
    fi
    for q in racine ca-serveur; do
        CA_DIR="$T/base/$q" openssl ca -gencrl -keyfile "$T/$q.cle.pem" -cert "$CF/$q.pem" -crldays 365 -crlexts crl_ext \
            -out "$X/signes/crl-$q.pem" 2>/dev/null
        pv "CRL $q publiée : $(openssl crl -in "$X/signes/crl-$q.pem" -noout -nextupdate) ; $(grep -c '^R' "$T/base/$q/index.txt" || true) révocation(s)"
    done
    copier_base "$T" "$CF"; sync -f "$CF" 2>/dev/null || sync
    fin_pv
    ;;
*)
    sed -n '2,32p' "$0"; exit 2
    ;;
esac
