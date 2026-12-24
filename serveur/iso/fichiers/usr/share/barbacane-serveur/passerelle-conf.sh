# shellcheck shell=bash
# Serveur Barbacane : génération de passerelle.conf (sourcé par configurer-serveur.sh et par
# tests/iso/serveur-config.sh, qui fait analyser le résultat par la vraie passerelle).
# Chemins vus DANS le conteneur (barbacane-passerelle.container) :
#   /pki  (lecture seule)  : chaîne du serveur, certificat de la CA bornes, racine attendue
#                            (v2.4.0 : AUCUNE clé ; TLS et CA bornes par le service des clés) ;
#   /cles (lecture seule)  : socket du service des clés (rôle « passerelle » ; « console » pour
#                            l'outil barbacane-registre sur l'hôte) ;
#   /etat (écriture)       : registre des bornes (registre.json, journal d'audit, mises à jour).
# La CRL est republiée par la passerelle à chaque révocation : elle vit donc dans /etat
# (registre/parc, avec le registre des bornes : seul endroit où la Liaison bornes remplace des fichiers, v2.11.0).
# Les mêmes fichiers vus de l'HÔTE (registre.conf de l'outil barbacane-registre, exécuté sous
# barbacane-svc hors conteneur) : 4e et 5e arguments = dossiers réels de /pki et /etat.
# Mode : /etc/barbacane-serveur/mode (« test » seulement pour une ISO de TEST, sinon production).
#   ecrire_conf_passerelle FICHIER PORT_SERVICE PORT_ENROLEMENT [DOSSIER_PKI DOSSIER_ETAT SOCKET MODE]
ecrire_conf_passerelle() {
    local f=$1 ps=$2 pe=$3 pki=${4:-/pki} etat=${5:-/etat} socket=${6:-/cles/socket} mode=${7:-production}
    if ! { [[ "$ps" =~ ^[1-9][0-9]{0,4}$ && "$pe" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$ps" -le 65535 ] \
        && [ "$pe" -le 65535 ] && [ "$ps" != "$pe" ]; }; then
        echo "ÉCHEC : ports de la passerelle invalides ($ps, $pe)" >&2
        return 1
    fi
    case "$mode" in production|test) ;; *) echo "ÉCHEC : mode « $mode » (production ou test)" >&2; return 1 ;; esac
    cat > "$f" <<FIN
# Écrit par configurer-serveur.sh. Ports : service mTLS et enrôlement (D4).
adresse = 0.0.0.0
port = $ps
port_enrolement = $pe
mode = $mode
chaine_serveur = $pki/chaine.pem
ca_bornes = $pki/ca-bornes.pem
racine = $pki/racine.pem
crl_bornes = $etat/registre/parc/crl-bornes.pem
registre = $etat/registre
cles = $socket
FIN
}
