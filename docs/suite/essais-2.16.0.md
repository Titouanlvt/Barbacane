# Essais de la 2.16.0 sur le PVE

Machines : un serveur, un poste vierge, une borne en ligne 2.15.0. VM 900 à 999, ponts internes Barbacane, rien sur l'hôte. Poste d'installation : OVMF avec les
clés Microsoft (`OVMF_VARS_4M.ms.fd`), Secure Boot actif, TPM virtuel, 4 Go. Attendu : [installation-reseau.md](installation-reseau.md).

Le certificat se met dans OVMF par le menu du micrologiciel (**Device Manager**, **Tls Auth Configuration**, **Server CA Configuration**), depuis une
petite image FAT : c'est le geste de l'utilisateur. Les bancs, eux, passent par `fw_cfg`.

- **I1. Non-régression** : CI locale avec ISO, `tests/serveur/dhcp.sh` (partage maintenant son montage avec `installation.sh`), `tests/iso/en-ligne.sh`,
  `tests/iso/qemu.sh`. Une installation **par clé USB** ne pose aucune question de plus, borne autonome et borne en ligne.
- **I2. Bancs** : `tests/serveur/installation.sh`, puis `tests/iso/qemu-installation-reseau.sh ISO DOSSIER` avec l'ISO générique de cette version.
- **I3. Serveur neuf** : `tests/serveur/qemu-serveur.sh`. stunnel installé mais **aucun service actif**, rien sur le port 443 du réseau des
  bornes, `installation.etat` dit « non ».
- **I4. Installation complète par le réseau, à la main** (essai principal) : serveur installé en mode production avec TPM virtuel, option permise
  et fenêtre ouverte **dans la Console par deux administrateurs**, certificat téléchargé puis mis dans OVMF par son menu, HTTPS Boot choisi une fois,
  EFFACER, puis borne enrôlée, validée, battement et rapport reçus. Noter la durée du téléchargement et la mémoire.
- **I5. Attaques, avec un vrai poste virtuel** : faux serveur HTTPS à la même adresse ; poste hors de la fenêtre ; poste sans certificat ; ISO modifiée
  sur le serveur. À chaque fois : disque intact, message clair, trace au journal quand le serveur peut la voir.
- **I6. Pannes** : câble coupé pendant le téléchargement puis nouvel essai ; serveur redémarré pendant une fenêtre (la fenêtre reprend pour le temps
  restant) ; poste éteint devant la question EFFACER (disque intact) ; fin de fenêtre pendant un téléchargement.
- **I7. Disque déjà rempli** : poste avec une borne déjà installée, chiffrée, resté réglé sur le réseau : la question s'affiche, rien n'est effacé sans
  réponse. Avec deux disques : celui qui est annoncé est celui qui est effacé.
- **I8. Clé scellée** : `cle.cred` copiée sur un autre serveur ne s'ouvre pas ; TPM virtuel remplacé : message, puis désactiver et réactiver répare.
- **I9. Mise à jour 2.15.0 vers 2.16.0, puis retour arrière** (`MAJ_ISO`, `AVANT=2.15.0`, `APRES=2.16.0`) : stunnel installé par le paquet signé,
  option décochée, pare-feu et services corrects ; retour en 2.15.0 avec une fenêtre ouverte et une demande `activer_installation` en attente : port 443
  fermé, ancienne Console qui démarre.
- **I10. Sauvegarde et restauration** : option permise, puis restauration sur un serveur neuf (autre TPM virtuel) : ouvrir est refusé avec un message ;
  désactiver puis réactiver répare, avec une nouvelle empreinte.
- **I11. Paquet de mise à jour sans Barbacane** : au menu de préparation, base antivirus seule : l'écran « Même version de Barbacane » s'affiche ; par
  commande, `avertissements` dans le résultat. Avec la case « Nouvelle version de Barbacane » : aucun avertissement.
- **I12. Affichage** : pages Installation des bornes, Serveur, ISO des bornes ; 1280 × 768 et 1920 × 1080, clair et sombre. Écran EFFACER lisible en
  1280 × 768.

Pas possible en machine virtuelle : **un vrai poste compatible HTTPS Boot** (§3 de la procédure) et une vraie puce TPM de serveur.
