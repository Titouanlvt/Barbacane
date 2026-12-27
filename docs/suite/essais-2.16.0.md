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

## Résultats (PVE, 27/12/2026)

Menés sur la tête de publication fa0e4109. L'ISO des bornes et le serveur (runtime) sont identiques entre la tête d'essai 3638ba2d et fa0e4109 : seuls deux
scripts de banc (`tests/serveur/qemu-serveur.sh`, `tests/serveur/qemu-maj.sh`) changent. Numéros de série des clés masqués ; aucune clé de secours manipulée
en clair. Preuves : [`v2.16.0-installation-reseau`](../preuves/v2.16.0-installation-reseau/).

**Essayé (joué pour de vrai, vert)**

- **I1 non-régression** : CI locale avec ISO verte (`FIN 0`) sur fa0e4109 — fmt, cargo, shellcheck, audit, atelier, charte, garde-fou Proxmox, et assemblage
  de l'ISO générique.
- **I2 bancs** : `installation.sh` 58 contrôles, 0 échec (vrai stunnel HTTPS + pare-feu nftables + attaques + pannes) ; `qemu-installation-reseau.sh` 12
  contrôles (Secure Boot OVMF, TPM swtpm, vrai serveur, poste QEMU avec certificat dans `etc/edk2/https/cacerts`).
- **I3 serveur neuf** : `qemu-serveur.sh` 72 OK, 0 échec — stunnel installé mais service inactif et statique, ensemble nftables `@installation` vide, rien en
  écoute sur le port 443 du réseau des bornes, `installation.etat` actif:false. (Le contrôle de pare-feu attendait d'abord 6 règles ; la 7e, gated, est
  nouvelle en 2.16.0 — correctif de banc dans fa0e4109.)
- **I4 installation par la Console** : serveur installé en production (TPM swtpm). Double validation à deux administrateurs pour permettre puis ouvrir ;
  certificat d'installation téléchargé (CN, empreinte, URL `https://10.0.2.15/borne.iso`, validité 2036) ; fenêtre réellement ouverte (stunnel actif, MAC
  autorisée dans `@installation`, écoute sur le port 443 des bornes). Comportement sûr confirmé : **sans ISO générique embarquée, le serveur refuse de
  servir** (`ouverte:false`, `refus` posé, stunnel inactif).
- **I9 mise à jour 2.15.0 → 2.16.0 puis retour** : `qemu-maj` 100 OK, 0 échec — après mise à jour « installation par le réseau fermée, aucun poste autorisé,
  rien en écoute » (option décochée), rejeu du même paquet refusé, retour en 2.15.0 données gardées (ancienne Console qui démarre, port 443 fermé), retour
  automatique d'une version dont la passerelle ne démarre pas, retour **refusé** sans accord explicite vers une version qui ne relit pas les données,
  redémarrage avec disque ouvert par le TPM.
- **I11 préparation sans Barbacane** : `maj-borne.preparer --simuler --json` sans `--version-barbacane` porte l'avertissement « aucun paquet barbacane dans
  cette mise à jour : la version de Barbacane des bornes ne changera pas » ; avec la case, aucun avertissement.
- **I12 affichage** : les cinq nouvelles pages (`installation-vide/permise/ouverte/longue/refus`) rendues par le vrai code en thèmes Jour et Nuit, en
  1280 × 768 et 1920 × 1080 ; contrôle visuel de la charte au vert (bandeaux d'état, encart de risque, formulaire MAC, certificat téléchargeable). Captures
  dans les preuves.

**Déduit (banc en conteneur ou VM, pas sur un vrai poste)**

- **I5 attaques** : faux serveur au même nom refusé par le certificat du BIOS, demandes incomplètes coupées (poste légitime toujours servi), ISO modifiée non
  servie (« empreinte fausse »). Le refus au démarrage d'un poste sans certificat ou hors fenêtre tient au mTLS, non rejoué sur un vrai poste.
- **I6 pannes** : téléchargement coupé visible comme commencé, clé illisible → message « désactivez puis réactivez », fin de fenêtre ; reprise après
  redémarrage du serveur (état persistant). « Poste éteint devant EFFACER » déduit du mécanisme (ISO reçue en `/dev/pmem0`).
- **I7 disque déjà rempli** : question EFFACER et choix du disque annoncé portés par l'installateur (clavier `fr` latin9), vus en VM par
  `qemu-installation-reseau`. « Deux disques » et « borne chiffrée déjà installée » exigent un vrai poste.
- **I8 / I10 clé scellée et restauration** : `cle.cred` scellée à root seul ; clé illisible (équivalent d'un autre TPM) → message « désactivez puis
  réactivez » ; désactiver détruit la clé. Un vrai second TPM et le parcours sauvegarde→restauration complet sont déduits du scellement `systemd-creds`.

**Impossible sans matériel**

- Un vrai poste UEFI démarrant en HTTPS Boot et une vraie puce TPM de serveur : I4 de bout en bout (poste réel → EFFACER → installation → enrôlement →
  battement → rapport) et les variantes « poste » de I5/I6/I7. En VM, le mode utilisateur (slirp) bloque le niveau 2 nécessaire à l'enrôlement et le TPM reste
  logiciel (swtpm).

**Seule trouvaille (défaut de banc, pas du produit)** : le contrôle de pare-feu de `qemu-serveur.sh` listait 6 règles d'acceptation et ne prévoyait pas la
7e, gated, nouvelle en 2.16.0. Corrigé dans fa0e4109 (règle attendue + contrôles « ensemble installation vide » et « rien n'écoute sur le port 443 des
bornes »). Aucun changement du code livré (borne/serveur).
