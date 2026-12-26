# Essais de la 2.14.0 sur le PVE

Campagne faite les 25 et 26/12/2026 sur le labo Proxmox : résultats et limites dans les
[notes de version](../notes-de-version/v2.14.0.md#preuves). Restent à essayer : un vrai Windows Server, l'ancien et le nouveau PIN d'un
administrateur saisis sur une vraie borne après une restauration (H11), et la page « Mises à jour » d'une borne connectée (C7). Règles et réglage de l'annuaire : [annuaire.md](annuaire.md).

## Joués sur la version finale

**Serveur**

- **H1 (court).** Serveur neuf : `annuaire.configurer`, `essayer`, `synchroniser`, 1 200 comptes ; une seule cible ouverte dans le pare-feu.
- **H8 (rejoué).** `autre-ac`, mauvais nom, `vider-groupe` refusé puis confirmé. Horloge du serveur **avant** la date du certificat de l'annuaire :
  refus, « vérifier la date et l'heure du serveur ». Remettre l'horloge ensuite.
- **H10.** Mise à jour 2.13.0 vers 2.14.0 puis retour arrière : `tests/serveur/qemu-serveur.sh` avec `MAJ_ISO`, `AVANT=2.13.0` et `APRES=2.14.0`.
  Le banc vérifie la règle de l'annuaire après la mise à jour. Une demande de réglage en attente ne bloque pas l'ancienne Console.
- **Non-régression** : `tests/serveur/qemu-serveur.sh` sur un serveur neuf, et `ROLES=1 tests/suite/agent-bout-en-bout.sh`.

- **H13. Comptes à prévoir** (sur le serveur neuf, avant tout compte) : `configuration.verifier` avec un site en `authentification`, puis `site.mode` :
  les deux disent `a_prevoir`. Créer un compte avec un PIN : l'avis disparaît.
- **H14. Sauvegarde** : après le préréglage et sans support, `serveur.etat` laisse le support, le plan et la première sauvegarde « à faire ». Support
  préparé : le plan est fait (`tests/serveur/qemu-guide.sh`).

- **H11 (partie PIN).** Sauvegarde faite avec cette version (un compte local et un de l'annuaire, avec un PIN choisi), restaurée sur un
  serveur neuf. Attendu : `utilisateur.lister` et la page Utilisateurs montrent « à refaire » et comment faire ; l'ancien PIN est refusé (API de
  la Liaison bornes ou borne) ; après `utilisateur.pin`, le nouveau est accepté et l'avis disparaît quand tous sont refaits. Contre-essai : la même
  sauvegarde restaurée sur le serveur d'origine garde les PIN (« choisi »), et ils sont acceptés.
- **H11, PIN de borne d'un administrateur** (même restauration, `admin-01` et `admin-02` ayant un PIN de borne) : le tableau de bord et la page Comptes
  les nomment « à refaire », le journal porte `pins-bornes-a-refaire:2`, et `administrateurs/pins-bornes.json` n'a plus d'entrée. `admin-01` refait
  le sien : une seule entrée, il disparaît de l'avis, l'autre reste. Si une borne est disponible : l'ancien PIN n'y ouvre rien, le nouveau
  ouvre. Sur le serveur d'origine, les PIN de borne restent en place.
- **H10, en plus** : après la mise à jour depuis la 2.13.0, un PIN posé avant reste « choisi » et accepté, et un PIN de borne reste en
  place ; après le retour arrière aussi, et la Console 2.13.0 démarre.

**Poste de préparation**

- **A1.** `sudo tests/atelier/menu.sh`, puis, pendant une vraie création, `iso.creer --type autonome --simuler` : code 0, création en cours signalée.

**Borne** (la 950 et les fichiers de la campagne 2.13.0)

- **C1.** Installateur Firefox seul sur la clé : refusé, « 1 fichier écarté » (aucune menace), raison « fichier impossible à analyser entièrement :
  trop d'éléments imbriqués… (ClamAV, MaxRecursion) ». Même raison dans le rapport de la clé de sortie et dans l'export.
- **C2.** Même clé avec EICAR en plus : « 1 menace détectée », les deux refusés.
- **C3.** Borne connectée, même clé : le serveur compte 1 menace et 1 refus, pas 2 menaces.
- **C4.** La clé de 1,3 Go qui a pris 57 min : la phrase donne la taille de la clé, les images en Mo, et une fourchette qui contient la durée réelle.
  Noter la durée. Clé sans archive ni installateur : une seule durée.
- **C5.** Zip de Ventoy : « archives imbriquées les unes dans les autres sur plus de 5 niveaux… », refusé, pas compté comme menace.
- **C6.** CD dans un lecteur USB avec un fichier refusé : l'avis de lecture seule tient sur une ligne, les boutons sont entiers.
- **C7.** Étape « État de la borne » et « Mises à jour » : une petite taille s'affiche en Mo.
- **C8. Mise à jour d'une borne** 2.13.0 vers 2.14.0, puis un transfert.
- **Non-régression** : CI locale (le test `archives` de l'analyseur demande 7-Zip 25.01 dans `/usr/bin/7zz`).

## Joués avant

H2 à H7, H9, H12 et le reste de H11, sur la tête 614a4c80. L'annuaire n'a changé depuis que par un message d'erreur. Le reste
(commande du serveur, poste de préparation, borne, 2.13.0 du 25/12 au soir) est couvert par la liste ci-dessus.
Leur texte est gardé plus bas.

## Mesure, pour information

La limite d'imbrication de ClamAV reste à 20. Sur une VM d'essai seulement, sans changer le produit : `MaxRecursion` à 25, 30 puis 40 dans
clamd.conf, redémarrer clamd, analyser l'installateur Firefox puis les 48 installateurs. Noter à partir de quelle valeur Firefox passe, la durée et la
mémoire de clamd à chaque valeur.

## Préparer le domaine d'essai

- Une VM Debian 13 jetable `barbacane-9xx`, sur `vmbr10`, dans le même réseau que l'administration du serveur. 1 cœur, 2 Go, 8 Go de disque.
  Rien sur l'hôte.
- Dans cette VM (paquets : en-tête du script) : `tests/serveur/annuaire-samba.sh --servir /root/ad ADRESSE`. Le dossier reçoit `ac.pem`,
  `secret.txt` et `reglage.txt` (commande prête).
- Faire vivre le domaine : `tests/serveur/annuaire-samba.sh --changer /root/ad ACTION`.

## Texte des essais du serveur

- **H1. Commande, avant la Console** : serveur neuf ; `annuaire.configurer` (texte de `reglage.txt`), `essayer`, `synchroniser`, `etat`.
  Attendu : 1 200 comptes. `nft list set inet barbacane annuaire` ne montre que l'adresse et le port du domaine.
- **H2. Console** : une fois la Console ouverte, la commande `annuaire.configurer` est refusée. Même réglage par la page Annuaire : rien ne change
  avant la validation du second administrateur. **Essayer**, puis **Synchroniser**, depuis le conteneur de la Console.
- **H3. TPM** : `grep -r` du mot de passe dans `/var/lib/barbacane-serveur` ne trouve rien. Redémarrer : la synchronisation marche sans saisie,
  et la règle du pare-feu est revenue.
- **H4. Minuterie** : `systemctl start barbacane-annuaire.service`, puis `systemctl list-timers barbacane-annuaire.timer`. Le journal garde la même
  longueur si rien n'a changé.
- **H5. Vie des comptes** : `desactiver`, `expirer`, `renommer`, `retirer`, `recreer`, puis synchroniser : 3 retirés (p0001, p0002, p0004), p0003
  renommé avec son PIN, p0005 devenu une autre personne, sans PIN.
- **H6. Borne connectée, mode Authentification** : transfert avec un compte local, puis avec un compte de l'annuaire. Désactiver le second et
  synchroniser : refusé sur la borne.
- **H7. Annuaire coupé** (`couper`) : les deux comptes marchent encore sur la borne ; l'alerte est sur le tableau de bord ; une seule ligne au
  journal après deux minuteries. `remettre` : l'alerte disparaît à la synchronisation suivante.
- **H8. Refus** : `autre-ac` (message « pas signé par l'AC donnée ») ; mauvais nom ; `vider-groupe` (1 180 départs) refusé, puis confirmé.
- **H9. Liaison** : compte local avec PIN, relié à une personne de l'annuaire : même PIN sur la borne ; il part avec elle.
- **H10. Mise à jour 2.13.0 vers 2.14.0** : les comptes et les PIN sont gardés, l'annuaire est arrêté et le pare-feu fermé. Puis retour arrière avec
  une demande de réglage en attente : l'ancienne Console démarre.
- **H11. Sauvegarde, puis restauration sur un serveur neuf** : comptes gardés ; le mot de passe de l'annuaire est à saisir de nouveau, et le
  message le dit.
- **H12. Arrêt de l'annuaire**, deux administrateurs : l'ensemble nft est vide, les comptes restent.
- **Non-régression** : `tests/serveur/qemu-serveur.sh` (contrôles du pare-feu compris), `ROLES=1 tests/suite/agent-bout-en-bout.sh`.

## Windows Server

Pas prévu ici : il faut que l'utilisateur accepte lui-même la licence d'évaluation de Microsoft. Ce que cela ajouterait :
le certificat LDAPS émis par les services de certificats de Windows, les droits de lecture par défaut d'un vrai compte de service, la
limite de 1 000 réponses par page, et TLS 1.2 avec une version antérieure à 2022.
