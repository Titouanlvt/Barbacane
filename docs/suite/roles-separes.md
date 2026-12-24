# Rôles séparés du serveur (v2.11.0)

Le serveur reste **une seule machine**. La Liaison bornes, seule partie que les bornes peuvent joindre, tourne sous un compte
à elle et n'atteint plus ni la Console, ni les comptes, ni l'autorité de certification.

Choix du coordinateur du projet le 24/12/2026, **à valider par l'utilisateur** (`decisions.md`). Une seconde machine pour l'autorité
de certification reste possible plus tard : la Liaison bornes et la Console ne lui parlent déjà que par une socket par rôle.

## 1. Comptes

| Compte | Ce qu'il fait tourner | Ce qu'il atteint |
|---|---|---|
| `barbacane-bornes` (nouveau) | conteneur de la Liaison bornes | parc des bornes, politiques, dépôt des passages, paquets des bornes en lecture ; socket « passerelle » |
| `barbacane-svc` | conteneur de la Console, export Syslog, commande `barbacane-registre` | tout le registre ; sockets « console » et « syslog » |
| `barbacane-cles` | service des clés | le TPM ; aucun accès au registre |
| root | conservation, sauvegarde, mise à jour, intégrité | socket « racine » |

Chaque compte a ses plages d'identifiants Podman, son dossier et ses images. Le service des clés vérifie le compte appelant : la
Liaison bornes est refusée sur la socket de la Console, et l'inverse.

## 2. Registre

Tout est fermé à `barbacane-bornes`, sauf ce que `roles.sh` ouvre (`droits_registre`). Un dossier ajouté plus tard est donc fermé par défaut.

- `registre/parc/` : `registre.json` et `crl-bornes.pem`, écrits par les deux comptes. Des liens restent aux anciens emplacements.
- `registre/maj/suivi/` : ce que les bornes disent de leurs mises à jour. Les paquets et leur clé publique sont en lecture seule.
- `administrateurs/`, `serveur/`, `web/` : illisibles pour la Liaison bornes.

## 3. Ce que cela change pour un attaquant

Prendre la Liaison bornes ne permet plus de lire les comptes de la Console, de demander une action au serveur, d'émettre un certificat, de
changer la clé des mises à jour ni de régler l'export Syslog.

**Limites.** Elle écrit toujours dans le parc des bornes et ajoute au journal d'audit : c'est son travail. Une altération du parc se voit
dans la Console, une altération du journal se voit à la vérification de la chaîne. Le noyau reste commun aux deux comptes.

## 4. Mise à jour, retour arrière, restauration

- **Depuis la 2.10** : `maj-services.sh configurer` crée le compte et range les fichiers. Rejouable après une coupure.
- **Retour à la 2.10** : `arreter` rend tout à `barbacane-svc`. Une demande de double validation propre à la 2.11.0 est effacée, à refaire.
- **Depuis la 2.3 ou avant** : passer d'abord par la 2.10.0.
- **Restauration** : `sudo barbacane executer sauvegarde.restaurer` arrête les services, restaure et remet les droits, puis demande de
  redémarrer. Avec `barbacane-sauvegarde restaurer` seul, lancer avant et après `sudo bash /usr/share/barbacane-serveur/maj-services.sh`
  avec `arreter`, puis `droits` et `demarrer`.

## 5. Preuves

`ROLES=1 tests/suite/agent-bout-en-bout.sh` (root) : parcours complet d'une borne avec les deux comptes, dix accès refusés, sockets
croisées refusées, retour à la version précédente sans perte. Installation et mise à jour réelles : bancs QEMU et labo, voir `durcissement.md` §4.
