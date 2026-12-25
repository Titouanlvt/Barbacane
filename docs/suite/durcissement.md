# Verrouillage des comptes et intégrité du serveur (v2.11.0)

Écart C8 de l'[étude E2](etude-conformite-e2.md).

## 1. Console du système : verrouillage après échecs

Cinq mots de passe faux en 15 minutes verrouillent le compte pendant **15 minutes** (`pam_faillock`, connexion et `sudo`). Il se rouvre
seul : personne ne peut bloquer le serveur pour de bon. Le décompte est en mémoire, un redémarrage l'efface. Déverrouiller tout de suite,
depuis une session déjà ouverte : `sudo faillock --user COMPTE --reset`.

Les comptes de la Console web ont leur propre verrouillage depuis la 2.1.0.

## 2. Intégrité des fichiers

AIDE compare chaque nuit, et 10 minutes après chaque démarrage, `/usr`, `/boot`, `/etc`, les tâches planifiées et les accès de root à une
référence (contenu SHA-256, droits, propriétaire). Règles : `/usr/share/barbacane-serveur/aide.conf`.
Dans une VM sans mémoire UEFI persistante, le micrologiciel réécrit `/boot/efi/NvVars` à chaque démarrage : son contenu est ignoré, mais son
apparition, son retrait ou un changement de droits sont signalés.

- **Écart** : alerte dans la Console (tableau et page Serveur), ligne `integrite-ecarts:N` au journal d'audit, donc aussi dans l'export Syslog.
- **Voir le détail** : `sudo barbacane executer serveur.integrite`.
- **Accepter**, une fois chaque écart expliqué : `sudo barbacane executer serveur.integrite-accepter`.
- **Pas de fausse alerte** : une mise à jour signée prend une nouvelle référence après un dernier contrôle ; une commande `barbacane` fait
  admettre les seuls dossiers de réglages (`/etc/barbacane-serveur`, `/etc/barbacane-cles`, heure, pare-feu, minuterie des sauvegardes).
- Contrôle arrêté depuis trois jours, ou résultat effacé : alerte aussi.

**Limites.** La référence est sur le serveur : un attaquant root peut la refaire. Il reste alors la trace `integrite-reference` au journal
d'audit et chez le collecteur Syslog. Un réglage modifié à la main juste avant une commande `barbacane` est admis avec elle. Les données
(`/var`) ne sont pas couvertes : le registre a son propre journal chaîné.

## 3. Console web

Rien d'ajouté en 2.11.0 : conteneur sans root, racine en lecture seule, aucune capacité, aucun nouveau privilège, et désormais un compte
distinct de la Liaison bornes ([roles-separes.md](roles-separes.md)). Un confinement systemd en plus n'a pas été retenu : il gênerait
Podman sans root pour un gain faible.

## 4. Preuves

- `sudo tests/serveur/integrite.sh` : référence, écarts vus, réglage admis, acceptation.
- `pam_faillock` essayé avec `pamtester` : 4 échecs puis succès, 5 échecs puis refus du bon mot de passe, déverrouillage.
- Labo Proxmox, 25/12/2026 (`tests/serveur/qemu-durcissement.sh`) : verrouillage à la vraie console, décompte effacé par un redémarrage,
  premier contrôle d'intégrité en 10 à 20 secondes, aucun écart après deux redémarrages ni après une restauration. Le reste de la
  campagne est dans les [notes de version](../notes-de-version/v2.11.0.md).
- **Pas encore essayé** : certificat sur une vraie carte à puce ou clé de sécurité ; `sauvegarde.restaurer` sur un serveur neuf.
