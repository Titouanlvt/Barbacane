# Comptes administrateurs de la borne autonome

Administration → **Administrateurs**. Écart G3 de l'[étude E3](etude-conformite-e3.md). Une borne en ligne garde les comptes de la Console
([pin-administrateurs.md](pin-administrateurs.md)).

## 1. Fonctionnement

- **Au départ**, la borne a un seul PIN, partagé, comme avant. Rien ne change tant que personne ne crée de compte.
- **Premier compte** : celui de la personne connectée. Il remplace le PIN partagé, **définitivement**. On se connecte ensuite avec un
  identifiant et un PIN.
- **Comptes suivants** : créés par un administrateur avec un PIN provisoire. À sa première connexion, le titulaire ne peut rien faire
  d'autre que choisir son propre PIN : lui seul le connaît, une action à son nom est donc bien la sienne.
- **PIN oublié** : un autre administrateur retire le compte et le crée de nouveau. S'il n'y a qu'un compte, il faut réinstaller la borne : en
  créer **deux au moins**.
- On ne retire pas son propre compte, il en reste donc toujours un. Tous les comptes ont les mêmes droits, 32 au plus.
- Chaque connexion, refusée ou non, et chaque action sont inscrites au journal de la borne avec l'identifiant, et partent avec l'export.
  Un identifiant inconnu est inscrit `inconnu` : la saisie pourrait contenir un PIN.

Le profil « Préparation IGI 1300 » impose les comptes : avec le PIN partagé, la seule action possible est de créer le sien. Les transferts
des utilisateurs ne sont pas bloqués pour autant.

## 2. Sécurité

| Point | Choix |
|---|---|
| PIN | 6 à 12 chiffres, ni suite ni chiffre répété |
| Stockage | Argon2id, un sel par compte, `comptes-administrateurs.json` (dossier d'état d'admind) |
| Essais | 5 échecs : identifiant bloqué 15 min, doublé ensuite ; 10 échecs en tout : administration bloquée 15 min |
| Identifiant inconnu | même calcul, même message, compté dans les 10 |
| Liste des comptes | donnée seulement à un administrateur connecté ; l'état public n'en donne que le nombre |
| Fichier abîmé | administration fermée ; la borne ne revient jamais au « premier PIN saisi » |

Limite : qui lit le disque en clair peut essayer tous les PIN courts hors de la borne. Chiffrer le disque ([chiffrement-bornes.md](chiffrement-bornes.md))
ou choisir un PIN plus long.

## 3. Essais à faire sur le PVE et la borne 950

- **P1.** Mise à jour depuis la 2.12.0 : PIN partagé accepté ; créer deux comptes ; ancien PIN refusé, y compris après un redémarrage.
- **P2.** Coupure de courant juste après la création du premier compte : la connexion par compte fonctionne au redémarrage.
- **P3.** Compte provisoire : seul le changement de PIN est possible ; menu complet ensuite.
- **P4.** Verrous : 5 échecs puis 10, toujours en place après un redémarrage.
- **P5.** Export : le journal donne l'identifiant de chaque action, jamais un PIN.
- **P6.** Borne au profil IGI avec PIN partagé, mise à jour : l'utilisateur transfère toujours, l'administrateur doit créer son compte.
- **P7.** Borne en ligne : écrans et PIN de la Console inchangés (`tests/iso/qemu-chiffrement.sh` avec `PINS_ESSAI`).
- **P8.** Écrans de saisie avec un message d'erreur : boutons entiers en 1280 × 768, écran tactile compris.
