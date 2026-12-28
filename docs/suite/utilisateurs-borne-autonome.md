# Utilisateurs de la borne autonome, et badge (v2.17.0)

Administration → **Utilisateurs**. Écart G2 de l'[étude E3](etude-conformite-e3.md). **Décoché par défaut** : une borne mise à jour ne change pas.
Une borne en ligne garde les utilisateurs du serveur ([serveur-utilisateurs.md](serveur-utilisateurs.md)).

## 1. Fonctionnement

- L'administrateur **ajoute** chaque utilisateur avec un PIN provisoire, puis coche « Identifiant et PIN avant chaque transfert ».
- **Avant chaque transfert**, l'utilisateur donne son identifiant et son PIN. Au premier, il choisit son propre PIN : lui seul le connaît.
- **Son nom** est inscrit dans le rapport de la borne, au journal et dans l'[export signé](export-signe.md). Il n'est écrit ni sur la clé de sortie ni
  dans le rapport qu'elle emporte.
- **L'identification vaut pour un passage** : elle s'arrête au retour à l'accueil, au retrait de la clé, ou après 10 minutes sans action.
- **PIN oublié** : retirer l'utilisateur, puis le créer de nouveau.
- 500 utilisateurs au plus. Ils sont propres à la borne : rien n'est partagé avec une autre.

Le profil « Préparation IGI 1300 » impose l'identification : sans utilisateur créé, aucun transfert. Une borne **déjà** dans ce profil avant la 2.17.0
n'est pas bloquée par la mise à jour : la comparaison montre l'écart. Choisir de nouveau le profil l'active.

## 2. Sécurité

| Point | Choix |
|---|---|
| Sans utilisateur identifié | admind refuse d'inscrire l'opération, et un transfert qui ne peut pas être inscrit n'a pas lieu |
| Nom inscrit | celui que admind a vérifié ; l'écran ne le fournit jamais avec l'opération |
| Lecture d'une mise à jour | inscrite au nom de l'administrateur connecté |
| PIN | 6 à 12 chiffres, ni suite ni chiffre répété ; Argon2id, un sel par utilisateur |
| Essais | 5 échecs : identifiant bloqué 15 min, doublé ensuite ; 10 échecs en tout : identification bloquée 15 min |
| Administration | verrous séparés : des PIN d'utilisateur faux ne la ferment pas |
| Identifiant inconnu | même calcul, même message ; inscrit `inconnu` au journal, la saisie pourrait contenir un PIN |
| Liste des utilisateurs | donnée seulement à un administrateur connecté |

Limites :

- Les noms sont des **données personnelles** : informer les utilisateurs, et choisir la durée des journaux en conséquence.
- Si l'interface elle-même était piratée, elle pourrait parler à usbsas sans passer par admind : le nom repose sur l'intégrité de la borne.
- Qui lit le disque en clair peut essayer les PIN courts hors de la borne : [chiffrer le disque](chiffrement-bornes.md).

## 3. Badge, en option

> **Non essayé sur un vrai lecteur.** Développé avec un lecteur simulé, pour les ACR122U et ACR1252U. Décoché par défaut.

- Le badge **remplace la saisie de l'identifiant, jamais le PIN** : son numéro se copie.
- **Associer** : poser le badge, « Associer un badge », le retirer, le reposer, appuyer de nouveau. Les deux lectures doivent donner le même
  numéro. Les téléphones, et les badges au numéro changeant, sont refusés. Un badge, un utilisateur.
- **Badge perdu** : « Retirer le badge ».
- **Sans lecteur**, lecteur débranché ou en panne : l'écran le dit, et l'identifiant se tape comme avant.
- Le badge n'ouvre jamais l'administration.

**Borne installée avant la 2.17.0** : ses composants manquent, l'écran le dit et le badge ne se coche pas ; tout le reste fonctionne. Une fois la borne en
2.17.0, préparer une seconde mise à jour avec « Lecture des badges » (`maj-borne.preparer --version-barbacane --badge`). La borne n'ajoute jamais que
`barbacane-badge` et les paquets de la liste fermée `systeme/badge/paquets.txt`, signés, et seulement s'ils sont tous là.

Lecteurs, raisons et essai final : [lecteurs-badge.md](lecteurs-badge.md).

## 4. Comment le badge est lu

```
lecteur USB → pcscd et libccid (Debian) → barbacane-badge → barbacane-admind → écran : identifiant seulement
```

| Point | Choix |
|---|---|
| Option décochée | aucun des services ne tourne ni ne peut être lancé |
| Lecteurs acceptés | ACR122U et ACR1252U seulement, par leur nom PC/SC |
| `pcscd` | sans réseau, périphériques USB seulement, mémoire bornée |
| Accès à `pcscd` | règle polkit : le compte `barbacane-badge` seul ; tout le reste est refusé, y compris ce que polkit offrirait à l'écran (éteindre, régler l'heure) |
| `barbacane-badge` | compte à part, sans groupe, sans réseau ni périphérique ; il ne sait faire qu'une chose : demander le numéro |
| Numéro du badge | lu par admind seul ; jamais affiché, ni au journal, ni dans l'export ; gardé haché (Argon2id, sel de la borne) |
| Noyau | module `pn533_usb` interdit : il prendrait l'ACR122U |

Un numéro de badge est court : qui aurait le disque en clair pourrait le retrouver. Il ne donne rien sans le PIN.

Si la liste d'autorisation USB d'usbsas (`usbcore.authorized_default=0`, non activée) l'était un jour, elle devrait accepter la classe `0b`.

## 5. Essais

`cargo test` (règles, blocages, profil, réponses anormales) et `tests/suite/badge.sh` (vrais `pcscd`, `polkitd` et unités systemd, lecteur simulé), `tests/maj/depuis-2.16.sh`. Sur
le PVE : [essais-2.17.0.md](essais-2.17.0.md).
