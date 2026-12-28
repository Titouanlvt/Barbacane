# Lecteurs de badge de la borne (v2.17.0)

État : **écrit et essayé avec un lecteur simulé, jamais avec un vrai lecteur** ; fonctionnement et protections :
[utilisateurs-borne-autonome.md](utilisateurs-borne-autonome.md). Choix de l'utilisateur des 26 et 27/12/2026 : ACR122U et ACR1252U, badge **et** PIN,
développés sans lecteur physique.

## 1. À retenir

- **Aucun pilote à chercher** : `libccid` 1.6.2 et `pcscd` 2.3.3, de Debian 13, déclarent les deux lecteurs.
- **Le badge dit qui, le PIN le prouve.** Le numéro lu sur un badge se copie : jamais un badge seul.
- **Jamais indispensable** : sans lecteur, ou s'il tombe en panne, l'utilisateur tape son identifiant et son PIN.
- **Aucun essai sur un vrai lecteur** : la fonction sort décochée, marquée « non essayée sur un vrai lecteur », jusqu'à cet essai.

## 2. Lecteurs

| Lecteur | Identifiant USB | Dans `libccid` 1.6.2 | À savoir |
|---|---|---|---|
| ACR1252U | `072f:223b`, `072f:223e` | oui | le modèle à acheter pour les essais |
| ACR122U | `072f:2200` | oui | plus fabriqué ; peut mettre jusqu'à 1 s à répondre sans badge posé, délai prévu par `libccid` |
| Lecteur qui imite un clavier (Elatec TWN3) | — | — | écarté : les claviers sont bloqués sur la borne, et un faux clavier pourrait se faire passer pour lui |

Seuls ces identifiants sont acceptés, les autres lecteurs sont ignorés. L'ACR1552U (`072f:2303`, `072f:2308`) est déclaré aussi : ce serait
une ligne à ajouter, si besoin.

## 3. Ce que cela change dans la borne

- **Paquets** : `pcscd`, `libccid`, `libpcsclite1` et leurs dépendances (dont `polkitd`), dans l'ISO de la borne autonome. Une borne mise à jour les reçoit
  par une seconde mise à jour, préparée avec `--badge`.
- **Module noyau `pn533_usb`** : il prend l'ACR122U avant `pcscd`. À interdire dans `systeme/modprobe/barbacane.conf`.
- **Surface d'attaque** : un service de plus lit ce qu'un appareil USB envoie. Service arrêté tant que l'option est décochée ; l'unité Debian est
  déjà sans capacité et en lecture seule ; ajouter la coupure du réseau et n'ouvrir l'accès qu'à un seul compte.
- **Blocage USB** inchangé : ni clavier, ni stockage par le noyau. Le lecteur n'est ni l'un ni l'autre.
- **Écarté** : écrire notre propre pilote. Moins de paquets, mais aucun moyen de l'essayer sans lecteur.

## 4. Règles

- Un administrateur associe le badge à un utilisateur, à l'écran de la borne. Un badge, un utilisateur. Un badge perdu se retire.
- Seul le numéro du badge est lu : rien n'est écrit dessus, aucune clé d'accès du site n'entre dans la borne.
- Certains badges et les téléphones donnent un numéro différent à chaque lecture : refusés à l'association, avec un message clair.
- Le numéro n'apparaît ni à l'écran, ni dans le journal, ni dans l'export : seul l'utilisateur est cité.
- Le badge n'ouvre jamais l'administration.
- Mêmes blocages après des PIN faux, avec ou sans badge.

Limite : prouver que le badge est authentique demanderait les clés du système de badges du site. Hors périmètre ; le PIN en tient lieu.

## 5. Essais sans lecteur, et ce qu'ils ne prouvent pas

| Moyen | Vérifie | Ne vérifie pas |
|---|---|---|
| Lecteur virtuel `vsmartcard-vpcd` (Debian 13) | notre code : badge connu, inconnu, retiré trop tôt, numéro changeant, réponses anormales | le pilote et l'USB |
| Lecteur USB simulé par QEMU (`usb-ccid`) | `libccid`, `pcscd`, branchement et débranchement dans la vraie borne installée | nos deux modèles : c'est un lecteur à contact d'une autre marque |

Restent inconnus sans matériel : lecture radio, types de badges du site, délais réels, voyant et bip, module `pn533_usb` devant un vrai ACR122U.

**Essai final, avec un ACR1252U et deux badges** : associer, lire 20 fois, débrancher pendant une lecture, redémarrer lecteur branché, présenter
un téléphone, puis un transfert complet avec le nom dans le rapport. L'ACR122U reste « non essayé » tant qu'aucun n'est disponible.

## 6. Sources (27/12/2026)

- Paquets `libccid` 1.6.2-1 (`Info.plist`), `pcscd` 2.3.3-1 et `vsmartcard-vpcd` 3.3 de Debian 13, ouverts et lus.
- Noyau Linux 6.12, `drivers/nfc/pn533/usb.c` : `072f:2200` y figure.
- [`libccid`, `src/ccid.c`](https://github.com/LudovicRousseau/CCID) : délai propre à l'ACR122U.
- [Arrêt de l'ACR122U, revendeur Smartcard Focus](https://buzz.smartcardfocus.com/acr122u-no-longer-available-best-alternative).
- [QEMU, lecteur CCID simulé](https://qemu.readthedocs.io/en/master/system/devices/ccid.html).
