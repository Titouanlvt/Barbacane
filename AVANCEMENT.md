# Avancement — Barbacane (état au 27/12/2026 : v1.0.0 à v2.16.0 publiées)

## Versions publiées
- **v1.0.0** (19/11/2026) : borne hors ligne — [notes](docs/notes-de-version/v1.0.0.md),
  [preuves](docs/preuves/2026-11-19-v1.0.0/README.md) (39/39).
- **v2.0.0** (21/11/2026, étiquette `v2.0.0` sur 82910cd) : serveur + borne en ligne —
  [notes](docs/notes-de-version/v2.0.0.md), [preuves](docs/preuves/2026-11-21-v2.0.0/README.md).
- **v2.0.1** (21/11/2026, étiquette `v2.0.1` sur 455c385) : ISO serveur complète (Console,
  registre, audit), seccomp `ppoll` d'usbsas-usbdev (test ISO intermittent), certificat de la
  Console — [notes](docs/notes-de-version/v2.0.1.md), [labo Proxmox](docs/preuves/2026-11-21-labo-proxmox/README.md).
- **v2.0.2** (21/11), **v2.0.3** (22/11), **v2.1.0** (22/11), **v2.2.0** (22/11), **v2.3.0** (23/11),
  **v2.4.0** (01/12), **v2.5.0** (08/12, sur 3a1d2bd), **v2.5.1** (08/12, sur 1c76adb),
  **v2.6.0** (22/12), **v2.7.0** (23/12), **v2.8.0** (23/12),
  **v2.9.0** (23/12), **v2.10.0** (24/12), **v2.10.1** (25/12), **v2.11.0** (25/12),
  **v2.12.0** (25/12), **v2.13.0** (26/12), **v2.14.0** (26/12), **v2.15.0** (27/12), **v2.16.0** (27/12) : détail dans les
  [notes de version](docs/notes-de-version/).
- Vue d'ensemble FAIT/PRÉVU : [docs/suite/README.md](docs/suite/README.md).

## En cours
- **2.17.0** : utilisateur identifié et badge, sur la borne autonome. Écrite, essayée hors PVE avec un lecteur simulé ; reste la campagne PVE
  ([essais-2.17.0.md](docs/suite/essais-2.17.0.md)) et l'accord de l'utilisateur pour publier.
- **Installateur graphique** (maquette du 23/12) : non validé par l'utilisateur ; l'installateur Debian, sans question, au style de l'Atelier, est gardé.

## Chantiers clos
Socle serveur et PKI de test, Liaison bornes (mTLS, enrôlement, battement), ISO serveur (LUKS2/TPM,
nftables, Podman), Borne connectée, Journal d'audit chaîné et mises à jour centralisées, Console
(charte v2, sans JS), utilisateurs et clés USB, ISO des bornes depuis le serveur, rapports de
passage, Quarantaine optionnelle, CI locale (`lab/ci-locale-bu.sh BRANCHE`). Détail : notes de version.

## Feuille de route (révisée, acceptée par l'utilisateur le 27/12/2026)

Une seule version à la fois, une version = une seule famille de fonctions. Porte de sortie : revue de sécurité, CI locale, bancs QEMU, borne 950,
labo Proxmox, mise à jour depuis la précédente, retour arrière, documentation. Tout réglage du serveur existe à l'écran **et** par la commande
`barbacane` ; la borne autonome se règle à l'écran.

| Ordre | Étape | Ce que l'on y gagne |
|---|---|---|
| fait | **2.16.0** installation des bornes par le réseau, publiée le 27/12/2026 | option décochée ; la clé USB reste la règle |
| 1 | **2.17.0** qui fait chaque transfert, sur la borne autonome | le nom dans le rapport et l'export ; badge en option |
| 2 | **2.18.0** la même chose sur la borne connectée, et sa clé dans le TPM | rapports attribués et signés ; clé de la borne impossible à copier |
| 3 | **2.19.0** aucune fonction nouvelle : essais en retard et corrections | arriver sur la vraie machine sans dette |
| 4 | **Première borne réelle** | lève le plus gros risque : tout n'a tourné qu'en machine virtuelle |
| 5 | **3.0.0** relecture de sécurité et documentation finale | version proposable à un premier site |

### 2.17.0 — qui fait chaque transfert (borne autonome)
Deux lots. Le premier peut sortir seul si le second pose problème.
1. **Utilisateurs** : comptes créés à l'écran par un administrateur, identifiant et PIN avant chaque transfert, nom dans le rapport, le journal et
   l'export signé. Décoché par défaut, imposé par le profil « Préparation IGI 1300 » (G2 de l'[étude E3](docs/suite/etude-conformite-e3.md)).
2. **Badge et PIN**, en option : lecteurs **ACR122U et ACR1252U**, pilote de Debian 13. Développé avec des lecteurs simulés, **aucun essai physique** :
   décoché, limite affichée, identifiant tapé toujours possible ([lecteurs-badge.md](docs/suite/lecteurs-badge.md)).

Fini quand : un transfert sans utilisateur est refusé, option active ; une borne mise à jour sans l'option ne change pas ; lecteur débranché en
plein usage, la borne reste utilisable.

### 2.18.0 — même garantie sur la borne connectée
- Clé de la borne **dans le TPM** : c'est aujourd'hui un fichier sur le disque chiffré, alors que
  [protocole-agent.md](docs/suite/protocole-agent.md) la dit déjà dans le TPM.
- Rapport de passage rattaché à l'utilisateur et signé par la borne.
- Badge et PIN avec les comptes du serveur.

Fini quand : une borne déjà enrôlée passe à la clé TPM sans être réinstallée ; un rapport modifié ou venu d'une autre borne est refusé.

### 2.19.0 — essais en retard
Tout ce qui manque **sans** demander de matériel (tableau ci-dessous), les défauts trouvés, et une fiche unique d'essai de la vraie machine.

### Première borne réelle (borne autonome d'abord)
- **Il faut** : un poste dont le disque sera effacé (manuel, §2) et une **clé de signature de production neuve**, créée hors ligne par l'utilisateur
  seul (`cle.creer` ou menu de l'Atelier), rangée au coffre. La clé se crée **ici**, pas à la 3.0.0 : l'ISO installée la contient.
- **On vérifie** : installation depuis la clé, démarrage sécurisé et TPM, écran tactile, ports USB (USB 2 puis USB 3 dans la même prise), vraies clés,
  clé démarrable, NVMe, lecteur de disques, fluidité, mise à jour signée avec la clé de production, coupure de courant.
- Aucune mise en service avant cette étape. Un poste disponible plus tôt fait passer cette étape devant la version en attente.

### 3.0.0
Corrections venues de la vraie machine, serveur sur une vraie machine avec TPM, relecture de sécurité de l'ensemble, documentation finale.

### Après la 3.0.0, dans cet ordre
1. **Ergonomie et statistiques** : le moins risqué.
2. **Quarantaine par la borne** : demande une clé d'analyste gardée hors du serveur.
3. **Dépôt vers le SI** : ouvre un chemin vers le réseau du site, étude de sécurité d'abord.
4. **Contrôle des postes** : un second produit (agents Windows et Linux).

Sans date : sortie sur disque gravable une seule fois (étude E3). Abandonné : module SOC/SIEM (24/12/2026) ; écarté : PXE classique. Anciens ordres et
raisons : [decisions.md](docs/suite/decisions.md), [point du 21/11](docs/suite/point-serveur-2026-11-21.md).

## Essais qui manquent, et ce qu'il faut pour les faire

| Essai | Depuis | Il faut | Quand |
|---|---|---|---|
| Restauration sur un serveur neuf quand l'installation par le réseau est permise (faite sans elle en 2.14.0) | 2.16.0 | rien, labo | 2.19.0 |
| Installation depuis le kit sans Internet | 2.13.0 | rien, labo | 2.19.0 |
| PIN d'administrateur refait, saisi sur une borne installée après restauration | 2.14.0 | rien, labo | 2.19.0 |
| Enrôlement après une installation par le réseau ; page d'installation en administrateur seul | 2.16.0 | rien, labo | 2.19.0 |
| Annuaire Windows Server | 2.14.0 | licence d'évaluation acceptée par l'utilisateur | 2.19.0, sinon plus tard |
| Vraie machine de borne, clé démarrable, USB 2 et 3, campagne usbsas, TPM (reconnaissance de machine) | 2.12.0 à 2.15.0 | un poste | première borne réelle |
| Installation par HTTPS Boot | 2.16.0 | un poste compatible | première borne réelle ou 3.0.0 |
| Vraie puce TPM du serveur | 2.4.0 | une machine pour le serveur | 3.0.0 |
| Lecteurs de badge | 2.17.0 | un ACR1252U et deux badges ; un ACR122U si possible | dès qu'un lecteur est là |
| Certificat d'administrateur sur carte à puce ou clé de sécurité | 2.11.0 | une carte ou une clé de sécurité | sans date |
| Deuxième antivirus | 2.12.0 | un moteur gratuit, aucun trouvé | sans date |

## Reste à faire par composant
- **PKI et passerelle** : vérification sur TPM matériel, renouvellement de la seule CA
  serveur, changement de clé d'une CA du serveur sans réinstallation.
- **Enrôlement** : PostgreSQL.
- **ISO serveur** : machine physique avec TPM matériel et démarrage sécurisé, re-scellement (shim,
  `systemd-pcrlock`), GNSS/radio.
- **Audit et mises à jour** : export automatique des empreintes, `chattr +a`,
  clé distincte pour le `.bcu` serveur, plancher étendu, diffusion par lot avec double validation.
- **Interface web** : service systemd durci, pare-feu d'administration, essai d'une vraie carte à puce
  (certificat possible depuis la 2.11.0), comparaison aux exports d'audit, fin du journal.
- **Utilisateurs et clés USB** : rattachement aux rapports (2.18.0), mode par borne, rôles de site.
- **Borne en ligne** : clé dans le TPM et session jointe aux rapports (2.18.0), captures des nouveaux écrans ; re-chiffrement en place.
- **Rapports de passage** : signature par la borne (2.18.0), analyse en échec, analyse
  réelle de bout en bout.
- **Quarantaine** : chiffrement sur la borne pour une clé d'analyste hors serveur,
  envoi par l'agent, fichiers > 4 Mio.
- **Homologation** (hors logiciel) : décision de l'AH, produits agréés, cérémonie de la racine.

## Ouvert, à la décision de l'utilisateur
- Écran de confirmation avant l'effacement de la clé de destination (demandé par la charte).
- Désactiver les tâches CI et ISO sur GitHub (la CI locale fait foi). `.github/workflows/iso.yml` garde `curl | sh` (décision du 18/11) ; jeton sans droit `workflow`.
- Signature d'une vraie mise à jour avec la clé de production (phrase de passe de l'utilisateur seul).

## Limites connues de la borne (v1, toujours valables)
- Analyse parallèle sur 4 fils : aucun gain mesuré (`docs/performances.md`) ; cible 4 To extrapolée.
- DVD, Blu-ray, poste physique : non testés ([bilan des preuves](docs/preuves/README.md)).

L'historique détaillé (journal du 14 au 21/11) est dans `git log -- AVANCEMENT.md`.
