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
- **Clé de signature de production** : à créer pour l'étape « première borne réelle », avant toute mise en service.
- **Reste à essayer de la v2.11.0** : certificat sur une vraie carte à puce ou clé de sécurité ; `sauvegarde.restaurer` sur un serveur neuf
  ([notes](docs/notes-de-version/v2.11.0.md)).
- **Reste à essayer de la v2.12.0** : vraie machine de borne, vrai deuxième antivirus, vraie clé démarrable
  ([notes](docs/notes-de-version/v2.12.0.md)).
- **Reste à essayer de la v2.13.0** : vraie machine de borne, clé USB 2 puis USB 3 dans la même prise, installation depuis le kit sans Internet
  ([notes](docs/notes-de-version/v2.13.0.md)).
- **Reste à essayer de la v2.14.0** : un vrai Windows Server, le PIN refait d'un administrateur saisi sur une vraie borne après une restauration
  ([notes](docs/notes-de-version/v2.14.0.md)).
- **Reste à essayer de la v2.15.0** : une vraie puce TPM (Intel PTT ou puce soudée) pour la reconnaissance de machine, une vraie borne matérielle pour la
  campagne usbsas complète ([notes](docs/notes-de-version/v2.15.0.md)). Fait sur le PVE (27/12) : campagne usbsas sur la 950, retrait pendant lecture et
  écriture, et §10.14 Checkmk à la souris sur un serveur installé ([essais](docs/suite/essais-2.15.0.md)).
- **Reste à essayer de la v2.16.0** : un vrai poste UEFI démarrant en HTTPS Boot et une vraie puce TPM côté serveur, pour l'installation d'une borne par le
  réseau de bout en bout (poste réel → EFFACER → installation → enrôlement → battement → rapport) et les variantes « poste » des attaques et pannes
  ([notes](docs/notes-de-version/v2.16.0.md)). Fait sur le PVE (27/12) : bancs d'installation réseau, serveur neuf (option décochée), installation pilotée
  par la Console à deux administrateurs, mise à jour 2.15→2.16 et retour arrière, affichage des nouvelles pages ([essais](docs/suite/essais-2.16.0.md)).
- **Installateur graphique** (maquette du 23/12) : non validé par l'utilisateur ; la 2.10.0 garde l'installateur Debian,
  sans question, au style de l'Atelier.

## Chantiers clos
Socle serveur et PKI de test, Liaison bornes (mTLS, enrôlement, battement), ISO serveur (LUKS2/TPM,
nftables, Podman), Borne connectée, Journal d'audit chaîné et mises à jour centralisées, Console
(charte v2, sans JS), utilisateurs et clés USB, ISO des bornes depuis le serveur, rapports de
passage, Quarantaine optionnelle, CI locale (`lab/ci-locale-bu.sh BRANCHE`). Détail : notes de version.

## Feuille de route (acceptée par l'utilisateur le 26/12/2026)

Une version = une seule famille de fonctions. Porte de sortie de chaque version : revue de sécurité, CI locale, bancs QEMU, borne 950,
labo Proxmox, mise à jour depuis la précédente, retour arrière, documentation. Tout réglage existe à l'écran **et** par la commande `barbacane`.

| Version | Contenu |
|---|---|
| **2.15.0** | DHCP du serveur, module facultatif : le DHCP du SI reste le défaut, IPv4 seulement, réseau des bornes seulement ; adresses MAC autorisées, saisies à l'avance ou d'un bouton ; alerte « nouvel équipement » ; borne réinstallée reconnue, l'administrateur valide ; supervision du serveur par Checkmk, en lecture seule ; correctif usbsas du 23/12 (troncature interdite par Landlock) |
| **2.16.0** | installation des bornes par le réseau en UEFI HTTPS Boot, décochée par défaut (clé USB), choix de l'amorçage dans la Console. Protège d'un faux serveur, pas d'un serveur piraté : risque affiché. PXE classique non livré : un faux serveur pourrait fournir son propre installateur. Outil de mise à jour des bornes : avertir quand la version de Barbacane n'est pas incluse et le dire dans l'aide de `--iso-borne` |
| **2.17.0** | utilisateur identifié sur la borne autonome (G2 de l'[étude E3](docs/suite/etude-conformite-e3.md)) |
| **3.0.0** | vrai matériel, relecture de sécurité, documentation finale, nouvelle clé de signature de production |

**2.16.0 : publiée (27/12/2026, étiquette `v2.16.0`).** Notes : [v2.16.0.md](docs/notes-de-version/v2.16.0.md) ; essais PVE menés :
[essais-2.16.0.md](docs/suite/essais-2.16.0.md).

**2.15.0 : publiée (27/12/2026, étiquette `v2.15.0`).** Notes : [v2.15.0.md](docs/notes-de-version/v2.15.0.md) ; essais PVE menés :
[essais-2.15.0.md](docs/suite/essais-2.15.0.md).

Prévus avant cette révision, **sans version aujourd'hui** : quarantaine par la borne, dépôt vers le SI, ergonomie et statistiques, contrôle
des postes. Module SOC/SIEM abandonné le 24/12/2026. L'ancien ordre et ses raisons : [decisions.md](docs/suite/decisions.md) et
[point du 21/11](docs/suite/point-serveur-2026-11-21.md).

## Étape « première borne réelle », avant la 3.0.0

Tout est testé en machine virtuelle : c'est le plus gros risque restant. À réunir avant de commencer :
- un **poste physique** fourni par l'utilisateur, dont le disque sera effacé (matériel : manuel, §2) ;
- une **clé de signature de production neuve**, créée hors ligne par l'utilisateur seul (`cle.creer` ou menu de l'Atelier), sauvegardée au coffre.

À vérifier sur le poste : installation depuis la clé, démarrage sécurisé et TPM matériel, écran tactile, ports USB, vraies
clés, disque NVMe et espace de travail, lecteur de disques s'il y en a un, fluidité, mise à jour signée avec la clé de production,
coupure de courant. Aucune mise en service avant cette étape.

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
- **Utilisateurs et clés USB** : rattachement aux rapports, mode par borne, rôles de site.
- **Borne en ligne** : clé de la borne dans le TPM, session jointe aux rapports, captures des nouveaux écrans ; re-chiffrement en place.
- **Rapports de passage** : analyse en échec, signature par la borne, analyse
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
