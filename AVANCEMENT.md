# Avancement — Barbacane (état au 26/12/2026 : v1.0.0 à v2.14.0 publiées)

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
  **v2.12.0** (25/12), **v2.13.0** (26/12), **v2.14.0** (26/12) : détail
  ci-dessous, notes dans [docs/notes-de-version/](docs/notes-de-version/).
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
- **Installateur graphique** (maquette du 23/12) : non validé par l'utilisateur ; la 2.10.0 garde l'installateur Debian,
  sans question, au style de l'Atelier.

## Chantiers clos
Socle serveur et PKI de test, Liaison bornes (mTLS, enrôlement, battement), ISO serveur (LUKS2/TPM,
nftables, Podman), Borne connectée, Journal d'audit chaîné et mises à jour centralisées, Console
(charte v2, sans JS), utilisateurs et clés USB, ISO des bornes depuis le serveur, rapports de
passage, Quarantaine optionnelle, CI locale (`lab/ci-locale-bu.sh BRANCHE`). Détail : notes de version.

## Feuille de route (décidée le 21/11/2026, révisée le 25/12/2026)

Une version = une seule famille de fonctions ; tests + non-régression 950 si la borne change + preuve labo Proxmox, publication, puis la suivante. Détail, décisions et architecture cible : [docs/suite/point-serveur-2026-11-21.md](docs/suite/point-serveur-2026-11-21.md).

Sécurité d'abord ; porte de sortie de chaque version : revue de sécurité, CI, QEMU, 950, labo Proxmox, mise à jour depuis la précédente, retour arrière, doc. 2.0.1 fiabilité (USB ppoll, ISO serveur complète, banc QEMU, HTTPS, version) · 2.0.2 défauts du labo + noms · E1 étude de conformité (en parallèle, avant 2.4) · 2.1.0 grandes images ISO (Debian 13, Windows 11 : liste officielle ou analyse complète, sortie FAT32/exFAT/NTFS au choix) · 2.2.0 comptes administrateurs + D13 · 2.3.0 journal structuré + Syslog · 2.4.0 TPM serveur, AC hors passerelle, PKI de production · 2.5.0 chiffrement des bornes · 2.6.0 PIN par administrateur · 2.7.0 mises à jour signées du serveur + retour arrière · 2.8.0 borne en charte v2 et 3D · 2.9.0 Atelier expliqué, commande `barbacane` sans question, installation au style de l'Atelier · 2.10.0 premier démarrage du serveur guidé, sauvegardes et réglages dans la Console, réglages du serveur par commande, journaux gardés 12 mois au moins pour le niveau DR · **étape « première borne réelle »** (sans numéro, ci-dessous) · 2.11.0 installation modulaire + rôles séparés · étude E3 (faite le 25/12) · **2.12.0 deuxième antivirus, liste blanche, chiffrement du disque des bornes hors ligne, traçabilité de la borne autonome et profil « Préparation IGI 1300 »** · **2.13.0 borne autonome : « entrée seule », PIN administrateurs nominatifs hors ligne, export signé, règles YARA Forge** (ci-dessous) · 2.14.0 utilisateurs hybride puis utilisateur identifié hors ligne · 2.15.0 quarantaine par la borne · 2.16.0 dépôt vers le SI · 2.17.0 ergonomie et statistiques · 3.0.0 contrôle postes. Module SOC/SIEM abandonné le 24/12/2026.

### 2.13.0 (publiée le 26/12/2026) : rapprocher la borne autonome de l'IGI 1300

Demande de l'utilisateur (25/12/2026). L'[étude E3](docs/suite/etude-conformite-e3.md) est faite. Ordre retenu, le profil « Préparation
IGI 1300 » activant chaque ajout dès sa livraison :
1. **« Entrée seule »** : ports par rôle et clés d'entrée imposés, « Blanchir », gravure et clés démarrables désactivables (G6, G7). Écrit, essayé en machine virtuelle et avec de vraies clés : [entree-seule.md](docs/suite/entree-seule.md).
2. **PIN administrateurs nominatifs hors ligne** (G3). Écrit, essayé en machine virtuelle : [comptes-borne-autonome.md](docs/suite/comptes-borne-autonome.md).
3. **Export signé et chaîné** (G8). Écrit, essayé en machine virtuelle : [export-signe.md](docs/suite/export-signe.md).
4. **Règles YARA Forge**, gratuites, au choix dans les mises à jour (demande du 25/12, hors IGI) : [moteurs-et-liste-blanche.md](docs/suite/moteurs-et-liste-blanche.md) §4.

L'utilisateur identifié hors ligne (G2, suite) attend une version après la 2.14.0. Restent hors du logiciel : agrément ou dérogation, homologation, produit
de chiffrement agréé, locaux, personnes. Aucun écran ni document ne dit la borne conforme.

### 2.14.0 (publiée le 26/12/2026) : utilisateurs hybrides, corrections de la borne

Comptes locaux et annuaire ensemble, liaison entre les deux, annuaire réglé dans la Console, lu toutes les heures :
[annuaire.md](docs/suite/annuaire.md). Essayé avec un Active Directory Samba de 1 300 comptes. Sur la borne : limites de ClamAV
plus comptées comme des menaces, durées et tailles plus justes. Essais :
[essais-2.14.0.md](docs/suite/essais-2.14.0.md).

### Suite (feuille de route acceptée par l'utilisateur, 26/12/2026)

- **2.15.0** (assemblée, pas publiée) : adresses des bornes par le SI ou par le serveur, équipements autorisés et alerte
  ([reseau-bornes.md](docs/suite/reseau-bornes.md)) ; borne réinstallée reconnue ([reconnaissance-machine.md](docs/suite/reconnaissance-machine.md)) ;
  supervision par Checkmk ([checkmk.md](docs/suite/checkmk.md)). Essais PVE à faire : [essais-2.15.0.md](docs/suite/essais-2.15.0.md).
- **2.16.0** : installation des bornes connectées par le réseau (UEFI HTTPS Boot), au choix de l'administrateur ; clé USB par défaut. Pas de PXE classique.
- **2.17.0** : utilisateur identifié sur la borne hors ligne.
- **3.0.0** : essais sur du vrai matériel, relecture de sécurité, nouvelle clé de signature.

### Étude E3, objectif d'origine (24/12/2026)

Objectif **futur** de l'utilisateur (24/12/2026). L'étude lira le texte officiel en détail et donnera la liste précise de ce
qui manque à la borne autonome, en séparant ce que le logiciel peut apporter, ce qui dépend d'un agrément et ce qui revient à
l'organisme. Elle ne porte ni sur le serveur ni sur les bornes connectées. Point de départ :
[E1, §5](docs/suite/etude-conformite-e1.md). Aucune promesse IGI 1300, et la borne autonome doit
rester utilisable sans serveur ni réseau.

### Étape « première borne réelle », après la 2.10.0

Tout est testé en machine virtuelle : c'est le plus gros risque restant. À réunir avant de commencer :
- un **poste physique** fourni par l'utilisateur, dont le disque sera effacé (matériel : manuel, §2) ;
- une **clé de signature de production neuve**, créée hors ligne par l'utilisateur seul (`cle.creer` ou menu de l'Atelier), sauvegardée au coffre.

À vérifier sur le poste : installation depuis la clé, démarrage sécurisé et TPM matériel, écran tactile, ports USB, vraies
clés, disque NVMe et espace de travail, lecteur de disques s'il y en a un, fluidité, mise à jour signée avec la clé de production,
coupure de courant. La 2.11.0 peut avancer en parallèle si le poste tarde ; aucune mise en service avant cette étape.

## E1 — étude de conformité (documentaire, fusionnée)
[docs/suite/etude-conformite-e1.md](docs/suite/etude-conformite-e1.md) : tableaux exigence → état → écart → version ; bloquants avant 2.4 (purge non implémentée, secrets en fichiers, export du journal) ; questions sur le niveau visé.

## v2.0.2 (publiée le 21/11/2026)
Défauts du labo du 21/11 : page 500 ponctuelle (admin-02), message de jeton, écran « Clé détectée »,
noms de site libres, doc barbadmin, noms fonctionnels ([labo](docs/preuves/2026-11-21-labo-proxmox/README.md)).

## v2.0.3 (publiée le 22/11/2026) : reprise des correctifs usbsas du CEA
Fait : base `c75c7eb`, écarts 1/3/8/10 retirés, 12 et 13 ajoutés, jiff 1.0, nix 0.32 ([notes](docs/notes-de-version/v2.0.3.md)).
151 commits amont depuis notre base `69ebcf4`, surtout du durcissement : `fsrw/ntfs3g` et `ff`
(fermetures, noms, NUL), `dev2scsi` (lectures hors périphérique, isolement, secteurs 4K, ISO9660),
`comm`/seccomp, `net` (TLS 1.3, limites). Reprise commit par commit, chaque reprise dans
`docs/noyau/ecarts.md`, même porte de sortie que les autres versions. Contributions envoyées au CEA
(fork `Titouanlvt/usbsas`) : `usbdev-allow-ppoll`, `usb-transfer-timeouts`. Avec : dépendances
`nix` 0.32 et `jiff` 1.0 (dependabot).

## v2.1.0 (publiée le 22/11/2026) : grandes images ISO
Image officielle vérifiée puis copiée en flux (écart 14), analyse complète avec plafond et
estimation, format de sortie au choix ([notes](docs/notes-de-version/v2.1.0.md)).

## v2.2.0 (publiée le 22/11/2026) : comptes administrateurs + D13
Comptes gérés dans la Console (4 rôles, `.p12`, politique, dernier accès), double validation
généralisée (comptes, certificats, révocation d'un site, activation et export de la quarantaine ; sa désactivation reste à un seul administrateur),
séparation des remises, D13 raccordée, migration des comptes 2.1.0
([notes](docs/notes-de-version/v2.2.0.md), [référence](docs/suite/comptes-administrateurs.md)).
Preuves ([dossier](docs/preuves/2026-11-22-v2.2.0/README.md)) : CI locale FIN 0, banc serveur
66 OK, banc borne 3/3, migration 2.1.0 → 2.2.0 14 OK, campagne 950 57 OK.
Choix à valider par l'utilisateur : `docs/suite/decisions.md` (22/11, v2.2.0).

## v2.3.0 (publiée le 23/11/2026) : journal structuré, Syslog, conservation
Format structuré (JSON par ligne, RFC 3339 UTC, identifiant, gravité RFC 5424), export Syslog
RFC 5424 en TLS 1.3 (mTLS possible) ou en clair signalé, file persistante (le journal) avec remise
confirmée, alertes ; durée de conservation réglée par double validation (365 j, 180–730 j, préavis
7 j), purge quotidienne des passages, rotation du journal d'audit en segments scellés (ancre
signée) et purge, purge des sauvegardes ; consultations journalisées ; migration 2.2.0 avec préavis
([notes](docs/notes-de-version/v2.3.0.md), références `docs/suite/journal-*.md`). Écarts E1 n° 1 et
n° 3 traités. Choix à valider : `docs/suite/decisions.md` (23/11, v2.3.0).

## v2.4.0 (publiée le 01/12/2026) : clés dans le TPM, CA hors de la passerelle, PKI de production
Service des clés `barbacane-cles` (TPM 2.0 générique par tpm2-tools, compte dédié, sockets par rôle) :
toutes les clés et secrets du serveur dans le TPM, aucune clé privée en fichier ; CA bornes et
administrateurs hors de la passerelle (profils fixés, CRL qui ne fait que grossir) ; mode production
par défaut (PKI de TEST refusée), mode test visible ; cérémonie de la racine hors ligne scriptée
(`ceremonie-racine.sh`, procès-verbaux, 2 clés USB chiffrées), `barbacane-pki` ; sauvegardes signées
par le TPM ; migration 2.3.0 (`barbacane-migrer-2.4`, transition signée de la clé d'audit). Écart E1
n° 2 traité ([notes](docs/notes-de-version/v2.4.0.md), [référence](docs/suite/cles-tpm.md)).
Choix à valider : `docs/suite/decisions.md` (01/12, v2.4.0).

## v2.5.0 (publiée le 08/12/2026) : chiffrement des bornes
Borne en ligne : disque LUKS2 déverrouillé par le TPM 2.0 (PCR 7), installation refusée sans TPM ;
clé de secours créée au premier enrôlement, chiffrée pour une clé d'échange née dans le TPM du
serveur (attestée par la clé TLS, vérifiée par un processus root sans réseau), remise dans la
Console (« Disques des bornes ») par double validation au seul demandeur ; rescellement au TPM par
la clé de secours dans l'administration de la borne. S-08 corrigé (espace de travail effacé aussi
au démarrage, après 10 min d'abandon, borne hors service si l'effacement échoue ; swap à clé
éphémère sur toutes les bornes). Borne hors ligne : disque inchangé. Migration 2.4.0 :
réinstallation validée en remplacement (enrôlement conservé). ([notes](docs/notes-de-version/v2.5.0.md),
[référence](docs/suite/chiffrement-bornes.md)). Preuves ([dossier](docs/preuves/2026-12-07-v2.5.0/)) :
CI locale FIN 0, banc borne en ligne (swtpm) 3/3, banc serveur 122 OK, campagne 950 57 OK, migration
2.4.0 → 2.5.0 11 OK. Choix à valider : `docs/suite/decisions.md` (02/12, v2.5.0).

## v2.5.1 (publiée le 08/12/2026) : reprise des correctifs usbsas du CEA, dependabot
Base amont `ca019d5` (06/12, usbsas 0.3.5) : 201 commits rejoués (151 sur le noyau) ; écarts 2 et 13
retirés (nos PR #685 et #686 fusionnées par le CEA), 12 réécrit ; bac à sable (PROT_EXEC, Landlock,
forbid unsafe), lecture limitée à la partition, HID durci (S-06 réduit), options inconnues refusées,
protocole par pages ; dependabot (actix-web, cc, bitfield, jiff, futures-lite) et avis RUSTSEC
([notes](docs/notes-de-version/v2.5.1.md), choix validés le 07/12). Rebasée sur la v2.5.0 (`3a1d2bd`).
Preuves ([dossier](docs/preuves/2026-12-08-v2.5.1/)) : CI locale `--iso` FIN 0 (borne hors ligne
construite), banc borne en ligne 3/3, migration 2.5.0 → 2.5.1 14 OK, campagne 950 57 OK, banc
serveur 122 OK après correction d'un défaut de la 2.5.0 (export Syslog : remise au moins une fois).

## v2.6.0 (publiée le 22/12/2026) : PIN d'administration nominatifs des bornes en ligne
PIN personnel de 6 chiffres par compte administrateur ou opérateur, défini dans la Console (mot de
passe exigé) ; cache haché (Argon2id, poivre des bornes dérivé du poivre scellé dans le TPM, 32 entrées,
7 jours) distribué aux bornes à chaque battement ; transition puis PIN partagé refusé ; verrous par
administrateur et global ; chaque action faite sur la borne au journal d'audit du serveur au nom de
l'administrateur (schéma 4). Borne hors ligne inchangée ([notes](docs/notes-de-version/v2.6.0.md),
[référence](docs/suite/pin-administrateurs.md)). Choix à valider : `docs/suite/decisions.md` (01/12, v2.6.0).

## v2.7.0 (publiée le 23/12/2026) : mises à jour signées du serveur et retour arrière
Paquet signé hors ligne, retour automatique en cas d'échec ou de coupure de courant, retour à la demande ; menu
dans le terminal pour créer les ISO, avec ou sans Internet ; borne : clé reformatée après une ISO (écart 7),
données cachées dans les archives (S-11) ([notes](docs/notes-de-version/v2.7.0.md),
[référence](docs/suite/maj-serveur.md)). Preuves ([dossier](docs/preuves/2026-12-22-v2.7.0/)) : CI locale avec ISO
FIN 0, mise à jour du serveur 95 OK, serveur neuf 137 OK, borne en ligne 58 OK, borne 950 148 OK.
Choix à valider : `docs/suite/decisions.md` (22/12) et délais du [plan de MCS](docs/suite/plan-mcs.md).

## Reporté après 2.0.2 (reprend les [notes v2.0.0](docs/notes-de-version/v2.0.0.md))
- **PKI et passerelle** : ~~clés dans le TPM, refus des certificats TEST, service PKI séparé,
  cérémonie~~ (v2.4.0) ; restent : vérification sur TPM matériel, renouvellement de la seule CA
  serveur, changement de clé d'une CA du serveur sans réinstallation.
- **Enrôlement** : PostgreSQL (double validation des révocations massives : faite en 2.2.0).
- **ISO serveur** : machine physique avec TPM matériel et démarrage sécurisé, re-scellement (shim,
  `systemd-pcrlock`), ~~faillock, AIDE~~ (2.11.0), GNSS/radio, sauvegarde planifiée (2.10.0).
- **Audit et mises à jour** : export automatique des empreintes (le scellement quotidien est fait en 2.3.0), `chattr +a`,
  clé distincte pour le `.bcu` serveur, plancher étendu, diffusion par lot avec double validation.
- **Interface web** : service systemd durci, pare-feu d'administration, facteur matériel
  des administrateurs, comparaison aux exports d'audit, fin du journal.
- **Utilisateurs et clés USB** : rattachement aux rapports, mode par borne, rôles de site (D13 raccordée en 2.2.0).
- **Borne en ligne** : clé de la borne dans le TPM, session jointe aux rapports, captures des nouveaux écrans ; chiffrement du disque des bornes hors ligne (2.12.0, `chiffrement-bornes.md` §6), re-chiffrement en place.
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
