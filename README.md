<div align="center">
  <img src="docs/charte/logos/barbacane-relief.svg" width="112" alt="">
  <h1>BARBACANE</h1>
  <p><strong>Borne de décontamination pour clés USB et disques optiques, hors ligne ou reliée à un serveur de gestion.</strong></p>
  <p>
    <a href="https://github.com/Titouanlvt/Barbacane/actions/workflows/ci.yml"><img src="https://github.com/Titouanlvt/Barbacane/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
    <a href="https://github.com/Titouanlvt/Barbacane/actions/workflows/iso.yml"><img src="https://github.com/Titouanlvt/Barbacane/actions/workflows/iso.yml/badge.svg" alt="ISO"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPLv3-1C1F22" alt="Licence GPLv3"></a>
    <img src="https://img.shields.io/badge/Debian-13-8A6420" alt="Debian 13">
  </p>
</div>

<p align="center">
  <img src="docs/captures/borne/jour/05-resultat.png" width="49%" alt="Résultat de l'analyse : menaces détectées et fichiers refusés">
  <img src="docs/preuves/serveur-web/captures/tableau-jour.png" width="49%" alt="Console du serveur : supervision des bornes">
</p>

## Ce que c'est

- **Borne autonome** : poste dédié sous Debian 13, **jamais relié au réseau**. Elle lit une
  clé USB ou un disque optique **sans le monter** (pile USB en espace utilisateur issue d'usbsas,
  processus isolés par seccomp et Landlock), analyse chaque fichier, archives comprises (ClamAV,
  règles YARA si l'organisme en fournit, extraction dans bubblewrap), puis **copie** les fichiers sains vers une clé de sortie, les
  **grave**, ou **blanchit** le support. Rapport à chaque passage ; en cas de doute, tout est refusé.
- **Suite en ligne** : le **Serveur Barbacane** (ISO durcie, PKI, **Liaison bornes** en TLS 1.3
  mutuel, **Console** d'administration web, **Journal** d'audit chaîné, mises à jour centralisées,
  utilisateurs locaux et annuaire, ISO des bornes, **Quarantaine** optionnelle, comptes administrateurs à double
  validation, export **Syslog**, clés du serveur dans le **TPM**) et la **Borne connectée** (la même
  borne + `barbacane-agent`, seule connexion sortante, vers le serveur ; disque chiffré LUKS2
  déverrouillé par son TPM, clé de secours déposée chiffrée au serveur). Aucun nom de fichier ne
  quitte la borne.

La Borne autonome fonctionne sans serveur : aucun code réseau n'entre dans son ISO.

## Versions publiées

| Version | Date | Contenu | Notes |
|---|---|---|---|
| `v1.0.0` | 19/11/2026 | Borne autonome | [notes](docs/notes-de-version/v1.0.0.md) · [preuves](docs/preuves/2026-11-19-v1.0.0/README.md) |
| `v2.0.0` | 21/11/2026 | + Serveur Barbacane et Borne connectée | [notes](docs/notes-de-version/v2.0.0.md) · [preuves](docs/preuves/2026-11-21-v2.0.0/README.md) |
| `v2.0.1` | 21/11/2026 | correctifs : ISO serveur complète (Console), seccomp usbsas-usbdev, certificat de la Console | [notes](docs/notes-de-version/v2.0.1.md) · [preuves](docs/preuves/2026-11-21-labo-proxmox/README.md) |
| `v2.0.2` | 21/11/2026 | défauts du labo du 21/11, noms fonctionnels | [notes](docs/notes-de-version/v2.0.2.md) |
| `v2.0.3` | 22/11/2026 | reprise des correctifs d'usbsas (CEA) dans le noyau | [notes](docs/notes-de-version/v2.0.3.md) |
| `v2.1.0` | 22/11/2026 | grandes images ISO (liste officielle signée ou analyse complète, FAT32/exFAT/NTFS) | [notes](docs/notes-de-version/v2.1.0.md) · [preuves](docs/preuves/2026-11-22-v2.1.0/README.md) |
| `v2.2.0` | 22/11/2026 | comptes administrateurs, double validation, D13 | [notes](docs/notes-de-version/v2.2.0.md) · [preuves](docs/preuves/2026-11-22-v2.2.0/README.md) |
| `v2.3.0` | 23/11/2026 | journal structuré, export Syslog (TLS 1.3), conservation et purges | [notes](docs/notes-de-version/v2.3.0.md) · [preuves](docs/preuves/2026-11-23-v2.3.0/) |
| `v2.4.0` | 01/12/2026 | clés du serveur dans le TPM, CA hors de la passerelle, PKI de production | [notes](docs/notes-de-version/v2.4.0.md) · [preuves](docs/preuves/2026-12-01-v2.4.0/) |
| `v2.5.0` | 08/12/2026 | chiffrement des bornes en ligne (LUKS2/TPM), clé de secours, S-08 | [notes](docs/notes-de-version/v2.5.0.md) · [preuves](docs/preuves/2026-12-07-v2.5.0/) |
| `v2.5.1` | 08/12/2026 | noyau usbsas 0.3.5 (CEA), Syslog « au moins une fois », dependabot | [notes](docs/notes-de-version/v2.5.1.md) · [preuves](docs/preuves/2026-12-08-v2.5.1/) |
| `v2.6.0` | 22/12/2026 | PIN d'administration par personne (bornes en ligne), sécurité de la borne, noyau usbsas `f5046b0` | [notes](docs/notes-de-version/v2.6.0.md) · [preuves](docs/preuves/2026-12-22-v2.6.0/) |
| `v2.7.0` | 23/12/2026 | mises à jour signées du serveur, retour arrière, menu de création des ISO | [notes](docs/notes-de-version/v2.7.0.md) · [preuves](docs/preuves/2026-12-22-v2.7.0/) |
| `v2.8.0` | 23/12/2026 | borne en charte v2 : relief, scènes 3D, textes accordés | [notes](docs/notes-de-version/v2.8.0.md) · [preuves](docs/preuves/2026-12-23-v2.8.0/) |
| `v2.9.0` | 23/12/2026 | Atelier expliqué, commande `barbacane` sans question, installation au style de l'Atelier | [notes](docs/notes-de-version/v2.9.0.md) · [preuves](docs/preuves/2026-12-23-v2.9.0/) |
| `v2.10.0` | 24/12/2026 | Premier démarrage du serveur guidé, commande `barbacane` sur le serveur, sauvegardes et mise à jour depuis la Console, préréglages, administrateur seul, objets 3D redessinés | [notes](docs/notes-de-version/v2.10.0.md) · [preuves](docs/preuves/2026-12-24-v2.10.0/) |
| `v2.10.1` | 25/12/2026 | Lecteur optique USB (Dell DW316) jamais pris pour une clé, affichage de la Console corrigé, installation plus claire | [notes](docs/notes-de-version/v2.10.1.md) · [preuves](docs/preuves/2026-12-24-v2.10.1/) |
| `v2.11.0` | 25/12/2026 | Serveur : rôles séparés, modules, certificat d'administrateur sur carte à puce, verrouillage après échecs, contrôle d'intégrité | [notes](docs/notes-de-version/v2.11.0.md) · [preuves](docs/preuves/2026-12-25-v2.11.0/) |
| `v2.12.0` | 25/12/2026 | Borne autonome : disque chiffré, journaux gardés jusqu'à 5 ans, profils dont « Préparation IGI 1300 », fichiers autorisés, deuxième antivirus facultatif ; corrige un défaut de sécurité de l'export | [notes](docs/notes-de-version/v2.12.0.md) · [preuves](docs/preuves/2026-12-25-v2.12.0/) |
| `v2.13.0` | 26/12/2026 | Borne autonome : réservée à l'entrée, un compte par administrateur, exports signés, ports désignés retrouvés à chaque démarrage, règles YARA Forge au choix ; port d'entrée protégé contre l'effacement, ISO refusée sans base antivirus | [notes](docs/notes-de-version/v2.13.0.md) · [preuves](docs/preuves/2026-12-26-v2.13.0/) |
| `v2.14.0` | 26/12/2026 | Serveur : comptes locaux et annuaire (Active Directory, LDAP) ensemble, réglé dans la Console, PIN à refaire signalés après une restauration ; borne : fichier trop complexe refusé sans être compté comme une menace, durées et tailles plus justes | [notes](docs/notes-de-version/v2.14.0.md) · [preuves](docs/preuves/2026-12-26-v2.14.0/) |

Suite : la [feuille de route](AVANCEMENT.md).

## Construire les ISO

En root sur Debian 13. Un **menu dans le terminal** fait tout : clé de signature, création des ISO, copie
sur clé USB, mises à jour. Il prépare aussi une clé USB pour créer les ISO sur un poste **sans Internet**.

```shell
apt-get install -y git
git clone https://github.com/Titouanlvt/Barbacane.git barbacane && cd barbacane
systeme/atelier.sh
```

Tout se fait aussi sans menu ni question, par une personne, un script ou une IA extérieure :
`systeme/barbacane chercher "créer une ISO"`, puis `systeme/barbacane executer …` (manuel, §3.6).

Les ISO s'installent sans question et sans réseau ; elles **effacent le
disque interne**.

Les mêmes opérations par commandes, pour les scripts (ou dans un conteneur `debian:trixie --privileged`) :

```shell
apt-get install -y minisign
borne/update/barbacane-update-keygen ~/cles-barbacane        # clé de signature des mises à jour
cp ~/cles-barbacane/barbacane-maj.pub systeme/iso/maj.pub

# Borne autonome (défaut : aucun code réseau)
systeme/iso/build-iso.sh --sortie barbacane.iso

# Borne connectée générique (CA serveur épinglée, adresse et ports de la passerelle)
systeme/iso/build-iso.sh --profil en-ligne --ca-serveur ca-serveur.pem --serveur 10.20.0.5 \
    --port-enrolement 43118 --port-service 43117 --sortie barbacane-en-ligne.iso

# Serveur (TPM 2.0 exigé), avec les ISO des bornes de la même version embarquées
serveur/iso/build-iso-serveur.sh --port 43117 --port-enrolement 43118 \
    --iso-borne-en-ligne barbacane-en-ligne.iso --iso-borne-hors-ligne barbacane.iso \
    --sha256-bornes SHA256SUMS --sortie barbacane-serveur.iso
```

Options complètes : `--help` de chaque script. **[Manuel Barbacane (PDF)](docs/Barbacane-installation.pdf)**
(Borne autonome, Serveur Barbacane, Bornes connectées ; source [Markdown](docs/Barbacane-installation.md)) ;
Borne connectée : [borne-en-ligne.md](docs/suite/borne-en-ligne.md) ; serveur :
[serveur-iso.md](docs/suite/serveur-iso.md). PKI de production : cérémonie de la racine hors ligne
(`serveur/pki/ceremonie-racine.sh`, [cles-tpm.md](docs/suite/cles-tpm.md)) ; `serveur/pki/racine-test.sh`
ne produit qu'une PKI de **TEST**, refusée par un serveur en mode production.

> **Jamais sur un hyperviseur.** Les scripts et paquets refusent un hôte Proxmox (`/etc/pve`).

## Organisation du dépôt

| Dossier | Contenu |
|---|---|
| `noyau/` | pile de lecture/écriture USB isolée, issue d'usbsas (CEA) ([écarts](docs/noyau/ecarts.md)) |
| `borne/` | `client` (interface), `analyzer`, `optique`, `badge`, `admind`, `parcours`, `update`, `agent` (Borne connectée) |
| `serveur/` | `pki`, `cles` (service des clés, TPM), `protocole`, `passerelle`, `audit`, `maj`, `web`, `iso`, `iso-bornes`, `sauvegarde`, `commande` (commande `barbacane`), `maj-serveur` ([README](serveur/README.md)) |
| `systeme/` | ISO de la borne (`iso/`), paquets Debian, unités systemd, pare-feu, durcissement, Ventoy, mkosi (expérimental) |
| `tests/` | mock et EICAR, interface sous Xvfb, mises à jour, ISO sous QEMU, serveur, suite, campagnes Proxmox, CI locale |
| `docs/` | documentation, charte, notes de version, preuves |

## Documentation

| | |
|---|---|
| Manuel | [**Manuel Barbacane** (PDF)](docs/Barbacane-installation.pdf) · [source](docs/Barbacane-installation.md) |
| Borne autonome | [utilisation](docs/exploitation.md) · [administration](docs/administration.md) · [installation](docs/installation.md) |
| Conception | [borne](docs/conception.md) · [disques optiques](docs/conception-optique.md) · [supports démarrables](docs/conception-demarrable.md) · [espace de travail](docs/conception-espace-travail.md) · [suite](docs/conception-barbacane-suite.md) |
| Suite en ligne | [vue d'ensemble, FAIT/PRÉVU](docs/suite/README.md) · [décisions](docs/suite/decisions.md) · [comptes administrateurs](docs/suite/comptes-administrateurs.md) · [journal et Syslog](docs/suite/journal-syslog.md) · [clés dans le TPM](docs/suite/cles-tpm.md) · [chiffrement des bornes](docs/suite/chiffrement-bornes.md) |
| Sécurité | [revue de sécurité](docs/revue-securite.md) · [dossier d'homologation](docs/suite/dossier-homologation.md) · [incident Proxmox](docs/incident-proxmox.md) |
| Tests et preuves | [tests](docs/tests.md) · [**preuves**](docs/preuves/README.md) · [performances](docs/performances.md) |
| Noyau | [architecture](docs/noyau/architecture.md) · [écarts avec usbsas](docs/noyau/ecarts.md) |
| Charte | [charte graphique](docs/charte/README.md) (v2, borne et Console) |

## Sécurité

- **Niveau visé : Diffusion Restreinte** pour la suite (serveur traité comme un SI DR) ;
  cryptographie RGS : P-384/P-256, TLS 1.3, AES-256-GCM, Argon2id. Le projet n'homologue pas :
  la décision revient à l'autorité d'homologation de l'organisme.
- **Fait** : clés et secrets du serveur dans le TPM (v2.4.0), double validation des opérations
  sensibles (v2.2.0), cérémonie PKI de production (v2.4.0), disque des bornes en ligne chiffré
  (v2.5.0) et des bornes autonomes (v2.12.0), certificat d'administrateur sur carte à puce possible
  (v2.11.0, pas encore essayé avec une vraie carte). **Prévu** : preuve sur machine physique avec TPM matériel et démarrage sécurisé
  (preuves avec `swtpm` seulement), re-scellement TPM
  ([feuille de route](AVANCEMENT.md)). Hors projet : chiffreur IP agréé DR, poste
  d'administration dédié.
- Les mises à jour sont des paquets `.bcu` signés hors ligne (minisign), revérifiés par la borne,
  sans retour à une version antérieure.

## Développement

```shell
tests/phase1-mock.sh                                   # noyau en mode mock + EICAR
cargo test                                             # tout le workspace
cargo build -p barbacane-admind && tests/maj/maj.sh    # mises à jour signées
tests/ci-locale.sh                                     # mêmes vérifications que la CI GitHub
docs/pdf/generer.sh                                    # Manuel Barbacane en PDF (pandoc + weasyprint)
```

Dépendances (Debian 13) : `pkgconf clang cmake libssl-dev libkrb5-dev libseccomp-dev libudev-dev
libusb-1.0-0-dev protobuf-compiler libdbus-1-dev libwayland-dev libxkbcommon-dev libfuse3-dev libpcsclite-dev
clamav-daemon 7zip bubblewrap minisign xorriso dosfstools mtools exfatprogs ntfs-3g`.

## Licence

GPLv3 ([LICENSE](LICENSE)). Le noyau de lecture USB provient d'[usbsas](https://github.com/cea-sec/usbsas)
(CEA, GPLv3) ; Barbacane en maintient une copie dans `noyau/` et y reprend les
correctifs du CEA ([écarts](docs/noyau/ecarts.md)).
`noyau/fscommon` est une copie sous licence MIT.
