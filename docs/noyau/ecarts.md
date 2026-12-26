# Écarts du noyau par rapport à usbsas (CEA)

Base : `cea-sec/usbsas`, commit `1645f75` (branche `main` du 23/12/2026, version toujours 0.3.5).

## Reprise du 23/12/2026 (`f5046b0` → `1645f75`), pour la 2.15.0
3 commits amont hors fusions, 2 rejoués ; `63af71d` ne touche que `doc/kiosk.md`, non repris.

- **Troncature interdite** (`ff593ee`) : Landlock ABI 3. Un processus d'usbsas ne peut plus vider un fichier qu'il n'a le droit que de lire.
  Aucune exigence nouvelle sur le noyau Linux : les règles réseau demandaient déjà l'ABI 4 (Linux 6.7 ; Debian 13 : 6.12).
- `337c521` : commentaires seulement (l'analyseur est interrogé toutes les 3 secondes).
- Note amont de `63af71d`, valable pour la borne connectée : ce bac à sable ne limite que les ports TCP, ni l'UDP ni les adresses.
  C'est nftables qui le fait.

## Reprise du 22/12/2026 (`ca019d5` → `f5046b0`)
136 commits amont hors fusions, 119 rejoués (« noyau : reprise amont <commit> », même méthode que la
v2.5.1). Les 17 autres ne touchent que des parties non reprises (`usbsas-client`,
`usbsas-analyzer-server`, `doc/`, `README.md`, `Cargo.lock`). Conflits résolus à la main : `4d03059`
(fscommon) et `38326c7` (écart 7 déplacé tel quel dans `usbsas-dev2scsi/src/partitions.rs`).

Ce que cela apporte à la borne :
- **libusb 1.0.30** (`77741b9`) : CVE-2026-23679, descripteurs USB tronqués ; libusb est compilée dans
  les processus qui ouvrent la clé inconnue ;
- **clés piégées** : boucles de clusters FAT/exFAT, dossiers contenant eux-mêmes (ISO 9660, exFAT, FAT),
  lectures bornées, noms invalides ou ambigus ignorés (`11b7629`, `1e728c4`, `9f9d865`, `3793345`),
  initialisation SCSI limitée dans le temps (`de0eef5`) ; cibles de fuzzing `*/fuzz` (hors workspace,
  voir l'écart 15) ;
- périphériques de plus de 2 Tio (`f20957a`), ntfs-3g 2026.12.17 (`b020180`), fatfs 0.4 (`a04d1a4`).

Changements de comportement :
- **Filtres** (`56c52f6`) : comparés au nom du fichier et de chacun de ses dossiers, plus au chemin.
  L'ancien filtre `contain = ["/$recycle.bin/"]` n'aurait plus rien trouvé : `exact = "$recycle.bin"`
  dans `systeme/etc/config.toml`, et corrigé par le `postinst` sur les bornes mises à jour.
- **Landlock obligatoire** (`d09668e`) : un processus refuse de démarrer si le noyau Linux n'applique
  pas toutes ses règles (ABI 4, Linux 6.7 ; Debian 13 : 6.12).
- **Destination** à secteurs autres que 512 octets refusée (`644832f`).
- **`usbsas-server`** installe `/etc/sysctl.d/90-usbsas.conf` (`e961e0f`, mêmes valeurs que
  `90-barbacane.conf`) et bloque plus de pilotes dans `/etc/modprobe.d/usbsas.conf` (`0723c19`) : réseau,
  série, audio et vidéo USB. **Une borne en ligne reliée par un adaptateur ou une station d'accueil
  Ethernet USB perdrait le réseau.**
- **Liste d'autorisation USB** (`7534e87`) : règle udev et script installés mais sans effet tant que le
  noyau n'est pas démarré avec `usbcore.authorized_default=0` (non activé ici ; réduirait S-06).
- Indicateur de sécurité (`fb6150c` et suivants) : client amont seulement, non utilisé ; seules ses
  options de configuration sont reprises.

Copies de crates : `noyau/ext4-view`, `noyau/fatfs` et `noyau/rusb` (avec libusb) ajoutées, chacune avec
son `PROVENANCE.md` ; `noyau/bootsector` retirée (0.3.0 publiée sur crates.io, même code).

## Reprise de la v2.5.1 (base `ca019d5`, 06/12/2026, usbsas 0.3.5)
Les 201 commits amont (hors fusions) depuis `c75c7eb` ont été rejoués un par un sur le noyau
(151 commits « noyau : reprise amont <commit> », v2.5.1, même méthode que la v2.0.3 : différence de
chaque commit limitée aux crates du noyau, appliquée par `git apply -3 --directory=noyau`). Les
50 autres ne touchent que des parties non reprises :
- `usbsas-client` (16 commits : durcissement du service, journal des actions, FAQ…) : interface amont
  non utilisée (la borne a `borne/client`) ;
- `usbsas-analyzer-server` (`04820e7` TLS, et sa part de `3c6fad7`, `3a9725e`, `8c1ec21`) : la borne a
  son propre analyseur (`borne/analyzer`) ; l'ancien serveur ne sert qu'aux tests du noyau ;
- `live-iso`, `debian/` racine, constructions reproductibles (image Docker, `cargo-deb` épinglé,
  dates), `.github/`, `python/`, `doc/`, `Cargo.lock` et la chaîne de compilation épinglée
  (`rust-toolchain.toml`, 1.99.1 ; Barbacane épingle 1.100.0 dans `systeme/rust/installer-rust.sh`) :
  Barbacane construit ses paquets par `systeme/build-debs.sh` et son ISO par `systeme/iso/` ;
- le `Cargo.toml` racine amont : ses changements sont reportés à la main dans celui du workspace
  (renommage `usbsas-usbsas` → `usbsas`, `[workspace.package]`, `[patch.crates-io]`, voir plus bas) ;
- `usbsas/assets/config.toml` (rapports écrits par défaut, FAQ, `max_entries`…) : fichier ajouté au
  noyau pour le test des filtres qui le lit, mais **non installé** : le paquet garde
  `../config.example.toml` (conffile inchangé, voir v2.0.3), la borne installe le sien
  (`systeme/etc/config.toml`).

Conflits résolus à la main pendant le rejeu (note dans chaque commit) : `8e32939` (écart 2, seuls
nos commentaires différaient), `8e026ef` et `400181c` (écart 12, réécrit), `2c22fa4` (renommage
suivi dans Barbacane), `33f4326` (test de l'écart 14), `022e9f8` (fscommon), `cca6fa2` (écart 12).

Bases précédentes : `c75c7eb` (21/11/2026, v2.0.3) ; `69ebcf4` (usbsas-usbsas 0.3.4), dont les 151
commits amont jusqu'à `c75c7eb` ont été rejoués en v2.0.3, sauf la réécriture de
`usbsas-analyzer-server` (`14dfd4c`, `fd9746f`, `82f28b8`), `usbsas-client` (`78cf7f2`, `d662267`,
`790207a`, `0cc9d50`), le conffile du paquet (`0ad9073`, partie `assets/config.toml` : la mise à jour
signée échouait), la documentation, `debian/`, `.github/` et `Cargo.lock`. Les commits
`usbsas-fsrw` du 02/11 (`5d143fd`…`47da6bc`) étaient déjà présents (écart 3).

## Différences hors code (v2.5.1)
- **Renommage amont `usbsas-usbsas` → `usbsas`** (`2c22fa4`) suivi : crate `noyau/usbsas`, binaire
  `/usr/libexec/usbsas` ; le paquet garde son nom `usbsas-server` (service et surcharge Barbacane
  inchangés). `systeme/build-debs.sh`, `tests/phase1-mock.sh`, `tests/ui/env.sh`,
  `tests/garde-fou/scripts.sh`, `borne/parcours/tests/e2e.rs` suivent.
- **Versions unifiées** (`3c6fad7`) : les crates du noyau héritent de `[workspace.package]`, donc de
  la version de Barbacane (2.5.1) et non de 0.3.5 ; le paquet `usbsas-server` passe de 0.3.4 à 2.5.1
  (croissant pour apt). `usbsas-hid` garde sa version propre comme en amont : 0.5.0 → 0.5.1.
- **Crates corrigées** (`705197d`, `022e9f8`, `ca94e13`) : l'amont remplace `ntfs`, `fscommon` et
  `bootsector` de crates.io par des dépôts git (`[patch.crates-io]`) ; Barbacane, dépôt autonome,
  en garde des copies relues : `noyau/ntfs` (losynix/ntfs `eaf00fa`), `noyau/bootsector`
  (losynix/bootsector `e0af534`), `noyau/fscommon` (`8970625`), chacune avec son `PROVENANCE.md`,
  hors workspace. `usbsas-fsrw` déclare `fscommon = "0.1"` comme l'amont ; `usbsas-files2fs` garde le
  chemin `../fscommon` (l'amont y garde la dépendance git).
- **Service `usbsas-server` durci par l'amont** (`31d292a`, `3a9725e`, `8c1ec21`, `fa7f293` :
  `DevicePolicy=closed`, `NoExecPaths`, `SystemCallFilter`, `MemoryDenyWriteExecute`, `UMask=0077`,
  limites de débit des journaux…) : repris tel quel ; la surcharge Barbacane
  (`systeme/systemd/usbsas-server.service.d/barbacane.conf`) garde `UMask=0007`, `MemoryMax=8G` et
  ajoute `MemoryHigh=7G` (amont : 3G/4G, trop peu pour une clé de plusieurs Go).

## Options amont par défaut et valeurs de la borne (v2.5.1)
| Option (commit amont) | Défaut amont | Borne | Raison |
|---|---|---|---|
| `[report] write_local` activé dans le fichier livré (`d0bc79e`) | fichier livré seulement | inchangé (`write_dest = false`) | le rapport usbsas porte les noms des fichiers : jamais écrit sur la clé de sortie (D2) ; `write_local` ne sert qu'au client amont, non installé ; la borne écrit ses propres rapports |
| `max_entries` (`b806053`) | 100 000 | 100 000 (défaut) | au-delà, transfert refusé ; l'analyseur a ses propres limites |
| `max_disk_images` (`d53eb34`) | 3 | **0** | la borne ne demande jamais d'image disque (menu Outils du client amont) : refusée ; ajouté par le `postinst` sur les bornes mises à jour |
| suppression des fichiers de travail au démarrage (`7a89ae6`) | si `keep_tmp_files` faux | actif (`keep_tmp_files = false`) | une session tuée (seccomp, mémoire) ne laisse plus de fichiers d'utilisateur |
| options inconnues refusées (`fadb01d`) | toujours | — | test `borne/parcours/tests/config_usbsas.rs` : le fichier de la borne, et celui d'une borne ancienne complété par le `postinst`, sont acceptés |
| 3 périphériques HID au plus (`dd51be1`) | fixe (`MAX_HID_USERS`) | 3 | voir S-06 dans `docs/revue-securite.md` |
| avertissement si `ports_hid` non réglé (`4922733`) | journal au démarrage | journal | ports à relever sur chaque modèle (S-06) |

## Écarts devenus inutiles (v2.5.1)
- **2** (délais USB alignés sur Linux) : notre PR cea-sec/usbsas #685, fusionnée (`8e32939`) ;
  le code est identique, seuls nos commentaires différaient.
- **13** (`ppoll`/`poll` dans le fil udev) : notre PR #686, fusionnée (`4fd7ad4`) ; après
  `c804a93` (énumération dans un fil dédié), notre bloc faisait double emploi et a été retiré
  (`usbsas-sandbox/src/usbdev.rs` identique à l'amont).

## Écarts devenus inutiles (v2.0.3)
- **1** (seccomp masqué) : identique à l'amont `6bd82f1` (+ `b7a8406`) ; plus aucune différence de code.
- **3** (reprise fsrw/usbsas) : absorbé par la nouvelle base.
- **8** (délai de 12 h) : remplacé par l'amont `da593f3` / `99490e2` : délai de chaque envoi calculé sur
  sa taille (30 s + 1 s par 256 Kio, soit environ 5 h 30 pour 4,9 Go), `tcp_user_timeout` de 30 s.
- **10** (étiquette FAT12/16) : identique à l'amont `893c004`, version amont reprise.
Leurs sections ci-dessous sont gardées pour l'historique.

## Écarts restants (v2.5.1)
4 (preinst Proxmox), 5 (dossier local analysé), 6 (allow bindgen ; l'amont `2d7737e` en ajoute un
autre, le nôtre reste nécessaire), 7 (ISO hybride), 9 (Ventoy ; champ `bootable` ajouté aux tests
amont qui construisent `RequestInitTransfer`), 11 (RewriteImage), 12 (http de bouclage, réécrit en
v2.5.1 : constructeur `HttpClient::for_url`), 14 (image officielle portée comme fichier ; son test
gardé à côté du module de tests amont de `usbsas-config`), 16 (taille des secteurs de la source),
17 (effacement réservé à une destination, après la 2.12.0).

Le code usbsas n'est modifié que par les écarts listés ci-dessous (commits dédiés). Le noyau est dans `noyau/`, le code de la borne dans `borne/`.
Ajouts hors code : `docs/`, `.github/workflows/ci.yml` et `iso.yml`, les copies `noyau/fscommon`,
`noyau/ntfs`, `noyau/ext4-view`, `noyau/fatfs` et `noyau/rusb`.

## Écarts appliqués

### 1. seccomp `files2fs` : comparaison du descripteur sur 64 bits
- Symptôme : `files2fs` est tué (SIGSYS) au formatage ; le transfert clé → clé échoue (« failed to fill whole buffer »).
- Cause : la règle `lseek` compare l'argument 0 sur 64 bits, or les 32 bits hauts du registre ne sont pas garantis nuls
  pour un `int` (ABI x86_64). Observé : `lseek(0x55bb00000003, 0x1fe, SEEK_SET)`. Dépend du compilateur.
- Correctif (`usbsas-sandbox/src/*.rs`) : toutes les comparaisons de l'argument 0 (descripteur) passent en
  `Cmp::MaskedEq` avec masque `0xffffffff` (le noyau ne lit que 32 bits pour un `int`). À proposer au CEA en PR.

### 2. Délais USB alignés sur Linux (`usbsas-mass-storage`, `usbsas-scsi`) — repris par l'amont (`8e32939`), retiré en v2.5.1
- Symptômes, sur une clé lente (Phison 13fe:4200, ~1 à 4 Mo/s) pendant un blanchiment :
  1. après 27 min d'effacement : « timed out reading CSW, retrying (1/3) … (2/3) » puis
     « usb error during status stage: Operation timed out » ;
  2. après 1 h 46 : « usb error during data-in stage: Operation timed out ».
  Affiché « usbsas : bad request » ; la clé reste effacée sans être réécrite.
- Cause : pendant les longues écritures, les clés bon marché marquent des pauses internes
  (vidage de cache, ramasse-miettes de la mémoire flash) de plus de 5 s ; usbsas n'accordait
  que 5 s par transfert USB (Linux : 30 s par commande).
- Test modifié (à signaler) : `csw_timeouts_are_retried` vérifiait 2 expirations tolérées sur 3 ; il
  vérifie maintenant 1 tolérée sur 2 (même propriété, nouvelle valeur), il n'est pas affaibli.
- Correctif : délai de transfert 5 s → 30 s (`usbsas-mass-storage/src/lib.rs`) et
  `CSW_READ_ATTEMPTS` 3 → 2 (`usbsas-scsi/src/lib.rs`), soit 60 s d'attente du statut.
  Aucune donnée n'est relue ni réécrite : on attend seulement plus longtemps la même commande.

### 3. Reprise des correctifs amont de `usbsas-fsrw` et de `usbsas-usbsas`
- Constat (revue de sécurité du 14/11/2026, docs/revue-securite.md, S-02) : 25 commits du CEA sur
  les lecteurs de systèmes de fichiers manquaient au noyau (fusion `-s ours` de main) ; plusieurs
  corrigent des défauts mémoire atteignables par une clé piégée : double fermeture d'inode NTFS,
  inodes non fermés sur erreur, horodatages qui débordent, noms invalides, chemins contenant NUL (FAT).
- Correctif : `noyau/usbsas-fsrw` remplacé par la version amont (commit `0af6969` du dépôt, dossier
  inchangé jusque-là côté Barbacane) ; commit amont `4005053` appliqué à `usbsas-usbsas/src/states.rs`
  (plus de panique sur une version d'analyseur non prise en charge).
- Tests apportés : `nul_in_path`, `malicious_on_disk_timestamp`, `invalid_names`, `failed_mount_releases`,
  `timestamp_clamped`, `concurrent_mkntfs`… ; phase 1, e2e de la borne (FAT et NTFS) au vert.
- Non repris (hors usage de la borne) : `907301e` (espace disque avant téléchargement réseau ; la borne
  n'utilise pas la source réseau).

### 4. Paquets `usbsas-server` et `usbsas-hid` : refus sur un hôte Proxmox (`preinst`)
- Contexte : incident du 15/11/2026 ([../incident-proxmox.md](../incident-proxmox.md)). Ces paquets
  posent des règles udev et modprobe (`usbsas-hid` : `hid.conf`, `99-usbsas-hid.rules`) qui
  rendraient un hyperviseur inutilisable s'ils y étaient installés par erreur.
- Correctif : `noyau/usbsas/debian/preinst` (ex-`usbsas-usbsas`) et `noyau/usbsas-hid/debian/preinst` (nouveaux,
  aucun code Rust touché) sortent en erreur si `/etc/pve` existe, avant la copie des fichiers.
- Test : `tests/garde-fou/paquets.sh` (VM de test ; CI : `tests/garde-fou/ci-workflows.patch`). Spécifique à Barbacane, pas à proposer au CEA.

### 5. Analyse des fichiers d'un dossier local source (`usbsas-usbsas/src/states.rs`)
- Constat (campagne optique du 15/11/2026, VM 921) : un disque optique lu par `barbacane-optique` est
  présenté à usbsas comme dossier local (`[[src_local_dirs]]`). En amont, la décision d'analyser
  (`analyze_usb`, `analyze_cmd`…) ne s'applique qu'aux sources USB : les fichiers d'un dossier local
  n'étaient **jamais analysés**. Sur la borne, l'interface l'a refusé (« analyse introuvable ») ;
  aucun fichier n'a été copié.
- Correctif : une source `LocalDir` vers une destination commande (la passe d'analyse de la borne,
  par laquelle passe tout disque) est analysée selon `analyze_cmd`, comme une clé. Les autres
  transferts depuis un dossier local (dossier de préparation, déjà analysé, vers la clé de sortie)
  restent comme en amont (une première version qui les réanalysait cassait le test bout en bout).
- Test : `tests/proxmox/optique.sh`, étape `image` (EICAR caché dans la 1re session du disque bloqué,
  fichiers sains copiés). Spécifique à l'usage de Barbacane ; proposable au CEA (option de configuration).

### 6. Liaisons ntfs-3g générées : avertissement `unsafe_op_in_unsafe_fn` (`usbsas-fsrw/ntfs3g/src/n3g_c.rs`)
- Constat : à chaque construction, deux avertissements E0133 dans `bindings.rs`, code **généré**
  par bindgen (édition 2024), pas écrit à la main ; ils noyaient les messages utiles.
- Correctif : `#![allow(unsafe_op_in_unsafe_fn)]` dans le module qui inclut les liaisons, comme les
  autres `allow` déjà présents pour ce code généré. Aucun changement de comportement.

### 7. ISO hybride copiée sur une clé (Etcher, Rufus « mode DD ») : système ISO 9660 ignoré (`usbsas-dev2scsi/src/partitions.rs`)
- Constat (campagne du 16/11/2026, image d'une ISO Debian netinst copiée telle quelle sur une vraie
  clé) : la table de partitions de l'ISO hybride ne déclare qu'une partition EFI (FAT), reconnue ; le
  système ISO 9660 n'était cherché que si **aucune** partition n'était reconnue. Seuls les 3 fichiers
  EFI étaient lus (sur 1 011) ; un blanchiment aurait effacé l'ISO en ne gardant que ces 3 fichiers.
- Correctif : la signature `CD001` (octet 0x8001 ou 0x8801) est toujours cherchée ; si elle est
  présente, la partition qui démarre au secteur 0 (ou une partition ajoutée couvrant le
  périphérique) est déclarée ISO9660. La borne choisit la plus grande partition lisible : l'ISO.
- Test : `tests/proxmox/preuve.sh`, étape `reel` (scénario `etcher`).
- Complément (2.7.0, 22/12/2026) : un formatage n'efface pas toujours les descripteurs d'une ISO copiée
  auparavant (octets 0x8000 à 0x9000, avant la première partition) ; la clé reformatée était encore lue comme
  une ISO (erreur « invalid volume descriptor », ou ancien contenu). L'ISO n'est plus retenue si son premier
  descripteur est effacé, ou si un système de fichiers reconnu commence dans le volume ISO et finit après lui.
  Reste ambigu : une petite partition entièrement contenue dans la taille de l'ancienne ISO (lue comme une ISO).
- Tests : `reste_d_iso_sur_cle_reformatee_ignore`, `iso_hybride_avec_partition_ajoutee`.

### 8. Envoi à l'analyseur coupé au bout de 30 s (`usbsas-net/src/lib.rs`)
- Constat (Dell OptiPlex 7090, puis campagne du 16/11/2026 sur une clé de 4,9 Go) : « Remote server
  error » / « reqwest error: error sending request ». Le client HTTP **bloquant** de reqwest applique
  par défaut un délai global de 30 s à chaque requête ; l'envoi de l'archive de session (plusieurs Go)
  à l'analyseur local dure plus longtemps et était coupé net (l'analyseur journalise « end of file
  before message length reached », alors que l'espace de travail était largement libre).
- Correctif : délai global de 12 h au lieu de 30 s (le délai de connexion de 30 s est conservé) ;
  d'abord `timeout(None)`, borné le 17/11/2026 pour qu'une connexion bloquée ne fige jamais la borne. L'analyseur
  est local (127.0.0.1) ; un arrêt du service ferme la connexion et l'erreur remonte toujours.
- Test : `tests/proxmox/preuve.sh`, étape `volumineux`.

### 9. Clé Ventoy reconstruite : écriture de secteurs bruts après le système de fichiers (`usbsas-fs2dev`, `usbsas-usbsas`, protocoles)
- Besoin (17/11/2026) : blanchir une clé Ventoy **sans la rendre inutilisable**, sans jamais
  recopier sa zone de démarrage (non vérifiable). usbsas ne savait écrire qu'un système de
  fichiers couvrant toute la clé.
- Correctif :
  - `RequestInitTransfer.bootable` ; refusé si la destination n'est pas une clé USB ou si la zone
    de démarrage de confiance n'a pas été chargée ;
  - configuration `ventoy = "<dossier>"` (`boot.img`, `core.img`, `ventoy.disk.img`, décompressés,
    issus de la version de Ventoy embarquée dans la borne), lue **avant** l'application du bac à
    sable de la session ;
  - files2fs crée la partition de données du secteur 2048 jusqu'à la partition `VTOYEFI`
    (fin de clé moins 32 Mio, alignée sur 1 Mio) ;
  - fs2dev : après l'écriture du système de fichiers, nouvel état acceptant `WriteRaw`
    (secteur, données en secteurs entiers, 120 Kio au plus, dans la clé) puis `End` ;
  - usbsas écrit le secteur 0 (code de démarrage de `boot.img`, identifiant aléatoire, table :
    partition 1 active, partition 2 type 0xEF), `core.img` à partir du secteur 1 et
    `ventoy.disk.img` dans `VTOYEFI` — mêmes emplacements que `Ventoy2Disk.sh` en mode MBR.
- Limite : table MBR, donc clés de 2 Tio au plus (`ventoy::part2_start` refuse au-delà).
- Tests : `usbsas/src/ventoy.rs` (disposition, découpage) ; `tests/proxmox/preuve.sh`,
  étape `ventoy` (clé reconstruite comparée octet par octet à la version embarquée, puis démarrée
  dans une VM).

### 10. Étiquette des partitions FAT12/FAT16 lue au bon endroit (`usbsas-dev2scsi`)
- Constat (17/11/2026, passages parallèles n° 4 et 5) : une clé Ventoy n'était jamais reconnue,
  si bien que « Blanchir en gardant démarrable » n'était pas proposé. La partition `VTOYEFI` est en
  FAT16 ; usbsas lisait son étiquette aux octets 0x26..0x31 (signature de secteur étendu et numéro de
  série) au lieu de 0x2B..0x36.
- Correctif : lecture aux octets 0x2B..0x36 (même structure que FAT32, décalée de 0x1C).
- Test : `tests/proxmox/preuve.sh`, étape `ventoy` (choix « démarrable » affiché).

### 11. Réécriture d'une image officielle vérifiée (`usbsas-usbsas`, protocole)
- Besoin (17/11/2026) : une clé Etcher ou Rufus « mode DD » porte une image disque complète
  (ISO hybride). Le blanchiment classique la rend non démarrable ; sa zone de démarrage ne peut
  pas être analysée. Si l'image est une image **officielle** déclarée par l'administrateur (liste
  signée, la même que celle de l'analyseur), la remettre à l'identique est sûr.
- Correctif : requête `RewriteImage { id, sha256[], max_size }`, état `RewriteImageState` :
  1. lecture des secteurs de la clé (scsi2files) vers l'image de session (files2fs en mode
     brut, comme `ImgDisk`), avec une empreinte SHA-256 calculée au fil de la lecture et
     comparée à la liste à chaque frontière de 2048 octets (taille d'un bloc ISO 9660) ;
  2. **aucune correspondance** : erreur, rien n'est écrit sur la clé ;
  3. correspondance sur N octets : effacement complet (fs2dev), puis écriture des N premiers
     octets de l'image de session — exactement ceux qui ont été hachés — avec un vecteur de
     bits construit par usbsas.
- Limite : lecture bornée à `max_size` (16 Gio côté borne).
- Tests : `states.rs` (`image_reconnue_a_la_bonne_frontiere`, `bitvec_des_premiers_secteurs`),
  `parcours` (`liste_images_lue`).

### 12. http en clair accepté vers une adresse de bouclage seulement (`usbsas-net/src/lib.rs`, v2.0.3, réécrit en v2.5.1)
- Constat : l'amont (`de888f1`, `ea238ef`) impose https et TLS 1.3 à l'analyseur, au téléversement et
  au téléchargement, sauf construction avec la feature `allow-http`. L'analyseur de la borne écoute
  `http://127.0.0.1:8042` : usbsas-analyzer aurait refusé toute analyse.
- Correctif : `allow-http` n'est PAS activée (elle lèverait TLS pour toutes les URL). `is_loopback_http`
  accepte seulement `http://` vers une adresse IP de bouclage (127.0.0.0/8, `::1`, pas de nom
  `localhost`) ; pour une telle URL le client ne suit aucune redirection. Toute autre URL : https et
  TLS 1.3 comme en amont.
- v2.5.1 : l'amont (`400181c`) sépare `check_url_scheme(url, allow_http)` et `HttpClient::with_http`
  (http permis en tests unitaires). L'écart est réécrit dessus sans toucher à `HttpClient::new` ni aux
  tests amont : `check_url` passe `ALLOW_HTTP || is_loopback_http(url)`, et le nouveau constructeur
  `HttpClient::for_url` (utilisé par l'analyseur, le téléversement et le téléchargement) construit un
  client sans https imposé ni redirection pour une URL de bouclage, sinon `new` (https, TLS 1.3).
  Le téléchargement construit son client avec l'URL de la configuration (l'URL vient maintenant de
  la requête, `8e026ef`) : une URL de bouclage dans la requête avec une configuration https reste
  refusée (`https_only`).
- Test : `usbsas-net` `loopback_tests::loopback_http` (bouclage, `localhost`, IP privée, nom piège,
  refus sans `ALLOW_HTTP`) ; phase 1 et e2e (analyseur sur 127.0.0.1).

### 13. `ppoll`/`poll` autorisés dans le fil udev d'usbdev (`usbsas-sandbox/src/usbdev.rs`, v2.0.1) — repris par l'amont (`4fd7ad4`), retiré en v2.5.1
- Constat (v2.0.1, `874c334`) : libudev attend parfois avec `ppoll` pendant l'énumération (au
  démarrage) ; le processus était tué (SIGSYS, appel 271) par intermittence. Écart présent depuis la
  v2.0.1 mais absent de cette liste ; ajouté lors de la revue v2.0.3. Proposé au CEA (branche
  `usbdev-allow-ppoll` du fork `Titouanlvt/usbsas`).
- Correctif : `ppoll` (et `poll` hors aarch64) autorisés ; ils n'attendent que sur des descripteurs
  déjà ouverts.

### 14. Image officielle portée comme fichier : vérification et copie en flux (`usbsas-usbsas`, protocole, v2.1.0)
- Constat (mesure du 21/11/2026 sur la borne 950, espace de travail 15 Go) : une ISO Windows 11
  officielle de 8,9 Go posée comme fichier sur une clé est refusée en 10 s par `FileSelectionState`
  (« Not enough space » : 2 × taille > espace, archive de session + système de fichiers de sortie) ;
  la liste blanche de l'analyseur n'est jamais atteinte.
- Correctif : requête `OfficialFile { path, sha256[], size[], copy }`, acceptée dans `BrowseSrc`
  (après `OpenPartition`), sur le modèle de l'écart 11 (même liste signée, même principe : rien
  n'est écrit sans empreinte reconnue) :
  1. `copy = false` : le fichier est lu et haché sans rien stocker ; la réponse donne l'empreinte et
     si le couple (empreinte, taille) figure dans la liste. La session reste dans `BrowseSrc` :
     le client peut ensuite lancer l'analyse normale (empreinte différente) ou terminer.
  2. `copy = true` (destination clé USB) : contrôles AVANT toute copie (taille présente dans la
     liste, FAT32 et fichier > 4 Gio - 1, place sur la clé, espace de travail pour **une** copie) ;
     copie en flux source → système de fichiers de sortie (files2fs), SHA-256 au fil de la lecture,
     pas d'archive de session ni d'analyse ; la clé de sortie n'est écrite (fs2dev) que si
     l'empreinte figure dans la liste ; sinon erreur et rien n'est écrit. Les octets écrits sont
     ceux qui ont été hachés : une clé source qui renverrait d'autres données à la seconde lecture
     est refusée.
- Liste bornée par usbsas : option de configuration `official_images` (chemin de la liste signée
  « sha256 taille nom », lue avant l'application du bac à sable, comme l'écart 9) ; si elle est
  présente, seuls les couples (empreinte, taille) qui y figurent sont acceptés, quoi que le client
  envoie (un client compromis ne peut pas faire passer un fichier sans analyse). Liste absente ou
  illisible : aucune image acceptée. Sans l'option : liste du client (comme l'écart 11).
- Le reste du transfert (`TransferDst`, rapport) est celui de l'amont.
- Tests : `states.rs` (`liste_validee`, `place_controlee_avant_ecriture`), `usbsas-config`
  (`official_images_parsed`) ; `parcours` (e2e : image copiée en exFAT et NTFS, empreinte refusée
  sans rien écrire),
  (`liste_images_lue`, tailles) ; campagne 950 (`lab/rapide-v210.sh`, ISO Windows 11).

### 15. Cibles de fuzzing appliquées aux copies de `noyau/` (`usbsas-*/fuzz/Cargo.toml`)
- Constat : ces `Cargo.toml` remplacent `ntfs`, `fscommon`, `ext4-view`, `fatfs` et `rusb` par les
  branches git de l'amont : le fuzzing n'aurait pas porté sur le code embarqué dans la borne.
- Correctif : `[patch.crates-io]` vers `../../<crate>`, `Cargo.lock` régénérés. Code des cibles inchangé.
- Lancement : `tests/fuzz.sh` (`docs/tests.md`). Spécifique à Barbacane.

### 16. Lecteur optique USB reconnu à sa réponse SCSI (`usbsas`, `scsi`, `mass-storage`, `fs2dev`, protocoles)
- Constat : un CD ou DVD dans un lecteur USB externe (Dell DW316) est lu par usbsas, comme une clé. La
  borne proposait donc « Blanchir la clé », qui échouait : usbsas n'écrit que sur des secteurs de 512
  octets, ceux d'un disque optique en font 2048. Rien n'était écrit sur le disque. L'interface USB ne
  suffit pas à reconnaître ces lecteurs : certains s'annoncent `08:02:50` (optique, déjà exclu des
  sorties par `usbdev`), d'autres `08:06:50`, comme une clé.
- Correctif : `usbsas-scsi` garde le type donné par la réponse INQUIRY de l'unité choisie (0x05 : CD/DVD),
  transmis dans `ResponseOpenDevice` puis, avec la taille des secteurs, dans `ResponsePartitions`.
  L'interface ne propose plus le blanchiment d'un lecteur optique ni d'un support aux secteurs autres
  que 512 octets, et `fs2dev` refuse d'ouvrir un lecteur optique en écriture. Requête `DeviceType` :
  ouvre un périphérique, donne son type, puis termine la session ; la borne l'emploie avant de proposer
  une clé de sortie, et refuse tout périphérique qui ne répond pas (lecteur vide compris). Le
  périphérique simulé accepte `USBSAS_MOCK_IN_OPTICAL` (transmise par `usbsas-process`, tests seulement).
- Tests : `usbsas-scsi` (`optical_drive_from_inquiry`), `usbsas-fs2dev` (`sector_size`), `parcours` (e2e :
  sortie simulée acceptée, lecteur optique annoncé comme une clé refusé, CD simulé lu, analysé, copié,
  signalé en lecture seule), `client` (`lecteur_optique_usb_jamais_blanchi`,
  `lecteur_optique_usb_jamais_cle_de_sortie`). Spécifique à Barbacane.

### 17. Effacement et réécriture d'image réservés à une destination (`usbsas/src/states.rs`)
- Constat : `[usb_port_accesses]` n'était appliqué à l'écriture que par `InitTransfer`. `Wipe` (amont) et
  `RewriteImage` (écart 11) acceptaient toute clé vue : un écran détourné pouvait effacer la clé du port d'entrée.
- Correctif : les deux exigent `is_dst`, comme `InitTransfer`. Sans ports désignés, toute clé est source et destination :
  « Blanchir » est inchangé.
- Test : `parcours` (e2e : clé source seulement, effacement et réécriture refusés, contenu intact ; blanchiment d'une
  clé source et destination accepté). `Wipe` est à proposer à l'amont.
