# Notes pour Claude Code — projet BARBACANE

Borne autonome de décontamination USB (Debian 13) et suite en ligne (Serveur Barbacane, Borne connectée,
Console, Liaison bornes, Journal, Quarantaine). Versions publiées : v1.0.0 à v2.16.0 (19/11 – 27/12/2026 ;
v2.4.0 clés dans le TPM, v2.5.0 chiffrement des bornes, v2.5.1 noyau usbsas 0.3.5,
v2.6.0 PIN par administrateur, v2.7.0 mises à jour signées du serveur,
v2.8.0 borne en charte v2 et 3D,
v2.9.0 commande `barbacane` et Atelier expliqué,
v2.10.0 serveur guidé, par commande et réglé dans la Console, v2.10.1 corrections,
v2.11.0 rôles séparés et modules du serveur,
v2.12.0 disque chiffré, traçabilité et profils de la borne autonome,
v2.13.0 borne autonome réservée à l'entrée, comptes nominatifs, exports signés,
v2.14.0 comptes locaux et annuaire ensemble,
v2.15.0 réseau des bornes (DHCP du serveur), reconnaissance de machine réinstallée, supervision par Checkmk,
v2.16.0 installation des bornes par le réseau (HTTPS Boot, décochée par défaut)) ; feuille de route dans `AVANCEMENT.md`. Dépôt **autonome**
`Titouanlvt/Barbacane` (plus de dépôt amont ni de dépendance externe au projet), géré
par Claude. Le noyau de lecture USB provient d'usbsas (CEA) et vit dans `noyau/`.

## Règles permanentes (fixées par l'utilisateur)
- Noyau (`noyau/usbsas-*`) : écarts minimaux, chacun documenté dans `docs/noyau/ecarts.md`.
- Rust, sécurité d'abord, petits commits, tests + CI (aucun test désactivé). Interface et docs en français.
- La borne n'est JAMAIS sur le réseau, même à l'installation : seule l'ISO est valable ;
  `systeme/install.sh` = maquette uniquement.
- Design : charte `docs/charte/` (source : artifact Design System de l'utilisateur).
- **Installable et configurable par une personne ET par une IA extérieure** (23/12/2026 ; Claude, Codex, Qwen ou
  autre, sans dépendre d'un fournisseur) : chaque action d'installation et de réglage existe en écran ou en menu, et
  en commande sans question (options, résultat lisible par un programme, code de sortie clair). **Aucune IA dans le
  produit**, ni serveur ni borne ; aucun accès nouveau à la borne.
- Travail sur une branche, fusion dans `main` quand la CI **locale** est verte
  (22/12/2026 : seule vérification ; `[skip ci]` dans le dernier commit de chaque push, jamais de runner auto-hébergé).

## Hôte Proxmox : règles absolues (incident du 15/11/2026, `docs/incident-proxmox.md`)
- Rien de Barbacane ni d'usbsas SUR L'HÔTE : uniquement dans une VM `barbacane-9xx` (900–999).
  `install.sh`, `configurer.sh` et les paquets refusent de toute façon un hôte (`/etc/pve`).
- Jamais modifier sur l'hôte : réseau, pare-feu, modprobe, udev, PAM, GRUB, comptes, services
  (une ligne `iface vmbr0 inet dhcp` a bloqué le démarrage de l'ancien hôte).
- Avant toute autre modification de l'hôte (`qm create`, `apt install`…) :
  `zfs snapshot rpool/ROOT/pve-1@avant-<étape>`. Outils de dev (shellcheck, pandoc, cargo) : dans `bu`/`bb`.
- Ne jamais lire `/root/BARBACANE/.env`. L'ancien NVMe (pool importé `ancien`) : lecture seule.
- Jeton GitHub sans droit `workflow` : une modification de `.github/workflows/` ne peut pas être
  poussée par Claude (patch fourni dans `tests/garde-fou/ci-workflows.patch`).

## Organisation
`noyau/` (crates usbsas, chemins relatifs entre elles) · `borne/` (client, analyzer, admind,
parcours, update, optique, agent) · `serveur/` (PKI et cérémonie, service des clés `cles`, passerelle, audit, web, ISO serveur) · `systeme/` (ISO, deb, systemd, durcissement) · `tests/` · `docs/`.
Un seul workspace Cargo ; `.cargo/config.toml` fait pointer `USBSAS_BIN_PATH` sur
`target/release` (binaires mock des tests). Clippy strict sur les crates de la borne seulement.

## Vérifications locales
- `tests/phase1-mock.sh` (noyau mock + EICAR ; donne à assert_cmd le chemin d'usbsas-analyzer-server)
- `cargo fmt --all --check && cargo clippy --no-deps --all-targets -p barbacane-client -p barbacane-analyzer -p barbacane-admind -p barbacane-parcours -- -D warnings && cargo test`
- `cargo build -p barbacane-admind && tests/maj/maj.sh`
- `shellcheck systeme/*.sh systeme/iso/*.sh systeme/kit/*.sh tests/*.sh tests/*/*.sh borne/update/barbacane-update-*`
- Actions par commande (`systeme/barbacane chercher|executer`), menu de création des ISO (`systeme/atelier.sh`, qui lance ces actions) et poste sans Internet : `sudo tests/atelier/menu.sh`
  (constructions simulées ; tmux, dialog, minisign, xorriso)
- Interface : `tests/ui/env.sh` (Xvfb **1280×768**, la résolution minimale visée).

## ISO d'installation hors ligne (`systeme/iso/`)
- `build-iso.sh` (root, Debian 13 ou conteneur `debian:trixie --privileged`) : netinst
  officielle + paquets et dépendances + base ClamAV + `maj.pub` (dans `systeme/iso/maj.pub`).
- `preseed.cfg` sans question ; `fin-installation.sh` installe les .deb SANS aucune source apt
  (sinon apt attend la source « cdrom: » et l'installation se fige à 14 %).
- CI : `.github/workflows/iso.yml` (construction + `tests/iso/qemu.sh`), `ci.yml` (le reste).

## Lab Proxmox
- VM existantes : **902 bu** (outils de dev, ISO, CI locale : `ssh -F lab/ssh_config bu`) et **950**
  (borne de développement, installée depuis l'ISO de TEST). Les autres numéros (901, 903, 920, 921,
  930, 940…) ont été supprimés ; ils ne survivent que comme valeurs par défaut de `tests/proxmox/*`
  (VM créées par le script) et dans les preuves archivées. Ponts internes Barbacane : `vmbr11` (bornes) et
  `vmbr10` (administration), sans port physique ni adresse hôte (`/etc/network/interfaces.d/barbacane-labo`).
- `tests/proxmox/preuve.sh` : installation de l'ISO dans une VM sans réseau, PIN, enrôlement,
  transfert, blanchiment, journal ; `REPRISE=1` / `REPRISE=propre`, `PROPRE=1`, `RETOUR=0`.
  Lanceur rapide : `tests/proxmox/campagne-rapide.sh` ; parallèle : `tests/proxmox/parallele.sh` ;
  campagne complète (tous les scénarios, ISO de TEST de la tête) : `lab/rapide-menage.sh` (08/12).
- `tests/proxmox/borne.py` : clics via QMP (tablette absolue ; `mouse_move` HMP est relatif) et OCR
  (tesseract fra, 3 seuils). Libellés sur deux lignes : cliquer sur la 1re.
- Correctifs sans ISO sur la 950 : `tests/proxmox/correctif.sh` (`DEB_REVISION`, ~3 min).
- Disques optiques : lecteur passé en scsi-generic UNIQUEMENT (jamais de passthrough PCI : le
  contrôleur SATA porte le disque système de l'hôte) ; tiroir à refermer à la main (prévenir).
- RTX 4000 non passée aux VM (seule carte d'affichage de l'hôte). Clés Phison très lentes (~4 Mo/s).
- Stockage (22/11/2026, `docs/lab/stockage.md`) : pool **`nvme`** = agrégat (sans redondance) de 2 Micron 2650
  (`/dev/disk/by-id/nvme-2650_Micron_256GB_…03FF`, `…0419`) : disques de bu et de la 950,
  `/nvme/{contenu,correctifs,virt}`. Rien dans `rpool`/`local-zfs` ni `/var/lib/vz` (système seulement).
- Dépôt public : jamais un numéro de série entier (disque, clé), seulement les 4 derniers caractères ; retrouver le disque par
  `ls /dev/disk/by-id/`. Captures comprises.
- **Hôte partagé avec Clautilde** (Claude Code de l'infra LLC) : son pool PVE `clautilde`, ses stockages
  `clautilde` et `clautilde-iso` (disque WDC …4255), ses ponts `vmbr9` (NAT Internet) et `vmbr20` (isolé).
  Ne jamais toucher à ses VM, volumes, stockages ni ponts ; ne jamais utiliser `vmbr9`/`vmbr20` pour Barbacane.

## Pièges encore utiles
- `pkill -f` dont le motif figure dans la commande tue le shell ; jamais `pgrep -f` pour attendre.
- Un script bash en cours d'exécution relit son fichier : ne jamais le réécrire en place.
- `qm set --args` VM allumée reste « en attente » et revient à chaque restauration d'instantané.
- `build-debs.sh` vide son dossier de sortie et limite `CARGO_BUILD_JOBS` à la mémoire libre.
- Mises à jour avec paquets Debian : apt/dpkg via `systemd-run --wait` (sous admind,
  `ProtectKernelModules` vidait l'initramfs) ; jamais `--no-download` ; le postinst ne redémarre
  JAMAIS admind.
- Borne en charte v2 depuis la 2.8.0 : couleurs générées (`docs/charte/outils/jetons.py`, contrôlées par la CI),
  images 3D en cache ; tiny-skia ignore `clip` sur les images et les SVG et rend mal un SVG translucide
  (`docs/charte/realisation.md`). Contrôle visuel : `BARBACANE_GALERIE=1`, construction `x11`.
- Campagne d'une version de la borne : clés émulées ET les deux vraies clés USB du labo (numéros de série
  dans la mémoire du projet), passées en direct à la 950.
- CI publique lisible sans `gh` : `curl api.github.com/repos/Titouanlvt/Barbacane/actions/runs`.
- Journal d'audit (v2.3.0) : schéma chaîné version 2, segments dans `registre/audit-segments/` ;
  lire TOUT le journal avec `Journal::contenus()`/`verifier_tout()`, jamais `lire()` seul (journal actif).
- v2.4.0 : le serveur n'a AUCUNE clé en fichier ; tout passe par `barbacane-cles` (TPM, sockets par
  rôle). Configs en mode `production` par défaut : les tests et scripts d'essai doivent écrire
  `mode = test` (clés en fichiers ou service « fichiers »). swtpm direct (sans gestionnaire) : vider
  les objets transitoires (`tpm2_flushcontext -t`, fait par `tpm.rs`). Bancs : `tests/serveur/tpm.sh`,
  `migration-v240.sh`, `ceremonie-qemu.sh` (live Debian 13.8 dans `/travail/serveur-cache`).
- v2.5.0 : borne en ligne au disque LUKS2/TPM (dracut, comme le serveur) : son disque ne se monte
  plus par nbd sans la clé de secours (bancs : `tests/iso/qemu-chiffrement.sh` la demande au service
  des clés d'essai ; `migration-v250.sh`). Le banc de la borne en ligne exige `lvm2` sur bu. Verrou
  `self.op` d'admind déjà pris pour les opérations authentifiées : ne jamais le reprendre dedans
  (interblocage, test figé 17 h le 01/12).
- v2.6.0 : borne EN LIGNE = PIN nominatifs (cache `pins-administrateurs.json` de l'agent, mode
  `transition` puis `nominatif` définitif, marque `pins-nominatifs` dans l'état d'admind) ; borne hors
  ligne = PIN partagé v1. Audit schéma 4 (`administration_borne`). Bancs : `migration-v260.sh`,
  `qemu-pins.sh` (banc serveur), `tests/iso/qemu-chiffrement.sh` avec `PINS_ESSAI` (exemple `pins-essai`).
- Banc serveur v2.3.0 : `MDP_ADMIN=…` active `tests/serveur/qemu-journal.sh` (console série en root,
  horloge de la VM avancée, collecteur Syslog de test sur l'hôte du banc via guestfwd 10.0.3.100).
- Noyau usbsas 0.3.5 (base amont `f5046b0` du 22/12) : crate et binaire `usbsas` (ex-`usbsas-usbsas`),
  paquet toujours `usbsas-server` ; **toute option inconnue de `/etc/usbsas/config.toml` empêche usbsas
  de démarrer** (test `borne/parcours/tests/config_usbsas.rs`) ; protocole par pages (ReadDir,
  SelectFiles, Report) ; crates corrigées copiées dans `noyau/{fscommon,ntfs,ext4-view,fatfs,rusb}`.
  Reprise de l'amont : rejouer chaque commit (`git diff C^ C -- 'usbsas*'` puis
  `git apply -3 --directory=noyau`), jamais `format-patch -1 -- chemins` (prend un autre commit).
  Bancs v2.5.1 : `lab/{iso,qemu,migration}-v251*.sh`, `tests/iso/migration-v251.sh` ; l'ISO de départ
  d'un banc de migration doit porter la clé de mise à jour de TEST (`--cle-publique`).

- v2.7.0 : serveur mis à jour par paquet signé `.bms` (`barbacane-maj-serveur`, clé distincte de celle des bornes ;
  banc : `MAJ_ISO=…` de `tests/serveur/qemu-serveur.sh`). Menu des ISO : `systeme/atelier.sh`, kit hors réseau
  `systeme/kit/installer.sh`, banc `tests/atelier/menu.sh`. freshclam : toujours par `systeme/iso/base-clamav.sh`
  (AppArmor). bu a un noyau « cloud » sans USB : noyau normal installé, à choisir au démarrage pour une vraie clé.

- v2.9.0 : une action du poste de préparation s'ajoute dans `ACTIONS` de `systeme/barbacane` ; le menu l'appelle, sans logique
  propre. Couleurs de l'installateur Debian : `systeme/iso/couleurs-installateur.sh` (palette de la console ; `fb=false`
  indispensable, sinon bterm garde son bleu ; cdebconf ignore `NEWT_COLORS`). Écrans du menu : 80 × 24 au plus.

- v2.10.0 : commande `barbacane` du serveur (crate `serveur/commande`, table `ACTIONS` de `actions.rs`, guide sans argument). La Console
  n'agit jamais en root : elle écrit un fichier strict dans `registre/serveur/`, une unité `.path` lance `barbacane service …`, qui relit
  tout et répond dans `etat.json`. Bancs : `tests/serveur/qemu-commande.sh` (dans `qemu-serveur.sh`), `tests/serveur/qemu-guide.sh`
  (production sans PKI de test, guide répondu à la console série, cérémonie). Après un changement de dépendance ou de version :
  régénérer `Cargo.lock` (`--locked` partout). `tests/atelier/menu.sh` : lancer sans `CARGO_TARGET_DIR`.

- v2.11.0 : Liaison bornes sous `barbacane-bornes`, Console sous `barbacane-svc` ; droits du registre fermés par défaut dans `roles.sh`.
  Un fichier écrit par les deux comptes passe par `FICHIER_PARTAGE` et un dossier partagé ; n'y jamais suivre un lien. Nouveau réglage de
  `configuration.toml` : l'ajouter aussi dans `configuration_valide` de `systeme/barbacane`. Bancs : `ROLES=1 tests/suite/agent-bout-en-bout.sh`, `tests/serveur/integrite.sh`.

- v2.12.0 : borne autonome, `journaux.rs`, `traces.rs`, `heure.rs`, `profil.rs` d'admind. journald ne supprime plus rien par ancienneté : la purge
  suit un export CONFIRMÉ. Le dossier des rapports appartient à l'analyseur : ne jamais y suivre un lien. Un admind d'essai doit régler
  `journal_dir` et `journald_conf`, sinon il écrit dans `/etc`. Paquet `.bcu` au format 2 = Debian calculé depuis l'ISO (`--iso-borne`).

- v2.13.0 : borne autonome, `usage.rs` (ports et entrée seule), `comptes.rs`, `signature.rs` d'admind. Le numéro de bus USB change à chaque démarrage :
  jamais le garder ; `barbacane-admind --ports` réécrit `/etc/usbsas/config.toml` avant usbsas, sous son UMask : garder les droits du fichier.
  Le dossier YARA existe toujours : demander le nombre de règles à l'analyseur, ne pas compter les fichiers.

- v2.14.0 : utilisateurs hybrides (`docs/suite/annuaire.md`). Origine des comptes dans `utilisateurs/origines.json`, réglage dans `registre/annuaire/`
  (Console seule). Une synchronisation ne touche jamais un compte local non relié. Banc : `tests/serveur/annuaire-samba.sh` (Samba AD, conteneur
  `--privileged` ; `--servir` pour un serveur installé), jamais sur l'hôte.

- v2.15.0 : adresses des bornes par le SI (défaut) ou par le serveur (`docs/suite/reseau-bornes.md`). DHCP = systemd-networkd, réglage volatil dans
  `/run/systemd/network/`, tri des MAC dans nftables (chaînes `dhcp`, vides par défaut). networkd refuse l'adresse d'un bail à la même MAC venue avec un
  autre identifiant client : bail d'une heure, `ClientIdentifier=mac` sur la borne. nft tait `timeout` d'un élément égal à celui de l'ensemble.
  Une unité lancée par `.path` : `StartLimitIntervalSec=0`, sinon la surveillance s'arrête au 6e changement en 10 s. Banc : `tests/serveur/dhcp.sh` (Docker).
  Borne réinstallée (`docs/suite/reconnaissance-machine.md`) : le modèle de clé TPM de `systeme/machine/barbacane-machine` ne doit JAMAIS changer. Un
  service root de la borne n'écrit jamais dans `/var/lib/barbacane-agent` : dossier de root, ou écriture sous le compte de l'agent (`setpriv`).
  Checkmk (`docs/suite/checkmk.md`) : ni nom ni adresse dans la page lue ; liste de services fixe. Bancs : `tests/suite/machine-tpm.sh`,
  `tests/suite/secours-depot.sh`, `tests/serveur/checkmk.sh`.

- v2.16.0 : installation par le réseau (`docs/suite/installation-reseau.md`), `serveur/commande/src/installation.rs`. Micrologiciels : TLS 1.2 et RSA
  seulement, donc stunnel à part, jamais la passerelle. Clé scellée (`systemd-creds`) : un conteneur d'essai doit avoir `/` en `rshared`, sinon systemd ne
  donne aucun secret au service. Un `BootNext` posé par `virt-fw-vars` ne sert qu'une fois. L'installateur voit l'ISO reçue en `/dev/pmem0` ; c'est le signe
  qui fait poser la question EFFACER. Bancs : `tests/serveur/installation.sh` (Docker), `tests/iso/qemu-installation-reseau.sh`.
  Installateur Debian : `keymap=fr` est ignoré (clavier américain) ; toute question posée doit d'abord charger `fr` variante `latin9` (`choisir-disque.sh`).

- v2.17.0 : utilisateurs de la borne autonome et badge (`docs/suite/utilisateurs-borne-autonome.md`), `utilisateurs.rs` d'admind, crate `borne/badge`.
  L'utilisateur du passage est gardé par admind, jamais donné par l'écran avec l'opération. Compiler demande `libpcsclite-dev`. `pcscd` exige polkit : la
  règle `systeme/polkit/` refuse tout sauf `barbacane-badge` ; ne pas mettre `PrivateNetwork` à `pcscd` (il perdrait les annonces d'udev). Banc :
  `tests/suite/badge.sh` (Docker, lecteur `vpcd`). Aucun essai sur un vrai lecteur : le dire partout où l'option paraît.
  `barbacane` et `usbsas-*` ne doivent JAMAIS exiger un paquet Debian nouveau : la version déjà installée lance apt, et refuserait toute la mise à jour.
  Le badge est donc un paquet à part (`barbacane-badge`, `systeme/badge/paquets.txt`). Banc : `tests/maj/depuis-2.16.sh` (Docker, vrais paquets).

## Travail autonome (règles de l'utilisateur, 17/11/2026)
- Toute commande longue : `timeout`, en arrière-plan avec journal dans `/root/BARBACANE/logs/`,
  attente par `lab/attendre.sh JOURNAL MOTIF ÉCHÉANCE [BLOCAGE]` (jamais `pgrep -f` : se trouve lui-même).
- Rien d'interactif ; ssh en BatchMode (`lab/ssh_config`). VM figée > 15 min : screendump, arrêt, diagnostic.
- 3 échecs sur un même problème : section « Bloquants » de `docs/preuves/README.md`, puis tâche suivante.
- Suivi : `/root/BARBACANE/AVANCEMENT.md` ; commit + push au moins toutes les heures.
- Choix faits sans l'utilisateur : preuve de la liste blanche avec une clé de signature de TEST du lab
  (la phrase de passe de production n'est connue que de l'utilisateur).
- Chantiers en parallèle dans des worktrees `../wt-<chantier>` (dépôt principal : `/root/BARBACANE/usbsas`,
  sur `main` ; anciens dossiers de travail archivés le 08/12 dans `/nvme/contenu/archives-20261208`) ; CI locale avant tout push
  (`timeout 3500 lab/ci-locale-bu.sh BRANCHE`, journal `logs/ci-locale-BRANCHE.log` fini par « FIN 0 ») ;
  ne jamais attendre la CI GitHub.

## Reste à faire
Voir `AVANCEMENT.md` (feuille de route) ; historique des états datés : `git log -- CLAUDE.md`.
