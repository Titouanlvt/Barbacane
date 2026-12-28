# Administration de Barbacane

## 1. Entrer en mode administrateur

Sur l'écran d'accueil (ou l'écran « Clé détectée »), bouton discret
**Administration** en bas à droite → saisie du PIN au pavé numérique à l'écran.

- Le PIN est vérifié par le service `barbacane-admind` (haché **Argon2id**,
  jamais stocké en clair, jamais vu par l'interface).
- **5 échecs** → verrouillage 15 min, puis 30, 60 min… à chaque nouvel échec.
- La session administrateur expire après **15 min** d'inactivité.

Menu : État de la borne · Mettre à jour · Journaux · Profil de sécurité · Clés et ports ·
Limites d'analyse · Utilisateurs · Administrateurs · Date et heure · Disque · Affichage · Redémarrer · Éteindre.

**Un compte par administrateur** (borne autonome) : menu « Administrateurs ». Le premier compte remplace le PIN partagé, définitivement ;
chaque action est ensuite inscrite au nom de son auteur ([détail](suite/comptes-borne-autonome.md)). Créer deux comptes au moins : un PIN
oublié se règle alors depuis l'autre compte.

**Utilisateurs** (borne autonome, facultatif) : identifiant et PIN avant chaque transfert, nom inscrit au rapport, au journal et dans l'export
([détail](suite/utilisateurs-borne-autonome.md)).

PIN perdu, sans autre compte : **réinstaller la borne** avec l'ISO (les clés enrôlées et les réglages sont
perdus, à refaire). Il n'existe volontairement aucune porte dérobée : root est verrouillé,
la borne n'a aucun pilote clavier et le menu de démarrage GRUB est protégé par un mot de
passe aléatoire que personne ne connaît (sinon un clavier branché au démarrage suffirait
à obtenir un shell root).

## 2. Mises à jour hors ligne

### 2.1 <a name="cles"></a>Clés de signature

Sur le poste administrateur (jamais sur une borne), outil `minisign` installé
(`apt-get install minisign`) ; la phrase de passe est demandée deux fois :

```shell
borne/update/barbacane-update-keygen ~/cles-barbacane
```

- `barbacane-maj.key` : clé **secrète**, protégée par phrase de passe. La garder
  hors ligne (clé chiffrée, coffre). Toute personne qui la détient peut faire
  installer n'importe quoi sur les bornes.
- `barbacane-maj.pub` : clé publique, installée sur chaque borne (`/etc/barbacane/maj.pub`).

**Rotation** (clé compromise ou renouvellement) : générer une nouvelle paire,
puis produire un paquet signé avec l'**ancienne** clé contenant la **nouvelle**
clé publique (`--nouvelle-cle`). Une fois ce paquet appliqué, seule la nouvelle
clé est acceptée. En cas de compromission avérée de l'ancienne clé, réinstaller
la clé publique à la main sur chaque borne (mode maintenance).

### 2.2 Préparer un paquet (poste connecté)

**Rien ne ressort de la borne** (v2.12.0) : les mises à jour Debian se calculent depuis l'ISO qui l'a installée. Une clé sortie d'une
borne ne doit pas aller sur un poste connecté à Internet.

1. Sur le poste, Debian 13 relié à Internet : menu de l'Atelier **Mettre à jour**, case « Mises à jour de Debian », ou
   `systeme/barbacane executer maj-borne.preparer --debian`. Badge sur une borne d'avant la 2.17.0 :
   [utilisateurs-borne-autonome.md](suite/utilisateurs-borne-autonome.md).
2. Ou directement (`apt-get update` fait, outils : `minisign zstd clamav-freshclam git xorriso`) :

```shell
borne/update/barbacane-update-prepare \
    --cle ~/cles-barbacane/barbacane-maj.key --sortie ./maj \
    --yara-sources borne/update/yara-sources.exemple \
    --iso-borne ~/iso-barbacane/barbacane-borne-autonome.iso \
    --debs systeme/mkosi/paquets          # usbsas / Barbacane reconstruits
```

Règles YARA Forge, filtrées et prêtes à l'emploi, à la place de `--yara-sources` : case « Règles YARA Forge » du menu, option
`--yara-forge` de `maj-borne.preparer`, ou `borne/update/barbacane-yara-forge ./regles` puis `--yara ./regles` (répétable).

Le script télécharge les signatures ClamAV (freshclam), les règles YARA, les
mises à jour Debian de tout ce que contient l'ISO (avec leurs nouvelles
dépendances), écrit un manifeste (versions, sha256, date), compresse
(`.bcu` = tar.zst) et signe (`.bcu.minisig`). La version est un entier croissant
(par défaut `AAAAMMJJHHMM`).

Chaque paquet reprend tout depuis l'ISO : inutile de savoir ce que la borne a déjà reçu. La borne n'installe que les mises à jour de ce
qu'elle a. Garder l'ISO de chaque borne. Un avertissement cite les paquets de l'ISO absents des sources du poste (activer `contrib`,
`non-free` et `non-free-firmware`).

Une borne **antérieure à la 2.12.0** refuse ce paquet : lui livrer d'abord la 2.12.0 (`--debs`, sans `--iso-borne`). L'ancienne méthode
(`--etat-borne`, avec le `dpkg-status` exporté) reste possible, mais fait passer une clé de la borne sur un poste connecté.

Paquet minimal (signatures seules) : `--cle … --sortie …` sans autre option.

3. Copier `barbacane-maj-<version>.bcu` et `.bcu.minisig` à la racine d'une clé USB.

Fichiers autorisés sans analyse : `--fichiers-autorises LISTE`, où LISTE est la sortie de `sha256sum`. Elle remplace la
précédente ; un fichier vide retire toutes les autorisations. Deuxième antivirus : voir
[moteurs-et-liste-blanche.md](suite/moteurs-et-liste-blanche.md).

### 2.3 Appliquer sur la borne

Administration → **Mettre à jour** → brancher la clé sur le port **d'entrée** →
**Lire et appliquer**.

1. La clé est lue **par usbsas** (pile USB en espace utilisateur, jamais de montage noyau).
2. `barbacane-admind` vérifie la **signature** (fichier entier), refuse toute
   version **inférieure ou égale** à la version installée (anti-retour arrière),
   déballe, contrôle chaque **empreinte** du manifeste et refuse tout fichier non listé.
3. Application : signatures ClamAV puis règles YARA (avec sauvegarde : **retour
   arrière automatique** si le redémarrage de clamd ou de l'analyseur échoue),
   puis paquets Debian (`apt-get` sans aucune source réseau).
4. Rapport à l'écran ; redémarrer si des paquets Debian ont été installés.

Âge des signatures : affiché en permanence en haut à droite ; **alerte** au-delà
de 7 jours (`signatures_max_age_days` dans `/etc/barbacane/client.toml`).

## 3. Journaux et rapports

Administration → **Journaux** :

- **Durée de conservation** : 1, 3 ou 5 ans. La place est vérifiée avant d'accepter (environ 2 Go par an).
- **Exporter le nouveau** : tout ce qui n'a pas encore été exporté, quelle que soit la date du dernier export.
- **Tout exporter** : tout ce que la borne garde encore, si une clé d'export a été perdue.

La clé se branche sur le port de **sortie** ; elle est effacée et formatée en exFAT. Contenu : `rapports/` (un JSON par transfert, avec
la clé source, la clé de sortie, l'opération, le début, la fin et le résultat), `journal.txt`, `etat.json`, `comparaison.md` (profil,
ci-dessous) et `dpkg-status`.

**Rien d'ancien n'est supprimé par la borne avant d'avoir été exporté** : la suppression de ce qui dépasse la durée choisie a lieu à la
fin d'un export réussi. Seule limite : si le journal approche sa taille maximale ou si le disque se remplit, l'accueil affiche « Journaux à
exporter : prévenez l'administrateur ». Passé 100 %, les plus anciennes entrées du journal sont perdues, et l'export suivant le signale.

Un transfert n'est pas arrêté si son inscription échoue : « Opération non inscrite au rapport » s'affiche alors en haut de l'écran jusqu'au
redémarrage. L'opération reste en principe au journal système ; en chercher la cause (disque plein, rapport abîmé) avant de continuer.

Chaque export est signé et numéroté : noter l'empreinte de la borne à la mise en service, puis vérifier chaque export sur le poste de
préparation ([détail](suite/export-signe.md)).

Rapports : `/var/lib/barbacane/rapports/`. Journal système : persistant, 1 Go par an de conservation.
Envoi vers un syslog distant : prévu dans `/etc/systemd/journald.conf.d/barbacane.conf`, désactivé.

## 3 bis. Date et heure

Administration → **Date et heure**, borne autonome seulement : saisir jour, mois, année, heure et minutes au pavé. L'ancienne heure, la
nouvelle et l'écart sont inscrits au journal avant et après le changement. Contrôler l'heure contre une source de confiance à chaque
export : la borne n'a aucune source de temps extérieure.

## 3 ter. Profil de sécurité

Administration → **Profil de sécurité**, borne autonome seulement : Standard, NIS 2 et ISO 27001, Diffusion Restreinte, Préparation
IGI 1300. L'écran compare les réglages aux textes. Détail et limites : [profils-borne.md](suite/profils-borne.md).

## 3 quater. Disque et clé de secours (v2.12.0)

Administration → **Disque** : état du disque (chiffré et scellé au TPM, ou non chiffré), création de la clé de secours
(affichée une seule fois, à garder au coffre hors de la borne), nouveau scellement au TPM après une récupération.
Détails : [chiffrement des bornes](suite/chiffrement-bornes.md) §6.

## 4. Clés et ports

Par défaut, n'importe quelle clé est acceptée en sortie (elle est toujours
effacée et formatée en exFAT). Mode « clés enrôlées » : seules les clés de la
liste (fabricant, produit, numéro de série) sont acceptées ; toute autre clé est
refusée avec un message.

Administration → **Clés et ports** : brancher la clé, cliquer « Enrôler en sortie », puis « N'accepter que ces clés » ;
« Retirer » enlève une clé. Sur une borne en ligne, l'écran garde le nom « Clés de sortie enrôlées ».
Une clé sans numéro de série ne peut pas être enrôlée. Le numéro de série USB
n'est pas une authentification forte (il peut être copié) : ce mode limite les
erreurs et les clés personnelles, il ne remplace pas un contrôle d'accès.

**Entrée seule et ports**, sur le même écran (borne autonome) : désigner le port d'entrée et le port de sortie en y branchant une clé, et
réserver la borne à l'entrée. Détail : [entree-seule.md](suite/entree-seule.md).

## 5. Limites d'analyse

Administration → **Limites d'analyse** : profondeur d'imbrication (défaut 5),
nombre de fichiers extraits (200 000) et taille décompressée (32 Go), comptés **par fichier
racine** (une ISO, une archive) : avant le 16/11/2026, 10 000 fichiers et 4 Go pour toute la clé,
ce qui refusait toute ISO d'installation. Les autres limites (rapport de compression 100:1, durée 300 s
et mémoire 2 Go par extraction, délai de saisie du mot de passe 300 s, 3 essais)
se règlent dans `/etc/barbacane/analyzer.toml`. Dépasser une limite **refuse tout
le conteneur racine**.

Même écran, bouton **Antivirus neuf à chaque passage : oui / non** (non par défaut) : ClamAV repart à neuf au retour à l'accueil.
Pendant ce temps, la borne affiche « Préparation de la borne » et n'accepte aucune clé.

## 5 bis. Affichage : thème et animations

**Administration → Affichage** :
- **Thème** : *Pierre* (clair, par défaut, bureau éclairé) ou *Nuit* (sombre, salle peu
  éclairée). Mêmes couleurs d'état et mêmes contrastes (≥ 4,5:1) dans les deux thèmes
  (charte, `docs/charte/tokens.json`).
- **Animations** : *Normales* ou *Réduites*. Réduites, chaque écran s'affiche directement dans son
  état final (aucune information n'est jamais retardée par une animation).

Le choix est enregistré par `barbacane-admind` (`/var/lib/barbacane/admin/preferences.json`) et
conservé après redémarrage ; il s'applique immédiatement.

## 6. Analyseur central (plusieurs bornes)

Désactivé par défaut. Un serveur Barbacane peut analyser pour plusieurs bornes :

- **Serveur** : `barbacane-analyzer` avec `[server]` (TLS, fichier de jetons
  `<jeton> <nom de la borne>`), voir `systeme/etc/analyzer-serveur.toml.exemple`.
  Les analyses de chaque borne sont isolées ; les refus de jeton sont journalisés.
- **Borne** : même binaire en mode `[relay]` (voir `analyzer-relais.toml.exemple`),
  qui écoute toujours sur 127.0.0.1:8042 : usbsas et l'interface sont inchangés.
  Le certificat du serveur est épinglé. Le pare-feu de la borne doit alors
  autoriser la seule connexion sortante vers le serveur (adapter `/etc/nftables.conf`).
- La lecture de la clé admin (mises à jour) reste locale à la borne.

## 7. Identification par badge

Borne autonome, en option et décochée : Administration → **Utilisateurs**. Le badge remplace l'identifiant, le PIN reste demandé. **Non essayé
sur un vrai lecteur** ([détail](suite/utilisateurs-borne-autonome.md), [lecteurs](suite/lecteurs-badge.md)).
