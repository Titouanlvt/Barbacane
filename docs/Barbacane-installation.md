---
title: "Manuel Barbacane"
subtitle: "Installation et exploitation — Borne autonome, Serveur Barbacane et Bornes connectées"
lang: fr
---

# 1. Vue d'ensemble

## À qui s'adresse ce manuel

Vous devez installer et faire vivre **Barbacane** : des **bornes** qui vérifient les clés USB
(et les disques optiques) d'origine inconnue, et, si vous le choisissez, un **serveur** qui les
supervise. La borne analyse tous les fichiers (antivirus ClamAV, vos règles YARA si vous en
fournissez, contenu des archives) puis :

- **copie** les seuls fichiers sains vers une clé de sortie ;
- ou **blanchit** le support : effacement complet, puis réécriture des seuls fichiers sains.

Aucune connaissance du projet n'est nécessaire. Ce manuel correspond à **Barbacane v2.17.0**.

## Les noms utilisés

Chaque élément porte un nom qui dit ce qu'il fait ; ce sont ceux de la Console et de ce manuel.
Les noms techniques (paquets, services, commandes, chemins) ne changent pas : ils restent entre
`accents graves` dans les commandes.

| Nom | Ce que c'est | Nom technique |
|---|---|---|
| **Borne autonome** | borne hors ligne, sans aucun réseau | profil hors ligne |
| **Borne connectée** | borne rattachée au Serveur Barbacane | profil en ligne, `barbacane-agent` |
| **Clé Barbacane** | clé USB enrôlée (entrée, sortie) | clé enrôlée |
| **Serveur Barbacane** | le serveur et l'ensemble de ses services | `barbacane-serveur` |
| **Console** | interface web d'administration | `barbacane-web` |
| **Liaison bornes** | point d'entrée des bornes (TLS 1.3 mutuel, enrôlement) | `barbacane-passerelle` |
| **Parc** | registre et supervision des bornes, sites, politiques | `barbacane-registre` |
| **Journal** | journal d'audit chaîné et signé | `barbacane-audit` |
| **Quarantaine** | fichiers bloqués, chiffrés (option) | quarantaine |
| **Autorité** | racine PKI hors ligne et autorités de certification | PKI |

## Deux façons d'utiliser Barbacane

| | Borne autonome seule | Suite : serveur + Bornes connectées |
|---|---|---|
| Réseau | **aucun**, jamais | réseau dédié borne → serveur seulement (TLS 1.3 mutuel) |
| ISO de la borne | `build-iso.sh` sans option | `build-iso.sh --profil en-ligne`, ou ISO personnalisée téléchargée depuis le serveur |
| Mises à jour | clé USB, paquet signé | clé USB **ou** diffusées par le serveur (toujours signées hors ligne, revérifiées par la borne) |
| Administration | un compte par administrateur, sur chaque borne | **PIN personnel** de chaque administrateur, défini dans la Console (v2.6.0, §12.6) + Console du Serveur Barbacane (Parc, enrôlement, utilisateurs, Clés Barbacane…) |
| Chapitres | 2 à 9 | 10 à 14 (et 2 à 9 pour l'usage de la borne, qui ne change pas) |

Les deux bornes ont le même parcours. La Borne autonome a en plus ses propres réglages : comptes des
administrateurs, profil de sécurité, durée des journaux, ports désignés. Sur la Borne connectée, ces réglages viennent
du serveur : elle a une page **Serveur** dans l'administration et, selon le site, un écran d'identification.

```
 site A                                     réseau d'administration
 ┌──────────────┐  TLS 1.3 mutuel           ┌──────────────────────────────┐
 │ Borne        │ ────────────────────────► │ Serveur Barbacane            │
 │ connectée    │  enrôlement, battement,   │ disque chiffré (TPM)         │
 └──────────────┘  mises à jour, rapports   │ Liaison bornes · Parc        │
 ┌──────────────┐                           │ Journal · Console            │
 │ Borne        │  aucun réseau             └──────────────────────────────┘
 │ autonome     │                                    ▲ navigateur + certificat
 └──────────────┘                                    │ administrateur
```

Les bornes ne transmettent **jamais de nom de fichier** au serveur : seulement l'empreinte
SHA-256, l'extension, la taille et le verdict.

> **Niveau visé : Diffusion Restreinte.** Barbacane n'est pas homologué : la décision revient à
> l'autorité d'homologation de votre organisme. Une ISO construite avec `--pki-test` contient une
> **PKI de TEST** : elle sert à l'essai, pas à un site réel ; un site réel passe par la cérémonie
> de la racine (§10.5, chapitre 14).

Les captures d'écran viennent du vrai code de la borne et de la Console, avec des clés et des données
d'exemple. Les essais avec de vraies clés USB sont dans le dossier `docs/preuves` du dépôt.

# Partie A — Borne autonome {.partie}

Les chapitres 2 à 9 décrivent la **Borne autonome**. Ils valent aussi pour la Borne connectée
(même installation, même utilisation), sauf les différences signalées au chapitre 12.

# 2. Matériel nécessaire et réglages BIOS

## Matériel

| Élément | Exigence |
|---|---|
| Poste borne | PC x86_64 (HP ProDesk, Dell OptiPlex…), UEFI, 16 Go de RAM recommandés (8 Go testés), disque interne de 32 Go minimum. **Le disque sera entièrement effacé.** |
| Périphériques | écran + **souris USB**. Pas de clavier : la borne n'en gère aucun. |
| Ports USB | un port « ENTRÉE » (clé à analyser), un port « SORTIE » (clé de sortie), un port souris. Préférer des ports USB 3 (bleus) : les clés y sont jusqu'à dix fois plus rapides. |
| Clé d'installation | clé USB de 2 Go minimum (son contenu sera effacé). |
| Poste administrateur | PC sous Debian 13 **connecté à Internet**, droits root, 20 Go libres. Il fabrique l'ISO et signe les mises à jour. Ce n'est jamais la borne. |
| Clés de sortie | clés USB de bonne qualité, avec un numéro de série (nécessaire à l'enrôlement). |

## Réglages BIOS / UEFI de la borne

Entrer dans le BIOS (**F10** sur HP, **F2** sur Dell).

Avant l'installation :

1. Mode de démarrage **UEFI**.
2. Autoriser le démarrage sur USB (le temps de l'installation seulement).
3. **Activer le TPM 2.0** (« Security Chip », « PTT », « fTPM ») si le poste en a un : le disque de la borne sera
   chiffré tout seul. Sans TPM 2.0, l'installation se fait quand même, disque en clair (§8, « Disque de la borne »).
4. Laisser Secure Boot activé ; ne le désactiver que si le poste refuse de démarrer sur la clé. **Le régler avant
   l'installation** : le changer ensuite fait demander la clé de secours du disque.
   (**Borne connectée : Secure Boot et TPM 2.0 activés, obligatoires**, §12.1.)

Après l'installation (§5) :

1. **Démarrage sur le disque interne uniquement** : désactiver USB, réseau (PXE), lecteur optique
   et le menu de démarrage F9/F12.
2. **Mot de passe administrateur BIOS**, conservé avec les secrets de l'administration.
3. Désactiver Wake-on-LAN, Intel AMT/vPro, Wi-Fi, Bluetooth et Thunderbolt si le BIOS le permet.
4. Activer VT-d / IOMMU (protection contre les attaques par accès mémoire direct).
5. **Ne jamais brancher de câble réseau.** Les mises à jour du BIOS se font par clé USB.

# 3. Préparation sur le poste administrateur

Toutes les commandes se tapent **en root** sur le poste administrateur connecté
(`su -` si `sudo` n'est pas installé).

## 3.1 Récupérer Barbacane

```sh
apt-get update && apt-get install -y git
git clone https://github.com/Titouanlvt/Barbacane.git barbacane
cd barbacane
systeme/atelier.sh
```

La dernière commande ouvre le **menu de l'Atelier**, dans le terminal. On s'y déplace avec les flèches,
Tab et Entrée, ou à la souris si le terminal le permet :

| Entrée du menu | À quoi elle sert |
|---|---|
| 0. Par où commencer ? | rappelle les étapes ci-dessous, dans l'ordre |
| 1. Clé de signature | crée la clé qui signe les mises à jour, puis la copie sur une clé USB pour le coffre |
| 2. Créer une ISO | fabrique le fichier qui installe un poste : borne autonome, serveur et ses bornes, ou borne connectée de plus |
| 3. Copier une ISO | met l'ISO sur la clé USB qui démarrera le poste ; ne propose que les clés USB, puis relit la copie |
| 4. Mettre à jour | **les bornes** déjà en place (antivirus, nouvelle version, règles YARA, images officielles) ou **le serveur** ; signe et copie |
| 5. Poste sans Internet | facultatif : prépare une clé pour travailler sur un poste sans Internet (§3.5) |
| 6. Vérifier un export | contrôle les journaux exportés par une borne : signature, contenu intact, exports manquants |

**Dans quel ordre ?** Le menu indique l'étape suivante et la sélectionne déjà.

1. **La première fois** : clé de signature, puis créer une ISO, puis la copier sur une clé USB, puis
   démarrer le poste à installer dessus (§4 pour une borne, §10.3 pour un serveur).
2. **Ensuite, au moins chaque semaine** : mettre à jour, l'antivirus surtout.

**Borne autonome ou serveur ?** La borne autonome fonctionne seule, sans réseau : c'est le plus simple
pour commencer. Le serveur sert à suivre plusieurs bornes depuis une Console web ; avant de le créer, il
faut le certificat de l'autorité (§10.5, étape A) et un poste avec une puce TPM 2.0 et deux cartes réseau (§10.1).

La création continue si le terminal se ferme : relancer `systeme/atelier.sh` pour la retrouver. Les ISO
sont dans `~/iso-barbacane`, les clés dans `~/cles-barbacane`. Pour les ranger ailleurs :
`BARBACANE_ISO=/chemin/iso BARBACANE_CLES=/chemin/cles systeme/atelier.sh`.

Les §3.2 à 3.4 expliquent chaque étape et donnent la commande équivalente ; avec le menu, il n'y a
rien d'autre à taper. Pour tout faire sans menu ni question : §3.6.

## 3.2 Créer la clé de signature des mises à jour

Une seule fois pour tout le parc. Choisissez une phrase de passe solide (demandée deux fois).

Menu : **Clé de signature**. Sans le menu :

```sh
apt-get install -y minisign
borne/update/barbacane-update-keygen ~/cles-barbacane
```

Deux fichiers sont créés :

- `barbacane-maj.key` : clé **secrète**. Quiconque la détient (avec la phrase de passe) peut
  faire installer n'importe quoi sur les bornes. Gardez-la sur ce poste ou sur une clé USB
  chiffrée rangée au coffre ; **jamais** sur une borne.
- `barbacane-maj.pub` : clé publique, intégrée à l'ISO.

**Le serveur a sa propre clé**, distincte de celle des bornes : `maj-serveur.key` et `maj-serveur.pub`. Le menu
**Clé de signature** propose les deux. Sans serveur, celle des bornes suffit.

## 3.3 Construire l'ISO

Menu : **Créer une ISO**, puis **Une borne autonome**. Sans le menu :

```sh
cp ~/cles-barbacane/barbacane-maj.pub systeme/iso/maj.pub
systeme/iso/build-iso.sh --sortie barbacane.iso      # 30 à 40 minutes
sha256sum barbacane.iso                               # à noter avec la date
```

L'ISO contient tout : Debian 13, Barbacane, la base antivirale du jour. **L'installation ne
demande aucun réseau.** Sans `maj.pub`, aucune mise à jour ne pourra jamais être appliquée.

## 3.4 Copier l'ISO sur une clé USB

Menu : **Copier une ISO**. Sans le menu :

Une erreur de cible efface un disque du poste : identifiez la clé **avant** de copier.

```sh
lsblk -d -o NAME,SIZE,TRAN,MODEL,SERIAL
```

La clé est la ligne dont `TRAN` vaut `usb`, avec la taille et le modèle attendus
(ici `/dev/sdX`). Puis :

```sh
dd if=barbacane.iso of=/dev/sdX bs=4M status=progress conv=fsync
cmp -n "$(stat -c %s barbacane.iso)" barbacane.iso /dev/sdX && echo "copie vérifiée"
```

Sous Windows : Rufus en mode **« image DD »**.

## 3.5 Créer les ISO sur un poste sans Internet

**1. Sur le poste connecté** (Debian 13) : menu **Poste sans Internet**. L'Atelier
réunit les programmes, Debian 13 et l'antivirus du jour (1 h à 2 h), puis les copie sur une clé USB de 4 Go
au moins, dont le contenu est conservé. La clé de signature n'est **pas** copiée.

**2. Sur le poste sans Internet** (Debian 13, 64 bits, 30 Go libres) : brancher la clé, ouvrir son dossier
dans un terminal, en root, et taper :

```sh
bash installer.sh
```

La clé est vérifiée, tout est installé sans réseau, et le menu s'ouvre. Ensuite, la commande `barbacane`
le rouvre. Les ISO s'y créent en quelques minutes, sans rien télécharger ni compiler.

- L'antivirus est celui du jour où la clé a été préparée (date affichée en haut du menu). Pour le
  rafraîchir : refaire l'étape 1, puis `bash installer.sh`. Les ISO et les clés du poste sont conservées.
- L'empreinte détecte une clé USB abîmée, pas une clé échangée : ne la laissez pas sans surveillance.
- Ce poste est le meilleur endroit pour la clé de signature : créez-la ici, ou recopiez le dossier
  `~/cles-barbacane` de l'autre poste.

## 3.6 Tout faire par commande, sans question

Le programme `systeme/barbacane` (commande `barbacane` sur un poste préparé sans Internet) fait la même
chose que le menu, sans rien demander. Il convient à une personne, à un script ou à une IA extérieure
chargée de l'installation ; Barbacane lui-même ne contient aucune IA. Sans argument, il ouvre le menu.

```sh
systeme/barbacane executer etapes --type autonome                # par où commencer (ou --type serveur)
systeme/barbacane chercher "créer une ISO"                       # l'action, ses options, un exemple
systeme/barbacane executer iso.creer --type autonome --simuler   # vérifie et annonce, sans rien changer
systeme/barbacane executer iso.creer --type autonome --attendre  # le fait
systeme/barbacane executer usb.lister                            # clés branchées, avec leur numéro
systeme/barbacane executer usb.copier-iso --iso barbacane-borne-autonome.iso --cle /dev/sdX --confirmer NUMERO
```

**`etapes` donne tout le parcours dans l'ordre**, avec ce qui est déjà fait et ce qui revient à une personne.
`barbacane chercher` sans mot liste toutes les actions. `--json` donne un résultat structuré sur la sortie
standard ; le déroulement va sur la sortie d'erreur.

| Code de retour | Sens |
|---|---|
| 0 | fait |
| 1 | échec, expliqué |
| 2 | demande incorrecte (option manquante ou mal écrite) |
| 3 | refus : droits, confirmation absente, disque qui n'est pas une clé USB |
| 4 | occupé : une création est déjà en cours, ou la clé est utilisée |

Règles à connaître :

- `--dossier DOSSIER` range les clés dans `DOSSIER/cles-barbacane` et les ISO dans `DOSSIER/iso-barbacane`, au
  lieu du dossier personnel. À redonner à chaque commande.
- Une seule création à la fois sur le poste ; `iso.etat` montre la dernière, quel que soit son dossier.
- Une simulation dit en une fois tout ce qui manque. Elle marche aussi pendant une création, et le signale.
- La création de l'ISO du serveur (une demi-heure ou plus) refait aussi les deux ISO de borne, qu'elle embarque : une
  ISO autonome déjà présente dans le même dossier est **remplacée**, son empreinte change.
- Seules les actions de la liste existent ; aucune ne lance une commande libre.
- Effacer une clé exige `--confirmer` avec **son numéro**. Un disque interne et le disque du système sont
  toujours refusés.
- La clé de signature et sa phrase de passe restent l'affaire d'une **personne** : la phrase est saisie au
  clavier ou lue sur l'entrée standard, jamais donnée en option ni affichée.
- Le mot de passe initial du serveur n'est jamais donné en résultat : il se lit une fois dans le menu. Pour
  s'en passer, fournir son empreinte (`openssl passwd -6 > empreinte`, puis `--hache-admin empreinte`).

# 4. Installation de la borne

1. Brancher la clé d'installation, allumer, choisir la clé dans le menu de démarrage
   (**F9** HP, **F12** Dell).
2. L'installation démarre seule au bout de 10 secondes. **Ne rien toucher.**
   Le plus grand disque interne est effacé (jamais un disque USB).

![Installation automatique (aucune question)](captures/installation/01-installateur.png)

3. Le poste redémarre tout seul (≈ 15 minutes). **Retirer la clé d'installation.**
4. L'écran d'accueil de Barbacane apparaît.

![Écran d'accueil](captures/borne/jour/01-accueil.png)

5. Appliquer les réglages BIOS « après l'installation » (§2).
6. Après le choix du PIN (§5), créer la **clé de secours du disque** si le menu d'administration le demande
   (§8, « Disque de la borne »).

# 5. Premier démarrage et PIN

**Choisissez le PIN immédiatement** : tant qu'aucun PIN n'existe, le premier venu peut le choisir.

1. Cliquer sur **Administration**, en bas à droite.
2. L'écran indique « Premier démarrage : choisissez le PIN administrateur ». Saisir au moins
   6 chiffres sur le pavé, puis **Valider**.

![Choix du premier PIN](captures/borne/jour/00-premier-pin.png)

3. Le menu d'administration s'ouvre. **Quitter le mode administrateur** pour revenir à l'accueil.

![Menu d'administration](captures/borne/jour/12-admin-menu.png)

Sécurités du PIN :

- un mauvais PIN est refusé, et l'écran indique les essais restants ;
- après 5 échecs, l'administration est verrouillée 15 minutes, puis 30, 60… Même le bon PIN est
  refusé pendant ce délai ;
- la session administrateur se ferme seule après 15 minutes d'inactivité.

![Cinq mauvais PIN : administration verrouillée](captures/borne/manuel/pin-verrouille.png)

## Un compte par administrateur (borne autonome)

Administration → **Administrateurs** → **Créer mon compte** : identifiant, puis PIN personnel. Ce premier compte remplace le PIN partagé,
définitivement. **Ajouter un administrateur** crée ensuite un compte avec un PIN provisoire, que son titulaire change à sa première
connexion. Chaque action est inscrite au nom de son auteur ([détail](suite/comptes-borne-autonome.md)).

![Administrateurs](captures/borne/jour/22-admin-comptes.png)

Créez **deux comptes au moins** : en cas de PIN oublié, l'autre administrateur retire le compte et le crée de nouveau.

## Un nom pour chaque transfert (borne autonome, facultatif)

Administration → **Utilisateurs** :

1. **Ajouter un utilisateur** : identifiant, puis PIN provisoire, à lui remettre en main propre. Il le change à son premier transfert.
2. « Identifiant et PIN avant chaque transfert » : **Oui**.

Le nom est ensuite inscrit dans le rapport de la borne, au journal et dans l'export. PIN oublié : retirer l'utilisateur, puis le créer de nouveau.
Informez les utilisateurs : ce sont des données personnelles.

**Badge** (ACR122U ou ACR1252U), même écran : il remplace l'identifiant, jamais le PIN. **Non essayé sur un vrai lecteur** : à vérifier avant de
compter dessus. Sans lecteur, l'identifiant se tape ([détail](suite/utilisateurs-borne-autonome.md)).

*Borne connectée (v2.6.0)* : ce PIN partagé ne sert que jusqu'à ce que le serveur distribue les
PIN personnels des administrateurs ; ensuite il est refusé (§12.6).

**PIN oublié**, sans autre compte : il n'existe volontairement aucune porte dérobée (root verrouillé, aucun pilote
clavier, menu de démarrage protégé par un mot de passe que personne ne connaît). Il faut
**réinstaller** la borne (§4), puis refaire l'enrôlement des clés (§6).

# 6. Gestion des clés de sortie

Par défaut, n'importe quelle clé peut servir de destination. Le mode **« clés enrôlées »**
n'accepte en sortie que les clés de la liste : il évite qu'une clé personnelle reçoive des
fichiers. C'est une mesure d'organisation, pas un contrôle d'accès : un numéro de série peut
être copié.

## Enrôler une clé

1. Administration → PIN → **Clés et ports** (« Clés de sortie enrôlées » sur une borne en ligne).
2. Brancher la clé, puis cliquer **Enrôler en sortie**.
3. Cliquer **N'accepter que ces clés**.

![Clé enrôlée, mode activé](captures/borne/jour/14-admin-enrolement.png)

## Retirer une clé, perte d'une clé enrôlée

Sur le même écran, **Retirer** supprime une clé de la liste. Une clé enrôlée perdue doit être
retirée tout de suite. Toute clé non enrôlée est refusée en sortie avec un message :

![Clé non enrôlée refusée](captures/borne/jour/07-cle-non-enrolee.png)

## Réserver la borne à l'entrée

Pour une borne autonome qui ne sert qu'à faire entrer des fichiers. Administration → **Clés et ports** :

1. Enrôler chaque clé avec son rôle : **Enrôler en entrée** ou **Enrôler en sortie**.
2. **Entrée seule et ports** : brancher une clé sur le port d'entrée, cliquer **Port d'entrée** ; faire de même pour la sortie.
3. Borne réservée à l'entrée : **Oui**.

![Entrée seule et ports](captures/borne/jour/24-admin-ports.png)

La borne ne propose plus que la copie d'une clé d'entrée vers une clé de sortie : ni « Blanchir », ni gravure, ni disque, ni clé
démarrable. Tant qu'un port ou une clé manque, aucun transfert n'est possible et l'écran dit ce qui manque. Le profil
« Préparation IGI 1300 » impose ce réglage ([détail](suite/entree-seule.md)).

# 7. Utilisation

## Analyser d'abord, décider ensuite

Le parcours est le même pour une clé USB et pour un disque optique : on **analyse** d'abord, sans
rien écrire ; on choisit ensuite, en connaissant le résultat, de **copier vers une clé de sortie**,
de **graver**, de **blanchir** le support analysé ou d'**arrêter ici**.

1. Brancher la clé à analyser sur le port **ENTRÉE**, cliquer **Analyser**.

![Clé détectée](captures/borne/jour/02-cle-detectee.png)

2. Si une archive est protégée par un mot de passe, la borne le demande. Saisir le mot de passe
   au clavier virtuel, ou **Ignorer cette archive**.
3. Le résultat s'affiche : menaces, fichiers écartés et raison de chaque refus, puis les choix
   **Arrêter ici**, **Copier vers une clé de sortie**, **Graver un disque** (si la borne a un
   graveur) et **Blanchir la clé**.

![Résultat de l'analyse](captures/borne/jour/05-resultat.png)

4. **Copier vers une clé de sortie** : brancher la clé de sortie sur le port **SORTIE**, puis **Effacer cette
   clé et y copier les fichiers**. Le contenu précédent de cette clé est effacé.

![Fin de la copie](captures/borne/jour/10-termine.png)

Sur la clé de sortie, on trouve :

- les fichiers sains, avec leur arborescence ;
- pour une archive qui contenait une menace : l'archive n'est pas copiée, mais ses fichiers sains
  le sont, dans `<archive>.extrait/` ;
- le rapport `rapport-barbacane-<date>.txt` (et `.html`).

Une analyse a besoin d'environ **3 fois** la taille du contenu sur le disque interne (espace de
travail chiffré, vidé à chaque fin de session). Si la clé est trop volumineuse pour la borne, le
refus s'affiche dès le début, avant toute copie. L'espace disponible est indiqué dans
Administration → État de la borne.

## Blanchir une clé

Choix **Blanchir la clé** sur l'écran de résultat. Le blanchiment nettoie la clé elle-même : analyse, **effacement complet**, puis réécriture des
seuls fichiers sains et du rapport. Pour confirmer, gardez le bouton **Maintenir pour effacer**
enfoncé 2 secondes : un voile le remplit, et le relâcher avant la fin annule (rien n'est effacé).
Pendant l'effacement, l'écran affiche la quantité traitée, la vitesse de la clé, le temps restant
et un chronomètre ; la barre reste animée même si un gros fichier la bloque. Une clé lente prend
du temps : ne la retirez pas.

![Confirmation du blanchiment](captures/borne/jour/06-blanchir-confirmation.png)

![Effacement en cours](captures/borne/manuel/effacement-en-cours.png)

## Clés démarrables (Ventoy, Rufus, Etcher)

La partie « démarrage » d'une clé (secteur 0, chargeur EFI) ne peut pas être analysée comme un
fichier. La borne ne la recopie donc **jamais**.

- **Clé Ventoy** : l'écran de résultat propose en plus **Blanchir en gardant démarrable**. La
  borne efface la clé, réinstalle la version de Ventoy **embarquée dans la borne** (vérifiée à la
  construction de l'ISO), puis recopie seulement les images saines. Le dossier `ventoy/`
  (configuration, greffons) n'est pas recopié. La clé démarre ensuite comme avant.

![Clé Ventoy : choix « Blanchir en gardant démarrable »](captures/borne/manuel/ventoy-resultat.png)

![Clé Ventoy blanchie : elle démarre](captures/borne/manuel/ventoy-demarrage.png)

- **Clé Rufus ou Etcher** : un avertissement s'affiche. **Blanchir en gardant démarrable** relit
  l'image de la clé ; si c'est une image officielle de la **liste blanche** (déclarée par
  l'administrateur, mise à jour signée), la clé est effacée puis l'image réécrite à l'identique et la
  clé reste démarrable (preuve : `docs/preuves/etcher/`) ; sinon, rien n'est modifié. **Blanchir la
  clé** la rend non démarrable : recréez-la depuis une image officielle, ou copiez l'image (ISO)
  saine sur une clé Ventoy.

## Disques optiques (CD, DVD, BD)

Le lecteur optique de la borne est une source et une destination comme les ports USB.

- **Disque à analyser** : insérer le disque. L'écran « Disque détecté » propose **Analyser**, ou
  **Ignorer ce disque** (pour utiliser une clé à la place) ; après l'analyse : **Copier vers une
  clé de sortie**, **Graver un disque** ou **Blanchir le disque** (réinscriptible seulement).
  **Toutes les sessions** du disque sont lues : un fichier caché dans une ancienne session
  est analysé comme les autres. Les CD audio et les disques illisibles sont refusés.

![Disque réinscriptible détecté : copier, graver ou blanchir](preuves/2026-11-18-optique/lecteur/01-disque-detecte.png)

![Gravure en cours (effacement complet, puis gravure vérifiée)](preuves/optique/gravure/04-gravure-en-cours.png)

- **Graver un disque** (depuis une clé ou un disque) : utiliser un disque
  **réinscriptible** (CD-RW, DVD-RW, DVD+RW, BD-RE). Son contenu est d'abord **entièrement
  effacé**, puis les fichiers sains sont gravés à la vitesse la plus basse que le disque accepte,
  puis **relus et comparés** (empreinte SHA-256 de chaque fichier). Un CD-R, DVD-R ou BD-R est
  refusé avec un message. Avec un seul lecteur, la copie disque → disque demande de retirer le
  disque analysé puis d'insérer le disque de destination.
- **Blanchir le disque** : analyse, effacement **complet** (jamais l'effacement rapide, qui
  laisse les données lisibles) vérifié par relecture, puis regravure des seuls fichiers sains.
- En mode « clés enrôlées », la gravure sur disque est refusée (seules les clés enrôlées sont
  acceptées en sortie).
- Durées mesurées sur un CD-RW (lecteur portable) : lecture d'un disque, 15 s environ ;
  effacement complet, 9 min ; gravure complète (effacement, gravure, relecture), 10 min ;
  blanchiment de 190 Mo, 15 min. Ne retirez pas le disque pendant l'opération.
- La borne **éjecte** le disque à la fin. Un lecteur portable (tiroir sans moteur) doit être
  refermé à la main avant d'insérer ou de réinsérer un disque.
- **Lecteur USB externe** (Dell DW316 par exemple) : la borne ne fait que **lire** le disque, puis
  propose **Copier vers une clé de sortie**. Ni gravure ni blanchiment, même avec un disque
  réinscriptible. Seuls les disques ISO 9660 / Joliet sont lus, et seulement leur première session ;
  un disque au format UDF seul est refusé. Pour analyser un autre disque, débranchez puis rebranchez
  le lecteur. Le lecteur peut rester branché pendant la copie : il n'est jamais pris pour la clé de sortie.

## Lire un rapport

Le rapport `.txt` liste chaque fichier : `[COPIÉ]` ou `[REFUSÉ]`, avec la raison (« menace
détectée par ClamAV : … », « archive chiffrée », « nom de fichier dangereux »…). La version
`.html` présente les mêmes informations sous forme de tableau.

# 8. Administration

## Mises à jour signées et base antivirale

Les signatures antivirales vieillissent : l'en-tête de la borne affiche leur âge, et une
alerte apparaît au-delà de 7 jours. Une mise à jour apporte les signatures ClamAV et, si besoin,
vos règles YARA et les paquets Debian.

**Aucune règle YARA n'est livrée** : la borne neuve analyse avec ClamAV seul. Le moteur YARA est présent ; il sert dès qu'une
mise à jour signée apporte des règles valides. Le rapport de passage et **État de la borne** ne citent YARA que dans ce cas.

Pour en ajouter sans en écrire, cochez **Règles YARA Forge, gratuites** dans la mise à jour. Le poste télécharge les règles publiques de
[YARA Forge](https://yarahq.github.io) et retire celles sans licence claire, trop larges ou trop peu sûres. Un poste sans Internet les reçoit avec sa clé USB.
Elles remplacent toutes les règles de la borne : cochez aussi **Vos propres règles YARA** si vous en avez. Refaites-les chaque mois environ ;
une mise à jour sans cette case laisse celles de la borne en place.
Si un fichier sûr est refusé à tort par YARA, autorisez-le avec **Fichiers autorisés**.

Sur le poste administrateur, menu **Mettre à jour** (il signe et copie sur la clé
USB). Sans le menu :

```sh
borne/update/barbacane-update-prepare --cle ~/cles-barbacane/barbacane-maj.key --sortie ./maj
```

Copier `barbacane-maj-<version>.bcu` et `.bcu.minisig` à la racine d'une clé USB. Sur la borne :
Administration → **Mettre à jour** → brancher la clé sur le port ENTRÉE → **Lire et appliquer**.

Pour ajouter les mises à jour de Debian, cochez « Mises à jour de Debian » dans le menu, ou ajoutez
`--iso-borne` suivi de l'ISO qui a installé la borne (v2.12.0). Rien ne ressort de la borne : gardez
cette ISO. Une borne plus ancienne doit d'abord recevoir la 2.12.0.

**Changer la version de Barbacane.** Les cases « Antivirus » et « Mises à jour de Debian » ne la changent pas : la
borne garde alors ses anciens programmes et leurs défauts. Depuis la 2.16.0, la préparation le signale (« Même version de Barbacane »). Pour passer à une nouvelle version :

1. sur le poste, prendre d'abord cette version de Barbacane (comme pour la première installation), puis ouvrir le menu ;
2. **Mettre à jour**, cocher **Nouvelle version de Barbacane** (par commande : `maj-borne.preparer --version-barbacane`) ;
3. appliquer sur la borne, puis **redémarrer** ;
4. **vérifier** : Administration → **État de la borne**, ligne « Versions ». Borne connectée : aussi la colonne « Version » de la page
   **Bornes** de la Console, une minute après le redémarrage.

La même mise à jour convient aux bornes autonomes et connectées : chacune n'installe que ce qu'elle a déjà.

**Borne d'avant la 2.12.0.** Elle refuse cette mise à jour (« format de paquet 2 non pris en charge ») et reste telle quelle. Deux solutions :

- la réinstaller (§4), après avoir exporté les journaux ;
- la mettre à jour en deux fois : préparer une première mise à jour avec la version 2.12.0 de Barbacane (étiquette `v2.12.0` du dépôt),
  l'appliquer, redémarrer, puis appliquer la nouvelle.

Quand le paquet contient des paquets Debian (nouvelle version de Barbacane, `--debs` ou
`--iso-borne`), le rapport se termine par **« Redémarrage nécessaire »** : revenir au menu,
**Redémarrer**, **Confirmer**. La borne redémarre sur la nouvelle version (vérifié le 18/11/2026,
`preuves/2026-11-18-maj-paquets/`).

La borne refuse un paquet non signé, signé par une autre clé, corrompu, ou plus ancien que
la version installée :

![Paquet signé par une autre clé : refusé](captures/borne/manuel/maj-mauvaise-signature.png)

![Version plus ancienne : refusée](captures/borne/manuel/maj-version-ancienne.png)

### Images officielles (ISO Windows, Debian…)

Une ISO d'installation Windows (8,9 Go, plus d'un million de fichiers dans `install.wim`) est
trop grande pour être analysée sur la borne. L'administrateur peut déclarer les images qu'il a
téléchargées chez l'éditeur (empreinte vérifiée sur le site officiel) ; la borne les reconnaît
alors par leur **empreinte et leur taille** et les copie **intactes**, sans les ouvrir :

```sh
sha256sum Win11_26H2_French_x64.iso debian-13.7.0-amd64-netinst.iso > images-officielles.sha256
borne/update/barbacane-update-prepare --cle ~/cles-barbacane/barbacane-maj.key --sortie ./maj \
    --images-officielles images-officielles.sha256
```

Lancé dans le dossier des ISO, le script ajoute la taille de chaque fichier : la liste signée a la
forme « sha256 taille nom » (v2.1.0). Une ligne sans taille (listes v2.0) reste reconnue par
l'analyseur, mais ne permet pas la copie en flux des grandes images.

Sur la borne (v2.1.0), pour un fichier à la racine de la clé dont la taille figure dans la liste :

1. pendant l'« analyse », la borne lit l'image et calcule son empreinte **sans la stocker** ;
   écran : « Vérification de l'empreinte… » ;
2. empreinte présente dans la liste : le résultat indique « Image officielle reconnue » ; seule
   cette image est copiée pendant ce passage (les autres fichiers de la clé sont signalés,
   à faire analyser dans un passage séparé) ;
3. à l'écriture, la borne relit l'image, la hache de nouveau au fil de la copie (une seule copie
   dans l'espace de travail) et **n'écrit la clé de sortie que si l'empreinte correspond
   toujours** ; sinon rien n'est écrit ;
4. empreinte absente de la liste : l'image suit le chemin normal (analyse complète, ci-dessous).

La liste n'entre sur la borne que dans un paquet **signé** (preuves : `preuves/liste-blanche/`,
`preuves/2026-11-22-v2.1.0/`).

### Fichiers autorisés sans analyse (2.12.0)

Un outil interne pris à tort pour une menace, ou un gros fichier sûr copié chaque semaine, peut être autorisé : la borne le
reconnaît à son **empreinte SHA-256 exacte** et le copie sans l'analyser. Un seul octet changé, et il est analysé comme les
autres. Le rapport remis avec la clé signale chaque fichier copié ainsi.

Rassembler ces fichiers dans un dossier, puis, au menu **Mettre à jour**, cocher « Fichiers autorisés ». Sans le menu :

```sh
barbacane executer maj-borne.preparer --fichiers ~/fichiers-autorises
```

La liste remplace la précédente : un fichier retiré du dossier redevient analysé, un dossier vide retire toutes les
autorisations. Elle n'entre sur la borne que dans un paquet **signé** ; Administration, « État de la borne », en donne le nombre.
N'autoriser que des fichiers obtenus à la source : aucun antivirus de la borne ne les lira.

### Deuxième antivirus (2.12.0, facultatif)

**ClamAV est le seul antivirus fourni**, et il suffit au fonctionnement de la borne ; les règles YARA s'ajoutent par une mise à jour. Un organisme qui
possède déjà un autre antivirus peut le raccorder : il relit tout ce que ClamAV
(et YARA, si des règles sont chargées) a jugé sain, contenu des archives compris. S'il ne répond plus, si sa licence expire ou s'il ne reconnaît pas le fichier
d'essai présenté avant chaque transfert, rien n'est copié. Mise en place : `suite/moteurs-et-liste-blanche.md`.

### Grandes images ISO non déclarées : analyse complète

Une image disque (ISO, IMG, WIM…) qui n'est pas dans la liste est ouverte et **tout son contenu
est analysé** (Debian 13 netinst de 756 Mo : environ 77 000 fichiers, 35 min, 12 Go d'espace de
travail sur la borne de mesure). Avant de copier quoi que ce soit, la borne :

- affiche une **estimation de durée** (environ 45 min par Go d'image) sur l'écran d'analyse ;
- refuse avec un message clair une image de plus de **4 Go** (plafond d'analyse complète) :
  seule une image officielle déclarée peut passer au-delà ;
- refuse avec un message clair un contenu que l'espace de travail ne peut pas contenir (environ
  16 fois la taille des images, 3 fois celle des autres fichiers).

### Format de la clé de sortie

L'écran « Insérez la clé de sortie » propose le format : **exFAT (recommandé**, par
défaut), **NTFS** ou **FAT32**. FAT32 n'accepte pas les fichiers de plus de 4 Go : si un
fichier à copier dépasse cette taille, la borne le dit avant toute écriture et propose de choisir
exFAT ou NTFS ; rien n'est effacé. Le blanchiment (clé source réécrite) reste en exFAT.

## Rotation de la clé de signature

Générez une nouvelle paire (§3.2, dans un autre dossier), puis préparez un paquet signé avec
l'**ancienne** clé qui transporte la **nouvelle** clé publique :

```sh
borne/update/barbacane-update-prepare --cle ancienne.key --sortie ./maj \
    --nouvelle-cle nouvelle/barbacane-maj.pub
```

Une fois ce paquet appliqué, seule la nouvelle clé est acceptée. Une clé secrète compromise
impose de réinstaller les bornes avec une ISO contenant la nouvelle clé publique.

## Exporter les journaux et rapports

Administration → **Journaux** → brancher une clé sur le port SORTIE (elle est effacée) →
**Exporter le nouveau**. La clé reçoit tout ce qui n'a pas encore été exporté : journal, rapports,
état de la borne et comparaison avec les textes. **Tout exporter** reprend l'ensemble.

![Journaux et rapports](captures/borne/jour/17-admin-export.png)

Le même écran règle la durée de conservation : 1, 3 ou 5 ans. La borne ne supprime rien d'ancien
avant de l'avoir exporté. Si l'accueil affiche « Journaux à exporter », faites un export sans attendre.
Ne branchez pas cette clé sur un poste relié à Internet.

Chaque export est signé et numéroté. À la mise en service, notez l'**empreinte de la borne** affichée sur cet écran. Pour vérifier un
export : sur le poste de préparation, menu de l'Atelier, **Vérifier un export** ([détail](suite/export-signe.md)).

## Date, heure et profil de sécurité (borne autonome)

- Administration → **Date et heure** : l'ancienne et la nouvelle heure sont inscrites au journal.
- Administration → **Profil de sécurité** : aligne les réglages sur un niveau et montre ce qui reste à
  faire. Un profil ne vaut ni agrément ni homologation ([détail](suite/profils-borne.md)).

![Profil de sécurité](captures/borne/jour/21-admin-profil.png)

## Disque de la borne (2.12.0)

*Borne autonome. Pour une Borne connectée, voir §12.8.*

**Administration → Disque** indique l'état du disque :

- **Chiffré, déverrouillé par le TPM** : le disque s'ouvre seul au démarrage de ce poste. Retiré de la borne, il est
  illisible sans la clé de secours ;
- **NON chiffré** : le poste n'avait pas de TPM 2.0 actif, ne démarrait pas en UEFI, ou la borne a été installée avant
  la 2.12.0. Pour chiffrer : activer le TPM 2.0 dans le BIOS, exporter les journaux, réinstaller (§4).

**Juste après l'installation** : **Créer la clé de secours**, la recopier sur papier, la relire, puis
**La clé est notée**. Elle n'est affichée **qu'une fois**. La ranger au coffre, hors de la borne, protégée
comme les données de la borne. En cas de doute sur la copie, en créer une autre : la précédente est effacée.

**La borne demande la « clé de secours du disque » au démarrage** (carte mère remplacée, TPM effacé, Secure Boot modifié) :

1. brancher un clavier **USB** et taper les 8 groupes de lettres de la clé, avec ou sans tirets, en minuscules ou en majuscules,
   puis Entrée. AZERTY et QWERTY conviennent : les lettres de la clé y sont aux mêmes places. En cas d'erreur, la borne
   le dit et redemande la clé, autant de fois que nécessaire ;
   la clé acceptée, la borne démarre, puis débrancher le clavier : elle n'en accepte aucun une fois démarrée ;
2. **Administration → Disque → Sceller au TPM**, saisir la même clé : les démarrages suivants se font sans saisie.

Sans TPM **ni** clé de secours, le disque est perdu avec ses journaux et rapports : **exportez-les régulièrement**, et
avant toute réparation. Ce chiffrement est une protection supplémentaire en cas de vol ou de réparation ; il n'est pas
agréé pour protéger une information classifiée, et ne permet ni de réutiliser ailleurs ni de déclasser le disque.

# 9. Dépannage

| Symptôme | Cause probable / action |
|---|---|
| Le poste ne démarre pas sur la clé d'installation | Démarrage USB non autorisé, ou Secure Boot : voir §2. Recopier l'ISO en mode « image DD ». |
| L'installation semble arrêtée | La copie des paquets prend plusieurs minutes. Au-delà de 30 minutes : débrancher les disques en trop et relancer. |
| « Base antivirale absente » ou signatures anciennes | Appliquer une mise à jour signée (§8). |
| « Cette clé n'est pas enrôlée » | Utiliser une clé enrôlée, ou l'enrôler (§6). |
| La copie ou le blanchiment est très long | Clé lente (voir la vitesse affichée) : patienter, ou utiliser une meilleure clé sur un port USB 3. |
| « Une erreur est survenue » pendant l'écriture | La clé a pu être effacée sans être réécrite : ne pas l'utiliser, la laisser branchée et cliquer **Réessayer l'écriture**. |
| Clé retirée trop tôt | Un message d'erreur s'affiche, rien n'est copié : cliquer **Recommencer depuis le début**. |
| Clé illisible ou vide | Un message s'affiche ; la borne reste utilisable. |
| Mise à jour refusée | Lire le message : signature invalide (mauvaise clé ou fichier abîmé) ou version plus ancienne. |
| Écran noir | La borne n'accepte aucun clavier. Démarrer sur une clé Debian « live », monter le disque en lecture seule et lire `journalctl -D /mnt/var/log/journal -u barbacane-kiosk`, ou réinstaller. |
| PIN oublié | Réinstaller la borne (§4 et §6). |

# Partie B — Serveur et Bornes connectées {.partie}

Les chapitres 10 à 13 décrivent la **suite v2** : le Serveur Barbacane, sa Console et les bornes
en ligne. Le chapitre 14 résume la sécurité et les limites.

# 10. Le Serveur Barbacane

## 10.1 Matériel et réseau

| Élément | Exigence |
|---|---|
| Serveur | PC ou serveur x86_64, UEFI, **TPM 2.0 actif** (obligatoire : sans TPM, l'installation s'arrête). Démarrage sécurisé conseillé. **Le disque interne est entièrement effacé.** |
| Interfaces réseau | **deux** cartes : une sur le réseau **des bornes**, une sur le réseau **d'administration**. Aucune route par défaut : le serveur n'est relié à rien d'autre. |
| Adresses des bornes | données par votre DHCP, fixes dans l'ISO, ou par le serveur Barbacane (§10.13). Jamais deux serveurs DHCP sur le réseau des bornes. |
| Poste de construction | PC Debian 13 connecté à Internet (pendant la construction seulement), root. |
| Poste d'administration | navigateur, avec le **certificat d'administrateur** installé, sur le réseau d'administration. |
| Clé d'installation | clé USB (taille de l'ISO + marge) ; copie comme au §3.4. |
| Support de sauvegarde | support amovible (clé, disque USB). |

Le pare-feu du serveur n'accepte que : les deux ports de la Liaison bornes (service et enrôlement)
sur l'interface **bornes** ; le port de la Console (443 par défaut) sur l'interface
**administration**. Tout le reste est refusé et journalisé. Aucun accès SSH : l'administration
système se fait **à la console**.

Réglages du micrologiciel après l'installation : mot de passe administrateur, démarrage sur le
disque interne seulement, démarrage USB désactivé, local protégé. Le déverrouillage TPM est lié
à l'état du démarrage sécurisé (PCR 7) : ces réglages empêchent un autre système signé de
démarrer à sa place.

## 10.2 Construire les ISO

L'ISO du serveur **embarque les ISO des bornes** de la même version : le serveur peut ensuite
produire lui-même une ISO personnalisée par site (§12.2). On construit donc d'abord les deux ISO
de borne, sur le poste de construction, puis celle du serveur.

Menu de l'Atelier (§3.1) : **Créer une ISO**, puis **Un serveur et ses bornes connectées**. Il demande les
réglages sur un seul écran, contrôle le certificat de l'autorité (`ca-serveur.pem`, §10.5, étape A) et construit
les trois ISO à la suite. **Notez le mot de passe initial** affiché à la fin : il n'est montré qu'une fois.
La commande `iso.creer --type serveur` (§3.6) fait la même chose : **préférez-la**.

Les scripts ci-dessous sont le détail, à la main. Leurs options **ne sont pas celles de la commande** :

| Réglage | `iso.creer --type serveur` | `build-iso-serveur.sh` |
|---|---|---|
| Cartes réseau | `--carte-bornes`, `--carte-admin` | `--if-bornes`, `--if-admin` |
| Compte d'administration système | `--compte` | `--compte-admin` |
| Serveur d'heure | `--heure` | `--source-heure` |
| Autorité « serveur » | `--ca` | `--ca-serveur` de `build-iso.sh` |
| ISO des bornes, clés publiques des mises à jour | prises seules | `--iso-borne-…`, `--sha256-bornes`, `--cle-maj-…` |

`--ip-bornes`, `--ip-admin`, `--port`, `--port-enrolement`, `--hache-admin` et `--configuration` sont les mêmes.

**Fichier de configuration (facultatif, v2.10.0)** : sites, clés USB, durée des journaux, sauvegardes et préréglage peuvent
être préparés d'avance dans un fichier texte, **sans aucun secret**. `systeme/barbacane executer configuration.exemple` en donne un
modèle commenté, `configuration.verifier --fichier FICHIER` contrôle ses valeurs (les changements et l'empreinte se voient sur le serveur), et `--configuration FICHIER` le place dans l'ISO du serveur. Le serveur ne l'applique
pas tout seul : il le propose au premier démarrage (§10.4), depuis `/etc/barbacane-serveur/configuration.toml`. Détail : `docs/suite/commandes.md` §2.2.

**1. ISO des bornes.** L'ISO en ligne connaît l'adresse du serveur et ses deux ports ; ils sont
figés dans l'ISO.

```sh
cp ~/cles-barbacane/barbacane-maj.pub systeme/iso/maj.pub
systeme/iso/build-iso.sh --sortie barbacane-hors-ligne.iso
systeme/iso/build-iso.sh --profil en-ligne --sortie barbacane-en-ligne.iso \
    --ca-serveur ca-serveur.pem --serveur 10.20.0.1 \
    --port-service 43117 --port-enrolement 43118 [--reseau dhcp]
sha256sum barbacane-hors-ligne.iso barbacane-en-ligne.iso > SHA256SUMS
```

- `--ca-serveur` : certificat de la CA « serveur » (issu de la cérémonie PKI) ; c'est la seule
  ancre de confiance de la borne.
- `--serveur` : adresse **IPv4** du serveur sur le réseau des bornes (la borne n'a pas de DNS).
- `--reseau dhcp` (défaut) : une seule ISO pour tout le site ; ou `--reseau 10.30.0.21/24
  --routeur 10.30.0.1` : adresse fixe, une ISO par borne.
- **Imprimez** le fichier `SHA256SUMS` (note de version) : ces empreintes seront comparées plus
  tard, sur le serveur, à celles affichées par la page « ISO des bornes ».

**2. ISO du serveur** (`serveur/iso/build-iso-serveur.sh`, en root, 20 à 40 minutes) :

```sh
serveur/iso/build-iso-serveur.sh --sortie barbacane-serveur.iso \
    --if-bornes enp1s0 --ip-bornes 10.20.0.1/24 \
    --if-admin enp2s0  --ip-admin 10.99.0.1/24 \
    --port 43117 --port-enrolement 43118 \
    --iso-borne-en-ligne barbacane-en-ligne.iso \
    --iso-borne-hors-ligne barbacane-hors-ligne.iso --sha256-bornes SHA256SUMS
sha256sum barbacane-serveur.iso
```

| Option | Rôle (défaut) |
|---|---|
| `--if-bornes NOM`, `--ip-bornes CIDR` | interface et adresse du réseau des bornes (`enp0s8` pour ce script, `enp1s0` dans le menu et la commande : à remplacer par le vrai nom ; `10.20.0.1/24`) |
| `--if-admin NOM`, `--ip-admin CIDR` | interface et adresse d'administration (`enp0s9`, `10.99.0.1/24`) |
| `--port-admin N` | port de la Console, côté administration seulement (443) |
| `--port N`, `--port-enrolement N` | ports **fixes** de la Liaison bornes (service, enrôlement). Sans ISO de bornes : tirés au hasard à l'installation. Avec ISO de bornes : **obligatoires** et égaux à ceux de l'ISO en ligne (contrôlé, refus sinon) |
| `--source-heure IP` | serveur NTP **interne** du réseau d'administration (aucun par défaut) |
| `--compte-admin NOM` | compte d'administration système (`barbadmin`) |
| `--hache-admin FICHIER` | empreinte crypt(3) de son mot de passe initial ; sinon mot de passe aléatoire **affiché une seule fois** à la construction |
| `--iso-borne-en-ligne ISO`, `--iso-borne-hors-ligne ISO`, `--sha256-bornes FICHIER` | ISO des bornes embarquées (les trois ensemble) ; refus si une empreinte manque au fichier, si l'ISO en ligne est déjà personnalisée… |
| `--cle-maj-bornes PUB` | clé **publique** des mises à jour des bornes (`barbacane-maj.pub`), nécessaire pour déposer des `.bcu` sur le serveur ; peut être déposée plus tard |
| `--pki-test DOSSIER`, `--mdp-web FICHIER` | **ISO de TEST seulement** : embarque la PKI de test et le compte web `admin-01` |
| `--cle-maj-serveur PUB` | clé **publique** des mises à jour du serveur (`maj-serveur.pub`) ; peut être posée plus tard |
| `--configuration FICHIER` | réglages proposés au premier démarrage (TOML, sans secret, **v2.10.0**) |
| `--netinst ISO`, `--paquets DOSSIER`, `--passerelle BIN` | fournir une netinst Debian 13, des paquets ou des binaires déjà prêts |
| `--console-serie`, `--verbeux` | banc de test (console série) ; détail à l'écran |

Les noms d'interfaces sont ceux du **système installé** (`ip link` depuis une Debian « live » sur
le serveur). Une interface mal nommée est signalée à chaque démarrage par l'état du serveur.

## 10.3 Installer le serveur

1. Copier l'ISO sur une clé (§3.4), démarrer le serveur dessus (TPM 2.0 actif).
2. L'installation est **automatique et sans réseau** (environ 5 minutes) : le plus grand disque
   interne est effacé et chiffré (LUKS2, AES-256), puis la clé du disque est **scellée dans le
   TPM**. Les clés du serveur naissent dans le TPM (v2.4.0) : aucune clé privée n'est écrite sur le
   disque. Sans TPM 2.0, l'installation s'arrête.
3. Retirer la clé ; le serveur redémarre.

## 10.4 Premier démarrage : TPM, clé de secours, comptes

**Le plus simple (v2.10.0)** : se connecter à la console du serveur avec `barbadmin`, puis taper

```sh
sudo barbacane
```

Le serveur montre les étapes restantes et les fait une par une, avec une explication : clé de secours, heure, réglages, clés
de mise à jour, certificats, premier administrateur, sauvegardes. On peut s'arrêter et reprendre plus tard : les étapes
faites ne sont plus proposées. Chaque étape est aussi une commande sans question, qui suit les règles du §3.6 :

```sh
sudo barbacane chercher                              # toutes les actions du serveur
sudo barbacane executer serveur.etat                 # étapes restantes, sauvegardes, services
sudo barbacane executer configuration.verifier --fichier usb:serveur.toml
```

`usb:` désigne la clé USB branchée : inutile de la monter soi-même. Le fichier de réglages mis dans l'ISO est déjà sur le serveur :
`--fichier /etc/barbacane-serveur/configuration.toml`. Pour les certificats, lancer d'abord `pki.demandes`, signer hors ligne (§10.5, étape B), puis `pki.deposer`. La clé de secours, le premier compte, les jetons et les PIN restent
réservés à une **personne** devant l'écran. Le détail de chaque étape, et les commandes d'origine :


- **Déverrouillage** : le disque s'ouvre seul grâce au TPM, sans rien saisir. S'il demande une
  clé (TPM effacé, carte mère changée, démarrage sécurisé modifié), seule la **clé de secours**
  l'ouvre.
- À la console, se connecter avec le compte d'administration (`barbadmin`). Son mot de passe
  initial (celui donné à la construction, `--hache-admin`) est **expiré exprès** : à la première
  connexion, le système demande le mot de passe actuel, puis deux fois le nouveau, et ouvre la
  session seulement ensuite. C'est voulu : personne ne garde le mot de passe connu à la
  construction.
- Lire l'état du serveur (`barbacane-serveur-etat`, aussi affiché à chaque démarrage) : disque,
  routes, pare-feu, ports, heure, services.
- **Clé de secours** : elle est écrite dans `/root/cle-de-secours-luks.txt`. La transcrire et la
  ranger au coffre, puis la détruire sur le disque :

```sh
sudo cat /root/cle-de-secours-luks.txt      # à recopier, puis ranger au coffre
sudo shred -u /root/cle-de-secours-luks.txt
```

  Tant qu'elle est sur le disque, l'état du serveur le rappelle à chaque démarrage.
- **Heure** : le serveur est la référence d'heure des bornes. Sans source interne
  (`--source-heure`), la régler à la main : `sudo date -s "AAAA-MM-JJ HH:MM:SS"` puis
  `sudo hwclock -w`.

## 10.5 Autorité (PKI) et premier administrateur de la Console

La Liaison bornes et la Console ne démarrent qu'une fois la PKI (Autorité) en place (sans elle, c'est une
« condition non remplie », pas une panne ; l'état du serveur l'indique). En **production**, la PKI
vient de la **cérémonie** de la racine hors ligne (politique de certification §8). **Aucune clé n'entre
ni ne sort du serveur** (v2.4.0) : les clés du serveur, de la CA des bornes et de la CA des
administrateurs sont **nées dans le TPM** à l'installation ; seules des demandes de certificat sortent,
seuls des certificats entrent.

La cérémonie a donc **deux temps** : l'autorité est créée **avant** l'ISO du serveur, qui en a besoin ; les
demandes du serveur sont signées **après** son installation. Poste hors ligne : live Debian 13 officiel, aucune
carte réseau, deux détenteurs, deux clés USB « coffre » et une clé USB de transfert, où l'on copie d'abord
`serveur/pki/ceremonie-racine.sh`.

**Étape A — avant de créer l'ISO du serveur (une seule fois)**

```sh
bash /media/transfert/ceremonie-racine.sh initialiser "Nom de l'organisme" /media/coffre1 /media/coffre2 /media/transfert
```

Puis, sur le poste de préparation, copier le certificat **public** de l'autorité à côté des clés :

```sh
cp /media/transfert/signes/ca-serveur.pem ~/cles-barbacane/
```

(ou dans `DOSSIER/cles-barbacane/` si les commandes sont lancées avec `--dossier DOSSIER`).

**Étape B — après l'installation du serveur**

1. Sur le serveur, copier les demandes sur la clé USB de transfert (le guide `sudo barbacane` le fait) :

```sh
sudo barbacane-pki demandes /media/transfert/demandes
```

2. Sur le poste hors ligne :

```sh
bash /media/transfert/ceremonie-racine.sh signer /media/coffre1 /media/transfert
```

   Chaque détenteur saisit sa moitié de phrase (12 caractères au moins) sans la montrer à l'autre.
   L'empreinte SHA-256 de la racine est lue à voix haute, notée au procès-verbal (imprimé, signé) et
   publiée hors bande. Recopier le dossier `base` du coffre 1 sur le coffre 2, ranger les coffres.
3. Sur le serveur, déposer les certificats (contrôles : racine, correspondance avec les clés du TPM,
   aucune marque TEST ; CRL initiales ; démarrage des services) :

```sh
sudo barbacane-pki deposer /media/transfert/signes
```

4. Créer le premier compte de la Console (mot de passe de 12 caractères au moins sur l'entrée
   standard ; le `.p12` est écrit sur la clé USB, son mot de passe affiché une fois) :

```sh
sudo barbacane-pki premier-administrateur IDENTIFIANT /media/transfert < /dev/tty
```

Ensuite, tout se gère dans la page **Comptes** (§10.6). Renouvellement du certificat du serveur
(chaque année) et des CRL de la racine : mêmes étapes avec `signer` et `crl` (politique §9).

**ISO de TEST** (`--pki-test`) : le serveur est en **MODE TEST** (bandeau rouge dans la Console et
dans l'état) ; la PKI de test et un compte `admin-01` lié au certificat
`administrateurs/admin-01.cert.pem` sont installés, les clés de TEST reprises dans le TPM puis
effacées. Un serveur de production refuse tout certificat de la PKI de TEST.

> La **CRL des administrateurs** est republiée par la Console (moins de 4 jours restants, et à chaque
> révocation), signée par la CA du TPM ; celle des bornes à chaque révocation. Si elles expiraient,
> plus aucune connexion ne serait acceptée (sécurité par défaut).

### Clés du serveur (v2.4.0)

`sudo barbacane-cles etat /etc/barbacane-cles/cles.conf` liste les clés (toutes « Tpm » ou
« Scellee »). Le service `barbacane-cles` est le seul à utiliser le TPM ; si le TPM est effacé ou la
carte mère changée, les clés sont perdues par construction : réinstaller, refaire la cérémonie,
ré-enrôler les bornes (le disque s'ouvre avec la clé de secours). Détail : `docs/suite/cles-tpm.md`.

## 10.6 Se connecter à la Console

1. Installer le **certificat d'administrateur** (et sa clé) dans le navigateur du poste
   d'administration, de préférence sur carte à puce.
2. Ouvrir `https://ADRESSE-ADMIN/` (par exemple `https://10.99.0.1/`). Sans certificat valide,
   la connexion est refusée avant toute page.
3. Saisir l'identifiant et le mot de passe. Le compte est lié à **son** certificat : le bon mot de
   passe avec le certificat d'un autre est refusé.

![Connexion (certificat déjà présenté)](preuves/serveur-web/captures/connexion-jour.png)

- 5 échecs → compte verrouillé 15 minutes, doublé à chaque nouvel échec ; le message ne dit
  jamais pourquoi.
- Session fermée après **15 minutes** d'inactivité et **8 heures** au plus ; une seule session
  par compte.
- L'interface n'utilise aucun JavaScript et ne charge rien d'extérieur.

| Rôle | Droits |
|---|---|
| Administrateur | tout, dont les **comptes**, la double validation, la quarantaine et la révocation de toutes les bornes d'un site |
| Opérateur | exploitation du parc : jetons, enrôlement, révocation d'une borne, mises à jour, ISO des bornes, utilisateurs et PIN, sites, clés USB ; ni comptes, ni quarantaine, ni Journal |
| Auditeur | **lecture seule** : supervision, demandes, mises à jour, Journal et sa vérification, utilisateurs (identifiants en clair), comptes ; toute action est refusée |
| Lecture seule | consultation de la supervision (parc, enrôlement, mises à jour, sites, clés) ; ni données personnelles, ni Journal |

Chaque compte peut changer son mot de passe (lien sous son nom) : 12 caractères au moins, trois
types parmi minuscules, majuscules, chiffres et autres (ou une phrase de passe de 20 caractères),
sans l'identifiant.

## 10.6 bis Comptes de la Console (v2.2.0)

Page **Comptes** (administrateur ; l'auditeur la consulte) : la liste donne pour chaque compte
son rôle, son état, son certificat (série, échéance) et son **dernier accès**.

1. **Créer** : identifiant et rôle → **Demander la création**. Un **second administrateur**
   valide la demande (bouton « Valider » dans « Demandes en attente », dans l'heure). Le
   **validateur** voit alors, **une seule fois**, le mot de passe du certificat et le bouton de
   **téléchargement du `.p12`** (une seule fois, 10 minutes) ; le **demandeur** récupère le mot de
   passe provisoire sous « Remises en attente » (une fois, dans l'heure). Chacun remet son secret
   au titulaire : personne ne détient les deux. À sa première connexion, le titulaire doit choisir
   son mot de passe avant toute autre page.
2. **Premier démarrage** : tant qu'il n'existe qu'un administrateur, il crée **seul** le second
   administrateur (inscrit au Journal). Ensuite, toute action sensible exige deux administrateurs, sauf en mode
   administrateur seul (ci-dessous). Créez le remplaçant d'un administrateur **avant** de supprimer le partant ; seul
   recours sinon, à la console du serveur : `sudo barbacane executer compte.seul` (journalisé).
3. **Double validation** (demande puis validation par un autre administrateur, dans l'heure ;
   votre propre demande ne peut pas être validée par vous) : création, suppression, réactivation,
   passage au rôle administrateur, nouveau certificat, révocation d'un certificat, révocation de
   toutes les bornes d'un site, activation et export de la quarantaine.
4. **Sans double validation** : désactiver un compte, le rétrograder, réinitialiser son mot de
   passe (provisoire affiché une fois), désactiver la quarantaine. Le **dernier administrateur** ne peut être ni désactivé,
   ni rétrogradé, ni supprimé, ni privé de son certificat.
5. **Révoquer le certificat** : la liste de révocation est republiée, la connexion de ce
   certificat est refusée dès la poignée de main ; **Nouveau certificat** remplace l'ancien (révoqué).

Tout est inscrit au Journal (demandeur et validateur) ; aucun mot de passe n'y figure.

### Vous êtes le seul administrateur (v2.10.0)

Page **Serveur**, carte « Validation des actions sensibles » : **Désactiver la double validation**. La double validation est alors remplacée par votre **mot de passe**, redemandé à chaque
action sensible ; tout reste inscrit au Journal, et un bandeau le rappelle sur chaque page.

- Aucun second administrateur n'a jamais existé : le changement est immédiat. Sinon, un second administrateur doit l'accepter.
- **Rétablir la double validation** : même page, immédiat. À faire dès qu'une deuxième personne est disponible.
- La comparaison avec les textes (§10.9) montre ce mode comme un écart : il est à justifier dans un dossier d'homologation.

## 10.7 Journal, conservation et export Syslog (v2.3.0)

Chaque action (connexion, jeton, validation, révocation, dépôt, consultation…) est écrite dans un
**journal chaîné** (SHA-384) : une ligne modifiée, supprimée ou déplacée est détectée. Page
**Journal** → **Vérifier la chaîne** : contrôle de toute la chaîne (segments compris).

![Journal](preuves/serveur-web/captures/audit-jour.png)

**Chaque nuit** (03:15) et après chaque démarrage, la tâche `barbacane-conservation` scelle le
journal (point de contrôle signé), le range en **segment quotidien** et purge ce qui dépasse la
durée de conservation : rapports de passage, segments du journal (la chaîne restante reste
vérifiable depuis une ancre signée), correspondances des utilisateurs partis. Tout est inscrit au
journal. Exporter régulièrement les empreintes (à **sortir du serveur**, support non
réinscriptible) : `sudo barbacane-audit exporter …` (inchangé).

Page **Journal → Conservation et export** (administrateur ; l'auditeur la consulte) :

1. **Durée de conservation** : 365 jours par défaut, de 180 à 730 jours (au-delà de 365 jours,
   justification à consigner dans l'AIPD). « Demander le changement » ; un **second
   administrateur** valide dans l'heure. Une réduction prend effet **7 jours** plus tard (date
   affichée) ; une augmentation, aussitôt.
2. **Export Syslog** vers le collecteur du réseau d'administration : **TLS 1.3** (recommandé :
   adresse IPv4, port, nom attendu dans le certificat du collecteur, AC du collecteur collée en PEM)
   ou **en clair** (TCP ou UDP : déconseillé, signalé en permanence). Double validation pour toute
   modification et pour la désactivation. Le pare-feu n'ouvre que la cible validée.
3. **mTLS** (facultatif) : « Générer une nouvelle clé client » (la clé reste sur le serveur), faire
   signer la demande affichée par l'AC du collecteur, « Déposer le certificat », puis demander un
   réglage TLS en cochant « présenter le certificat client ».
4. **Alertes** (page et tableau de bord) : collecteur injoignable (événements en attente, rien
   n'est perdu), file en débordement (plus de 100 000 événements), événements purgés avant remise,
   export en clair, exportateur arrêté.
5. **Exporter tout le journal conservé** (format structuré, une ligne JSON par événement ;
   consultation journalisée).

Le collecteur doit fermer la connexion quand le serveur ferme la sienne, et en TLS le faire par un
`close_notify` (syslog-ng le fait ; rsyslog aussi avec son pilote `ossl`, **pas** avec `gtls`) :
c'est ce qui confirme la remise. **Remise « au moins une fois »** (v2.5.1) : après une
coupure, le dernier lot déjà confirmé est renvoyé avec la marque `reprise="1"` et le même `id` ;
le collecteur peut donc recevoir des doublons marqués (à dédoublonner sur `id`), jamais une perte
silencieuse. Référence : `docs/suite/journal-syslog.md`,
`journal-conservation.md`, `journal-structure.md`.

### Exemples de collecteur : rsyslog et syslog-ng

Barbacane ne fournit pas de collecteur. Les deux exemples ci-dessous ont été essayés avec l'export
réel, en TLS 1.3 avec certificat client (mTLS) ; ils écrivent un objet JSON par ligne. À adapter :
les trois fichiers PEM (AC du collecteur, son certificat, sa clé) et le fichier de sortie. Le nom
saisi dans la Console doit figurer dans le certificat du collecteur (`subjectAltName`).

**rsyslog** (paquets `rsyslog` et `rsyslog-openssl`), `/etc/rsyslog.d/barbacane.conf` :

```
global(
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ac.pem"
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/collecteur.pem"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/collecteur.cle"
)
module(load="imtcp")
input(type="imtcp" port="6514" ruleset="barbacane"
      StreamDriver.Name="ossl" StreamDriver.Mode="1"
      StreamDriver.AuthMode="x509/certvalid")
template(name="barbacane-json" type="string" string="%$.json%\n")
ruleset(name="barbacane") {
  # Le message commence par la marque UTF-8 (BOM, RFC 5424) : ne garder que l'objet JSON.
  set $.json = re_extract($msg, "(\\{.*\\})", 0, 1, "");
  action(type="omfile" file="/var/log/barbacane.jsonl" template="barbacane-json")
}
```

Sans certificat client : `StreamDriver.AuthMode="anon"`. Avec `x509/certvalid`, tout certificat signé
par l'AC est accepté : utiliser une AC réservée au collecteur. Ne pas compter sur `x509/name` et
`PermittedPeer` avec `ossl` : rsyslog 8.2312 et 8.2512 ont accepté un nom non autorisé pendant l'essai.

**syslog-ng** (paquet `syslog-ng-core`), `/etc/syslog-ng/conf.d/barbacane.conf` :

```
source s_barbacane {
  syslog(ip("0.0.0.0") port(6514) transport("tls")
    tls(key-file("/etc/syslog-ng/tls/collecteur.cle")
        cert-file("/etc/syslog-ng/tls/collecteur.pem")
        ca-file("/etc/syslog-ng/tls/ac.pem") peer-verify(required-trusted)));
};
destination d_barbacane { file("/var/log/barbacane.jsonl" template("${MSG}\n")); };
log { source(s_barbacane); destination(d_barbacane); };
```

Sans certificat client : `peer-verify(optional-untrusted)`.

**Wazuh** : son entrée Syslog ne connaît ni TLS ni le cadrage par longueur ; l'export en TCP y échoue,
seul l'UDP en clair passe. Placer plutôt un rsyslog ou un syslog-ng devant lui.

| Message dans la Console | Cause à chercher |
|---|---|
| `certificat client absent ou refusé par lui ?` | le collecteur exige un certificat client, ou ne reconnaît pas son AC |
| `connexion coupée sans fermeture TLS (close_notify)` | rsyslog avec le pilote `gtls`, collecteur qui refuse le certificat client, ou coupure sur le réseau |
| `invalid peer certificate` | AC collée dans la Console ou nom attendu différents de ceux du collecteur |

## 10.8 Sauvegarde et restauration

La sauvegarde (`barbacane-sauvegarde`) est **chiffrée** pour une clé qui reste au coffre (le
serveur ne peut pas relire ses propres sauvegardes) et **signée** par le serveur.

1. Une fois, sur un poste **hors ligne** : créer la clé de sauvegarde (protégée par une phrase de
   passe) et garder la partie privée au coffre :

```sh
barbacane-sauvegarde cles-destinataire DOSSIER
```

2. Déposer le certificat `destinataire.pem` dans `/etc/barbacane-serveur/sauvegarde/` et copier,
   hors du serveur, la clé publique de signature du serveur `signature.pub` (sa clé privée est dans
   le TPM, v2.4.0).
3. Sauvegarder vers un support amovible monté (refus si le dossier est sur le disque système) :

```sh
sudo barbacane-sauvegarde creer --destination /media/sauvegarde --garder 14
```

   Les sauvegardes du support plus anciennes que la **durée de conservation** sont alors purgées
   (inscrit au journal). Monter chaque support au moins une fois par mois et lancer
   `sudo barbacane-sauvegarde purger --destination /media/sauvegarde`.

4. Vérifier ou restaurer, avec la clé privée sortie du coffre et le certificat de signature
   consigné :

```sh
barbacane-sauvegarde verifier  --archive FICHIER --cle-privee CLE --signataire signature.pub
barbacane-sauvegarde restaurer --archive FICHIER --cle-privee CLE --signataire signature.pub
```

La restauration contrôle tout (empreinte, déchiffrement, signature, manifeste) **avant** d'écrire ;
au redémarrage suivant, la tâche de conservation purge ce qui a dépassé la durée.

Sur le serveur, préférez `sudo barbacane executer sauvegarde.restaurer` : depuis la 2.11.0, elle contrôle l'archive, arrête les services,
restaure et remet comptes et droits en place. Il reste à redémarrer.

**Restauration sur un serveur neuf ou réinstallé** : les comptes reviennent, mais **les anciens PIN sont refusés** (leur secret était dans
l'ancien serveur). Une fois redémarré :

- utilisateurs : `sudo barbacane executer utilisateur.lister`, ou la page **Utilisateurs**, montre les PIN « à refaire » ; en donner un neuf
  à chacun (`utilisateur.pin`, ou **Réinitialiser le PIN**). Sauvegarde faite avant la 2.14.0 : refaire tous les PIN, la liste ne le signale pas ;
- administrateurs : le tableau de bord et la page **Comptes** nomment ceux dont le **PIN de borne** est à refaire ; chacun choisit de nouveau
  le sien (**Mon PIN de borne**). D'ici là, aucune borne ne reçoit les anciens PIN. Sauvegarde faite avant la 2.14.0 : même chose, mais rien
  ne le signale ;
- annuaire : saisir de nouveau le mot de passe du compte de service ;
- **clés de secours des bornes** (v2.15.0) : chaque borne connectée dépose de nouveau la sienne dans l'heure qui suit. Laisser les bornes allumées et
  vérifier la date dans **Disques des bornes** ; avant cela, la clé affichée peut être périmée.

**Refaites les PIN avant de rouvrir les bornes aux utilisateurs.** Au cinquième PIN refusé, tous utilisateurs confondus, une borne se bloque
**15 minutes**, puis deux fois plus longtemps à chaque nouveau blocage de la journée. Quelques personnes qui essaient leur ancien PIN suffisent
donc à la fermer pour tout le monde, même pour celles qui ont déjà un PIN neuf. Les échecs d'avant la sauvegarde reviennent avec elle : ils
comptent encore si le dernier a moins d'une heure.

### Sauvegardes planifiées (v2.10.0)

À la console du serveur, une fois (le guide `sudo barbacane` le propose) :

```sh
sudo barbacane executer sauvegarde.destinataire --fichier usb:destinataire.pem
sudo barbacane executer sauvegarde.lister-disques
sudo barbacane executer sauvegarde.preparer-support --disque /dev/sdX --nom coffre-1 --confirmer /dev/sdX
```

La dernière commande **efface** le disque USB. Ensuite, page **Serveur** de la Console : choisir le jour et l'heure, voir la dernière
et la prochaine sauvegarde, sauvegarder maintenant. Le support n'est monté que pendant la sauvegarde.

- Préparez **deux supports** et échangez-les : l'un reste branché, l'autre est rangé dans un autre bâtiment.
- Une sauvegarde manquée ou en échec est signalée sur le tableau de bord.
- Essayez une restauration **une fois par an** (`sauvegarde.verifier`, puis `sauvegarde.restaurer` sur un serveur d'essai).

## 10.9 Préréglages et comparaison avec les textes (v2.10.0)

Page **Serveur → Réglages et textes**. Trois préréglages : **Standard**, **NIS 2 et ISO 27001**, **Diffusion Restreinte (II 901)**. L'aperçu montre
ce qui va changer (durée des journaux, sauvegardes) avant d'appliquer. Rien de ce qui pourrait bloquer une borne en service n'est
changé : ces points sont listés comme écarts, avec un lien vers la bonne page.

La même page compare les réglages réels au texte choisi : **respecté**, **écart**, ou **à la charge de l'organisme**. **Exporter l'état daté**
donne un document à joindre à un dossier d'homologation ou à un audit. Des réglages alignés sur un texte ne valent ni certification ni
homologation : la décision revient à l'organisme et à son autorité.

## 10.10 Mettre à jour le serveur (v2.10.0)

1. Sur le poste de préparation, avec la nouvelle ISO du serveur : menu **Mettre à jour**, puis **Le serveur**. Le paquet signé est copié
   sur une clé USB.
2. Faire une sauvegarde (page Serveur).
3. Page **Serveur → Mise à jour du serveur** : déposer le fichier `.bms` et sa signature `.minisig`. Le serveur contrôle le paquet et affiche la version.
4. **Demander** la mise à jour ; un second administrateur **valide**. La Console s'arrête quelques minutes ; les bornes gardent leurs rapports et les
   renvoient ensuite.

Si un contrôle échoue ou si le courant est coupé, le serveur revient seul à la version précédente. Sans la Console, à la console du serveur :
`sudo barbacane executer serveur.maj-verifier --fichier usb:FICHIER.bms`, puis `serveur.maj-appliquer … --confirmer VERSION`. Détail : `docs/suite/maj-serveur.md`.

## 10.11 En cas d'incident

`docs/suite/modele-incident.md` donne les preuves à garder et les trois déclarations à remplir (24 h, 72 h, un mois).

## 10.12 Modules, carte à puce et protection du serveur (v2.11.0)

**Modules.** Page **Serveur**, carte « Modules » : retirez la quarantaine, l'export Syslog ou les ISO des bornes si vous ne vous en servez
pas. Leurs pages se ferment, aucune donnée n'est effacée, et un module se remet quand vous voulez. Désactivez d'abord la quarantaine ou
l'export s'ils servent. Tout est présent par défaut.

**Certificat sur carte à puce ou clé de sécurité.** La clé d'un administrateur peut naître sur son support et n'en sort alors jamais.

1. Le titulaire crée sur son support une clé ECDSA P-256 et une **demande de certificat** (fichier PEM), avec l'outil du fabricant.
2. Il calcule l'empreinte : `openssl req -in demande.pem -outform DER | sha256sum`.
3. Page **Comptes** : un administrateur colle la demande, à la création du compte ou dans « Certificat sur carte à puce ou clé de sécurité ».
4. Le second administrateur **compare l'empreinte** avec celle que donne le titulaire, valide, puis télécharge le certificat (`.pem`, sans secret).
5. Le titulaire l'importe sur son support. L'ancien certificat du compte est révoqué.

La Console ne peut pas vérifier que la clé est vraiment sur un support matériel : c'est à vous de vous en assurer. Exemple de commandes :
`docs/suite/comptes-administrateurs.md`, §4.1.

**Compte verrouillé.** À la console du serveur, cinq mots de passe faux en 15 minutes bloquent le compte 15 minutes. Il se rouvre seul ; un redémarrage
efface aussi le décompte.

**Alerte « Fichiers du serveur modifiés ».** Le serveur compare chaque nuit ses programmes et réglages à une référence.

1. Voir les fichiers en cause : `sudo barbacane executer serveur.integrite`.
2. Un écart que vous ne savez pas expliquer se traite comme un incident (§10.11).
3. Chaque écart expliqué : `sudo barbacane executer serveur.integrite-accepter`.

## 10.13 Adresses des bornes (v2.15.0)

Par défaut, **votre SI** donne les adresses des bornes. Sur un réseau réservé aux bornes et sans DHCP, **le serveur Barbacane** peut le faire, pour
les seuls équipements que vous déclarez.

1. Vérifiez avec l'équipe réseau qu'aucun autre serveur DHCP ne répond sur le réseau des bornes.
2. Page **Serveur**, **Réseau des bornes** : déclarez l'adresse MAC de chaque borne, une par une ou par liste.
3. Choisissez **Barbacane**, la première adresse et le nombre d'adresses, puis **Demander le changement**. Un second administrateur valide ;
   si vous êtes seul (§10.6 bis), vous confirmez avec votre mot de passe.

Un équipement inconnu ne reçoit aucune adresse. Il déclenche l'alerte **« Nouvel équipement »** : autorisez-le si vous l'attendiez, sinon cherchez
la machine et débranchez-la. Une adresse MAC se copie : cette liste est un garde-fou, pas une preuve d'identité.

![Réseau des bornes : plage, déclaration, équipement inconnu](preuves/serveur-web/captures/reseau-jour.png)

Par commande : `reseau.etat`, `reseau.autoriser`, `reseau.retirer`, `reseau.regler`. Règles, limites, homologation et messages :
`docs/suite/reseau-bornes.md`.

## 10.14 Supervision par Checkmk (v2.15.0, facultatif)

Votre Checkmk peut surveiller le serveur Barbacane : services, disques, sauvegardes, certificats, bornes, antivirus. Il **lit** et ne commande rien.
C'est **fermé par défaut**. Essayé avec Checkmk 2.4 et 2.5, éditions gratuites. Comptez une demi-heure, à deux administrateurs, ou seul (§10.6 bis).

### Comment ça marche

1. Le serveur relève l'état du système : services et disques chaque minute, sauvegardes et fichiers modifiés chaque heure. La Console y ajoute ce qu'elle
   sait déjà : bornes, certificats, antivirus.
2. La Console met le tout dans une page de texte, écrite comme la réponse d'un agent Checkmk.
3. Checkmk lit cette page avec `curl`, en HTTPS, au lieu de contacter un agent. C'est une fonction normale de Checkmk, la règle « Individual program
   call instead of agent access ».

Rien n'est installé sur le serveur et aucun port n'est ouvert. Checkmk reçoit un certificat qui n'ouvre que cette page, depuis une seule adresse. La
page ne contient ni nom de personne, de borne ou de site, ni ligne du journal.

### Avant de commencer

| Il faut | Pourquoi |
|---|---|
| Une adresse IPv4 fixe pour Checkmk **dans le réseau d'administration** (au besoin, une seconde carte réseau) | le serveur Barbacane n'a pas de route vers les autres réseaux |
| Rien entre les deux qui change l'adresse de Checkmk (NAT, relais) | la Console n'accepte que cette adresse |
| Un terminal sur le serveur Checkmk, compte du site | la clé y est créée et n'en sort pas |
| Un compte Checkmk administrateur | la règle demande le droit « Can add or modify executables » |
| Deux administrateurs de la Console, ou le mode administrateur seul (§10.6 bis) | l'un demande, l'autre valide dans l'heure ; seul, vous confirmez avec votre mot de passe |

En **Diffusion Restreinte**, le serveur Checkmk entre dans le périmètre à homologuer : `docs/suite/checkmk.md`, §4.

Dans l'exemple qui suit, le serveur Barbacane est en `10.0.0.2`, Checkmk en `10.0.0.5`, et le site Checkmk s'appelle `supervision`.

### Étape 1 : créer la clé, sur Checkmk

1. Dans la Console, ouvrez **Serveur**, puis, dans la carte « Supervision par Checkmk », **Régler et voir ce qu'il lit**. Gardez cette page ouverte : elle
   donne tout ce qui est à copier.
2. Sur le serveur Checkmk, passez sous le compte du site : `sudo omd su supervision`.
3. Collez-y la commande de l'étape « 1. Créer la clé » de la page. Elle affiche une **demande de certificat**, puis son **empreinte** (64 caractères, par
   groupes de quatre). Gardez cet affichage pour l'étape 2.

### Étape 2 : autoriser, dans la Console

1. Dans « Autoriser Checkmk », tapez l'adresse de Checkmk (celle qui est en gris n'est qu'un exemple) et collez la demande, lignes `-----BEGIN…` et `-----END…` comprises. Cliquez sur
   **Demander l'autorisation**.

   ![Console : adresse de Checkmk et demande de certificat](captures/checkmk/01-console-demande.png)

2. Le **second administrateur** ouvre la même page avec son compte. Il compare l'empreinte affichée avec celle du terminal de Checkmk, puis clique sur
   **Valider (second administrateur)**. Si elles diffèrent, il annule : la demande a été changée en route.

   **Vous êtes seul** (§10.6 bis) : comparez l'empreinte vous-même, puis **Confirmer** avec votre mot de passe.

   ![Console : le second administrateur compare l'empreinte et valide](captures/checkmk/02-console-validation.png)

### Étape 3 : déposer les deux fichiers, sur Checkmk

Rechargez la page de la Console : `checkmk.pem` y est maintenant affiché, au-dessus de `racine.pem`. Dans le terminal de Checkmk, toujours sous le compte
du site :

1. tapez `cat > ~/etc/barbacane/checkmk.pem`, puis Entrée ; collez le contenu de `checkmk.pem` ; appuyez sur Entrée, puis Ctrl+D ;
2. faites de même avec `cat > ~/etc/barbacane/racine.pem` et le contenu de `racine.pem`.

Essayez tout de suite : collez dans ce terminal la ligne de l'étape « 4. Ajouter le serveur dans Checkmk » de la page, en remplaçant, pour cet essai
seulement, `$HOSTADDRESS$` par l'adresse du serveur Barbacane. Une liste qui commence par `<<<check_mk>>>` s'affiche. Sinon, voyez « Pannes courantes ».

### Étape 4 : ajouter le serveur, dans Checkmk

Les menus sont donnés en anglais, langue par défaut de Checkmk. Les captures viennent de la version 2.4 ; en 2.5, l'aspect change un peu.

1. **L'hôte.** **Setup** → **Hosts** → **Hosts**, puis **Add host**. Nom : `barbacane`. Cochez la petite case à droite de **IPv4 address** et tapez l'adresse du serveur Barbacane.
   Laissez le reste. Cliquez sur **Save & view folder**, pas sur la découverte : elle échouerait, la règle n'existe pas encore.

   ![Checkmk : l'hôte du serveur Barbacane](captures/checkmk/04-checkmk-hote.png)

2. **La lecture.** **Setup** → **Agents** → **Other integrations**, rubrique « Custom integrations », **Individual program call instead of agent access**,
   puis **Add rule**. Dans **Command line to execute**, collez la ligne de la page de la Console **sans rien changer**, `$HOSTADDRESS$` compris. Cochez
   **Explicit hosts**, choisissez `barbacane`, puis **Save**.

   ![Checkmk : la ligne à lancer, pour ce seul hôte](captures/checkmk/05-checkmk-regle-commande.png)

   **N'oubliez pas « Explicit hosts »** : sans lui, la règle remplacerait l'agent de tous vos serveurs.

3. **La présence.** Le serveur Barbacane ne répond pas au ping. **Setup** → **Hosts** → **Host monitoring rules** → **Host check command**, puis
   **Add rule**. Choisissez **Use the state of the Check_MK service** (en 2.4 : « Use the status of the Check_MK Service »). Cochez encore **Explicit
   hosts**, choisissez `barbacane`, puis **Save**.

   ![Checkmk : présence jugée sur la lecture, pas sur le ping](captures/checkmk/06-checkmk-regle-hote.png)

4. **Les services.** **Setup** → **Hosts** → **Hosts**, icône **Run service discovery** (cube jaune) sur la ligne `barbacane`. La page dit
   d'abord « No cached data available » : c'est normal. Cliquez sur **Rescan** : douze services
   apparaissent, les onze « Barbacane … » et « Check_MK Agent ». Cliquez sur **Accept all**.

   ![Checkmk : services trouvés après Rescan](captures/checkmk/07-checkmk-services.png)

5. **L'activation.** En 2.5 : **Changes**, dans le menu de gauche, puis **Activate pending changes**. En 2.4 : le nombre de changements, en haut à
   droite, puis **Activate on selected sites**.

### Vérifier

- Dans Checkmk, **Monitor** → **All hosts** → `barbacane` : après cinq minutes au plus, les services ont un état et l'hôte est « UP ». Checkmk y ajoute
  ses propres services, « Check_MK » et « Check_MK Discovery ».

  ![Checkmk : le serveur Barbacane supervisé](captures/checkmk/08-checkmk-supervision.png)

- Dans la Console, la même page que plus haut dit « Ouverte en lecture seule », et « Dernière lecture » date de moins de deux minutes.

  ![Console : lecture ouverte, adresse et dernière lecture](captures/checkmk/03-console-ouverte.png)

- Un service déjà en alerte n'est pas un défaut de la mise en place. Dans l'exemple, « Barbacane Sauvegardes » est critique parce qu'aucun support de
  sauvegarde n'est préparé (§10.8).

### Services et seuils

Les seuils sont décidés par le serveur Barbacane : ils ne se règlent pas dans Checkmk.

| Service | Attention (WARN) | Critique (CRIT) |
|---|---|---|
| Barbacane Services | une unité du système en échec | un service de Barbacane à l'arrêt ; aucun relevé depuis 5 minutes |
| Barbacane Disques | volume rempli à 80 % | à 90 % |
| Barbacane Sauvegardes | aucune planifiée | en échec, sans support préparé, ou aucune réussie depuis 2 jours (plan quotidien) ou 8 jours (hebdomadaire) |
| Barbacane Intégrité | aucun contrôle encore fait | fichier du système modifié, ou aucun contrôle depuis 3 jours |
| Barbacane Version | mise à jour non appliquée, redémarrage attendu | |
| Barbacane Certificats | certificat à moins de 30 jours ; liste de révocation à moins de 2 jours | 7 jours ; 1 jour |
| Barbacane Bornes | une borne muette ou à l'heure fausse de plus de 5 minutes, hors service, ou dont le certificat finit dans moins de 30 jours | |
| Barbacane Antivirus | base d'une borne de plus de 7 jours | |
| Barbacane Enrôlements | **nouvel équipement** : une borne attend une décision, une machine inconnue demande une adresse, ou les adresses des bornes sont à vérifier | |
| Barbacane Annuaire | à vérifier dans la Console | |
| Barbacane Syslog | à vérifier dans la Console | |

Sans annuaire ou sans export Syslog, ces deux services restent OK. « UNKN » : le serveur n'a pas pu lire la donnée. Sauvegardes et Intégrité passent
aussi en critique si le serveur ne transmet plus son état depuis 3 heures. Le détail (quelle borne, quelle erreur) se lit dans la Console.

### Par commande

À la console du serveur Barbacane. Lire est toujours possible ; autoriser ou arrêter ne l'est qu'**avant la création du premier compte de la
Console** ; ensuite, la double validation est obligatoire et tout se fait dans la Console.

```
sudo barbacane executer checkmk.configurer --adresse 10.0.0.5 --demande usb:checkmk.csr --simuler
sudo barbacane executer checkmk.configurer --adresse 10.0.0.5 --demande usb:checkmk.csr
sudo barbacane executer checkmk.etat          ouverte ou non, adresse, certificat
sudo barbacane executer checkmk.essayer       ce que Checkmk lit, service par service
sudo barbacane executer checkmk.arreter
```

`checkmk.csr` est la demande créée à l'étape 1 dans `~/etc/barbacane`, copiée sur une clé USB ; `usb:` désigne la clé branchée sur le serveur. Sans la Console, la commande de l'étape 1 est celle-ci :

```
umask 077; mkdir -p ~/etc/barbacane && cd ~/etc/barbacane && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -keyout checkmk.key -out checkmk.csr -subj /CN=checkmk && cat checkmk.csr && openssl req -in checkmk.csr -outform DER | sha256sum | sed 's/..../& /g'
```

`--simuler` affiche l'empreinte à comparer et ne change rien. Après la création des comptes, la page de la Console donne `checkmk.pem`, `racine.pem` et la ligne de la
règle : reprenez alors à l'étape 3.

### Renouveler, changer d'adresse, arrêter

**Renouveler.** Le certificat dure **un an** et ne se renouvelle pas seul. « Barbacane Certificats » avertit 30 jours avant. Refaites les étapes 1 et 2,
avec **Demander le changement**, puis déposez le nouveau `checkmk.pem`. L'hôte et les règles ne changent pas. Dès l'étape 1, l'ancienne clé est
remplacée et Checkmk ne lit plus : enchaînez les trois étapes, ou posez un *downtime* sur l'hôte.

**Changer l'adresse de Checkmk.** Même chose : l'autorisation vaut pour une adresse et un certificat.

**Arrêter**, ou en cas de doute sur la clé de Checkmk : **Demander l'arrêt**, puis validation par le second administrateur, ou votre mot de passe si vous êtes seul. Le certificat est révoqué aussitôt.
Retirez ensuite l'hôte et ses deux règles de Checkmk.

### Pannes courantes

Le message se lit dans Checkmk, service « Check_MK » de l'hôte, ou dans le terminal avec l'essai de l'étape 3.

| Message | Cause et remède |
|---|---|
| `(22) … returned error: 403` | Checkmk n'arrive pas de l'adresse autorisée. Vérifier son adresse dans le réseau d'administration et l'absence de NAT ; sinon demander le changement d'adresse. |
| `(7) Failed to connect` ou `(28) Connection timed out` | Checkmk n'est pas dans le réseau d'administration, l'adresse de l'hôte est fausse, ou le serveur est arrêté. |
| `(58) unable to set private key file` | `checkmk.pem` ne correspond pas à la clé : l'étape 1 a été relancée. Refaire les étapes 2 et 3. |
| `(58) could not load PEM client certificate` | `checkmk.pem` absent ou mal collé : refaire l'étape 3. |
| `(77) error setting certificate file` | `racine.pem` absent ou mal collé : refaire l'étape 3. |
| `(60) SSL certificate problem` | `racine.pem` vient d'un autre serveur, ou `checkmk.pem` a été collé à sa place : refaire l'étape 3. |
| `certificate revoked` | certificat remplacé, ou lecture arrêtée dans la Console : refaire les étapes 1 à 3. |
| `No cached data available`, à la découverte | normal la première fois : cliquer sur **Rescan**. |
| Hôte « DOWN » alors que les services sont lus | la règle « Host check command » manque ou ne vise pas l'hôte. |
| « aucun relevé du système » | attendre deux minutes après l'autorisation ; sinon, à la console du serveur, `systemctl status barbacane-sante.timer`. |

Une mise à jour du serveur coupe la Console quelques minutes : posez un *downtime* dans Checkmk avant de la lancer.

Choix de la méthode, protections et essais : `docs/suite/checkmk.md`.

## 10.15 Installer les bornes par le réseau (v2.16.0, facultatif)

**Par défaut, une borne s'installe avec une clé USB, et c'est notre conseil.** Cette option, décochée, permet à un poste compatible de télécharger l'ISO
depuis le serveur (UEFI HTTPS Boot). Bornes connectées seulement : la borne autonome n'est jamais sur un réseau.

> **Risque : un serveur piraté, ou sa clé copiée, peut installer une fausse borne, et Secure Boot ne l'empêche pas.**
> Diffusion Restreinte et IGI 1300 : gardez la clé USB, ou justifiez cet écart au dossier.

Essayée en machine virtuelle, **pas encore sur un vrai poste**. Vérifiez d'abord **un** poste de chaque modèle :

1. BIOS à jour, UEFI, Secure Boot actif, 4 Go de mémoire au moins.
2. Le BIOS a un menu **HTTP(S) Boot** et un menu pour **ajouter un certificat d'autorité TLS**. Sinon : clé USB.
3. L'installation va au bout ; puis, certificat retiré du BIOS, le poste **refuse** de démarrer par le réseau. S'il démarre, n'utilisez pas cette option.

Ensuite :

1. Page **Serveur**, **Installation des bornes** : lisez le risque, cochez, puis **Permettre l'installation par le réseau**. Un second administrateur valide ;
   si vous êtes seul (§10.6 bis), vous confirmez avec votre mot de passe.
2. **Télécharger le certificat**, le copier sur une clé USB en FAT32, l'ajouter dans le BIOS du poste et **comparer son empreinte** à celle de la page. Mettez
   un mot de passe au BIOS.
3. Saisissez l'adresse MAC des postes et une durée de 1 à 8 heures, **Demander l'ouverture**, puis validez. Si le serveur donne les adresses (§10.13),
   déclarez d'abord ces postes.
4. Sur le poste, choisissez HTTPS Boot **une seule fois**, avec l'adresse de la page.
5. L'écran montre le disque qui sera effacé. Vérifiez, puis tapez **EFFACER**. Tant que ce mot n'est pas tapé, rien n'est effacé.
6. Enrôlez et validez la borne comme d'habitude (§12.3), puis **Fermer maintenant**.

![Installation des bornes : risque, fenêtre ouverte, téléchargements](preuves/serveur-web/captures/installation-ouverte-jour.png)

**Revenir à la clé USB seule** détruit la clé d'installation ; retirez alors le certificat du BIOS des postes. En cas de doute sur le serveur, faites-le tout de
suite et réinstallez par clé USB les bornes concernées.

Par commande : `installation.etat`, `installation.activer`, `installation.ouvrir`, `installation.fermer`, `installation.desactiver`,
`installation.certificat`. Protections, limites et messages : `docs/suite/installation-reseau.md`.

# 11. Console au quotidien

## 11.1 Parc : supervision des bornes

Page d'accueil après connexion : tuiles (bornes actives, en service, injoignables, horloge
dérivée, demandes en attente), liste **« À traiter »**, puis une ligne par borne : état, site,
version, dernier contact, écart d'horloge, âge de l'antivirus, échéance du certificat, alertes.

![Parc : supervision des bornes](preuves/serveur-web/captures/tableau-jour.png)

Une borne « injoignable » n'a pas battu depuis plus de 5 minutes ; « horloge dérivée » : écart de
plus de 5 minutes avec le serveur ; « antivirus > 7 j » : diffusez une mise à jour (§11.3). Le
certificat d'une borne vaut **90 jours** et se renouvelle seul à mi-vie.

## 11.2 Révoquer une borne

Bouton **Révoquer** sur la ligne de la borne : motif obligatoire, et il faut **retaper le nom de
la borne**. La borne est aussitôt refusée par le serveur (liste de révocation republiée). Une
borne perdue ou volée doit être révoquée tout de suite.

**Toutes les bornes d'un site** (v2.2.0, administrateur) : page **Sites et modes** → « Révoquer
toutes les bornes d'un site » (motif, nom du site retapé) ; la révocation n'a lieu qu'après la
validation d'un **second administrateur** (page **Comptes**, demandes en attente).

![Révocation : nom à retaper](preuves/serveur-web/captures/revocation-jour.png)

## 11.3 Mises à jour centralisées

Le serveur **ne signe jamais** une mise à jour : il relaie les paquets `.bcu` préparés et signés
hors ligne (§8), et chaque borne les **revérifie** comme pour une clé USB.

1. Une fois : préparer un **plancher** signé (version minimale acceptée), sur le poste hors ligne,
   avec la clé des mises à jour :
   `serveur/maj/barbacane-plancher-prepare --cle CLE --version-min N --sortie DOSSIER`.
2. Page **Mises à jour** : déposer le plancher (`plancher.json` + `.minisig`), puis le paquet
   (`.bcu` + `.bcu.minisig`). Le serveur refuse un paquet non signé, d'une autre clé, altéré,
   sous le plancher ou plus ancien qu'un paquet déjà déposé ; chaque refus est audité.
3. **Diffuser** le paquet. Chaque borne le télécharge au battement suivant, puis l'administrateur
   local l'applique depuis la page Serveur de la borne (§12.4). La page suit l'état par borne :
   proposée, téléchargée, appliquée ou échec.

![Mises à jour : plancher, paquets, état par borne](preuves/serveur-web/captures/maj-jour.png)

Il faut que le serveur connaisse la clé publique des bornes (`--cle-maj-bornes`) ;
sinon tout dépôt est refusé.

## 11.4 Rapports de passage

Après chaque analyse, une Borne connectée envoie un **rapport minimal** : tailles, empreintes
SHA-256, verdicts, identifiant du support, **jamais de nom de fichier**. Page **Passages** : liste
par borne et détail. Si le serveur est injoignable, la borne garde ses rapports et les renvoie ;
si sa file est pleine, elle refuse toute nouvelle analyse (« Borne hors service ») jusqu'au retour
du serveur.

## 11.5 Utilisateurs et PIN

Chaque **site** a un mode (page **Sites et modes**) :

| Mode | Sur la borne |
|---|---|
| **Aucun** (défaut) | rien n'est demandé |
| **Identification** | l'utilisateur tape son identifiant ; il doit être actif (compte local ou de l'annuaire) |
| **Authentification** | identifiant + **PIN Barbacane** (jamais le mot de passe de l'annuaire) |

**Règle D13** : le mode **Aucun** est refusé tant que la quarantaine est active, et la quarantaine
ne peut pas être activée tant qu'un site est en mode Aucun (le message cite les sites concernés) ;
quarantaine active, un jeton d'enrôlement n'est pas délivré pour un site encore en mode Aucun.

![Sites et modes](preuves/serveur-web/captures/sites-jour.png)

- **Comptes locaux** : page **Utilisateurs** → **Créer un compte local**, pour une personne absente de l'annuaire. Rechercher un compte
  permet de le renommer, de le supprimer ou de le relier à l'annuaire.
- **Annuaire** (facultatif) : page **Utilisateurs** → **Réglage et état de l'annuaire**. Active Directory ou LDAP, en LDAPS, avec un
  compte de service en lecture seule ; un second administrateur valide. La liste est ensuite lue toutes les heures : les personnes
  parties sont retirées et leur PIN effacé. Annuaire coupé, les comptes connus marchent encore. Préparation et
  messages : [annuaire.md](suite/annuaire.md).

  ![Annuaire : état et réglage](preuves/serveur-web/captures/annuaire-jour.png)

- **PIN** : **Réinitialiser le PIN** affiche un PIN initial de 8 chiffres **une seule fois** ; le
  remettre à l'utilisateur. À sa première identification, la borne lui fait choisir son propre PIN
  (6 à 12 chiffres, ni suite ni répétition).
- 5 PIN faux → compte **verrouillé** : **Déverrouiller** ou réinitialiser depuis la page.
- L'auditeur voit les identifiants en clair ; ailleurs (journal), ils sont pseudonymisés.

![Utilisateurs (vue administrateur)](preuves/serveur-web/captures/utilisateurs-jour.png)

## 11.6 Clés Barbacane (clés USB enrôlées)

Page **Clés USB** : enrôler une clé par **fabricant + numéro de série**, pour un site, avec ses
usages (entrée, sortie). Page **Sites et modes** : autoriser ou interdire en entrée les clés non
enrôlées.

![Clés Barbacane (clés USB enrôlées)](preuves/serveur-web/captures/cles-usb-jour.png)

Dès qu'une politique est reçue, la Borne connectée :

- refuse une clé à analyser non autorisée (message, la clé est ignorée jusqu'à son retrait) ;
- ne **copie** des fichiers que vers une clé enrôlée en **sortie** (la gravure est alors refusée) ;
- autorise le **blanchiment** sur toute clé (il ne fait sortir aucune donnée).

Comme sur la Borne autonome, un numéro de série peut être copié : c'est une mesure
d'organisation, pas un contrôle d'accès.

## 11.7 Quarantaine (option, désactivée par défaut)

La quarantaine conserve sur le serveur, chiffrés, des fichiers écartés pour analyse ultérieure.
Elle est **désactivée par défaut** ; rien n'est reçu tant qu'elle n'est pas activée.

> **Avertissement DR.** « Les fichiers conservés en quarantaine peuvent être de niveau Diffusion
> Restreinte (DR) : n'activez qu'avec un stockage et des accès conformes. » Cet avertissement est
> affiché et journalisé à l'activation.

- **Activation** (page **Quarantaine**) : demandée par un administrateur, **validée par un second
  administrateur** distinct dans l'heure ; la désactivation se fait par un seul (journalisée). Activation refusée tant
  qu'un site est en mode Aucun (règle D13, §11.5).
- Conservation 30 jours, puis purge automatique ; chaque consultation est auditée ; l'export
  demande aussi une double validation et donne un fichier neutralisé (`quarantaine-<id>.bin`).
- L'envoi des fichiers par les bornes n'est pas encore livré.

# 12. Bornes connectées

## 12.1 Installer une Borne connectée

Même poste, même BIOS et même installation que la Borne autonome (chapitres 2 à 5), avec un
câble réseau vers le réseau des bornes.

::: v201
**v2.5.0 : disque chiffré.** Le disque de la Borne connectée est chiffré (LUKS2) et ouvert au
démarrage par le **TPM 2.0** du poste, sans saisie. **Avant l'installation** : activer le TPM 2.0
(« Security Chip », « PTT », « fTPM ») et **Secure Boot** dans le BIOS, et poser le mot de passe
BIOS. **Sans TPM, l'installation s'arrête** avec le message « REFUS : aucun TPM 2.0 » : activez-le,
ou installez une Borne autonome. La **clé de secours** du disque est créée au premier enrôlement
et confiée, chiffrée, au serveur (§12.8). Détails : `docs/suite/chiffrement-bornes.md`.
::: L'installation se fait **toujours sans réseau** ; ensuite
la borne ne peut joindre **que** le serveur (pare-feu, et seul l'agent `barbacane-agent` a le droit
de sortir). Elle n'accepte aucune connexion entrante.

Deux ISO possibles :

| ISO | Quand | Enrôlement |
|---|---|---|
| **ISO en ligne générique** (§10.2, ou téléchargée depuis le serveur) | plusieurs bornes, ou ISO préparée à l'avance | jeton **saisi** sur la borne (§12.3) |
| **ISO personnalisée** (page « ISO des bornes ») | une installation immédiate | **sans saisie** : le jeton est dans l'ISO |

## 12.2 Télécharger une ISO depuis le serveur

Page **ISO des bornes** (administrateur seulement) :

- **ISO génériques** (en ligne, hors ligne) : téléchargement ; l'empreinte SHA-256 est affichée :
  **comparez-la à la note de version imprimée** (§10.2).
- **Préparer une ISO pour un site** : le serveur crée un jeton et produit une ISO personnalisée
  pour ce site, **téléchargeable une seule fois**, supprimée après le téléchargement ou au bout
  d'une heure. Elle contient un secret : installez-la tout de suite, puis détruisez-la.

Chaque préparation et chaque téléchargement sont audités.

## 12.3 Enrôler la borne

1. **Jeton** (ISO générique) : Console, page **Enrôlement** → créer un jeton pour le site.
   Il est affiché **une seule fois**, vaut **1 heure** et sert **une seule fois**.

![Jeton d'enrôlement (affiché une seule fois)](preuves/serveur-web/captures/enrolement-jour.png)

2. Sur la borne : choisir le PIN administrateur (§5), puis Administration → **Serveur** →
   **Saisir un jeton** (clavier virtuel ; minuscules acceptées). Avec l'ISO personnalisée, cette
   étape est faite toute seule au premier démarrage.
3. La page Serveur de la borne affiche une **empreinte** en groupes de 4 caractères.
4. Console, page **Enrôlement** → la demande en attente → **retaper l'empreinte lue sur la
   borne** (le serveur ne l'affiche pas, exprès) → **Valider et émettre le certificat**. Une empreinte différente est
   refusée et la demande reste en attente : en cas de doute, **Refuser la demande**.

![Examen d'une demande : empreinte à retaper](preuves/serveur-web/captures/demande-jour.png)

5. La borne reçoit son certificat (90 jours) et commence ses battements (toutes les 60 s) ; elle
   apparaît en service dans le Parc.

En console, la même chose : `sudo barbacane-registre jeton site-1`, `… demandes`,
`… valider ID EMPREINTE NOM`.

## 12.4 Page Serveur de la borne et mises à jour

Administration → **Serveur** : adresse du serveur, état (non enrôlée, en attente de validation,
enrôlée, dégradée, refusée, agent arrêté), empreinte, dernière synchronisation, écart d'horloge,
rapports en attente, dernier message.

Quand le serveur diffuse une mise à jour, la page affiche « Mise à jour N reçue du serveur » →
**Vérifier et appliquer**. La borne refait **toutes** les vérifications d'une mise à jour par clé
(signature avec sa propre clé publique, anti-retour, manifeste) ; le serveur n'a aucune autorité
sur la signature. Le résultat est renvoyé au serveur. Si un redémarrage est demandé, procéder
comme au §8. Les mises à jour par clé USB restent possibles.

Nouvelle version de Barbacane : la préparer (§8), puis vérifier la colonne « Version » de la page **Bornes**.

## 12.5 Identification sur la borne

Selon le mode du site (§11.5), la borne demande l'identifiant, puis le PIN, avant l'analyse.
Messages : « Identifiant ou PIN refusé. » ; « Borne bloquée … réessayez dans N min. ». Si le
serveur est injoignable, l'identification est impossible. Le PIN n'est jamais enregistré sur la
borne.

## 12.6 PIN personnel des administrateurs (v2.6.0)

Sur une Borne connectée, le mode administrateur s'ouvre avec **votre identifiant de la Console et
votre PIN personnel de 6 chiffres** ; chaque action faite sur la borne est inscrite au journal
d'audit du serveur **à votre nom**.

1. **Console** → lien **Mon PIN de borne** (sous votre nom, comptes administrateur et opérateur) :
   saisir le **mot de passe de la Console**, puis le PIN deux fois (6 chiffres, ni suite comme
   123456, ni chiffre répété). Le PIN n'est jamais affiché ni enregistré : seule son empreinte est
   envoyée aux bornes, qui la reçoivent en une minute environ.
2. **Borne** → Administration : saisir l'identifiant (clavier virtuel), **Suivant**, puis le PIN.
   Le menu affiche « Connecté : <identifiant> » ; le bouton « Changer le PIN » n'existe plus (le
   changement se fait dans la Console).

**Passage depuis le PIN partagé** : tant qu'aucun PIN personnel n'a été distribué, la borne accepte
encore son PIN partagé (§5) et le journal du serveur porte « pin-partage ». Dès le premier PIN
personnel reçu, **l'ancien PIN de la borne est refusé définitivement**. Faites donc définir leur PIN
par tous les administrateurs et opérateurs concernés avant de mettre à jour les bornes d'un site.

Sécurités : 5 PIN faux pour un identifiant → cet identifiant est verrouillé 15 min (puis 30, 60…),
les autres administrateurs gardent l'accès ; 10 échecs au total → mode administrateur verrouillé
15 min. Un compte désactivé, supprimé, rétrogradé (auditeur, lecture seule) ou dont le certificat
est révoqué perd son PIN sur les bornes au battement suivant ; un administrateur peut aussi
**Retirer le PIN de borne** d'un compte (page Comptes). Une borne sans liaison avec le serveur depuis
**plus de 7 jours** n'accepte plus aucun PIN (elle continue d'analyser) : rétablir la liaison.
**Perte ou vol d'une borne** : faire changer leur PIN à tous les administrateurs et opérateurs.

## 12.7 Ce qui change par rapport à la Borne autonome

- bouton **Serveur** dans le menu d'administration, pied de page « station blanche en ligne » ;
- PIN personnel de chaque administrateur au lieu du PIN partagé (§12.6) ;
- rapports de passage envoyés au serveur (§11.4) ;
- politique de site : identification (§11.5) et clés USB (§11.6), qui **remplacent** la liste
  locale du §6 dès qu'une politique est reçue ;
- sans politique reçue, la Borne connectée se comporte comme la Borne autonome.

## 12.8 Clé de secours du disque (v2.5.0)

Le TPM n'ouvre plus le disque quand la carte mère ou le TPM est remplacé, le TPM effacé, ou
Secure Boot modifié. La borne affiche alors au démarrage **« clé de secours du disque »** (avant la 2.12.0 : « Please enter recovery key »).

1. **Console**, page **Disques des bornes** (administrateurs) : chaque borne y figure avec l'état
   de son disque (« Chiffré », « NON chiffré » : borne à réinstaller, §12.9,
   « Inconnu ») et la date de sa clé de secours.

   ![Disques des bornes : borne chiffrée avec demande en attente, borne non chiffrée, borne sans dépôt](preuves/serveur-web/captures/disques-jour.png)

2. **Demander la clé de secours** de la borne. Un **second administrateur** (autre compte) ouvre
   la même page et **Valide** dans l'heure : vous seul (le demandeur) pouvez alors **Télécharger
   la clé de secours**, **une fois**, dans l'heure. Tout est inscrit au journal d'audit.
3. Brancher sur la borne un clavier **USB** et taper les 8 groupes de lettres de la clé, avec ou sans tirets, en minuscules ou en majuscules,
   puis Entrée. AZERTY et QWERTY conviennent : les lettres de la clé y sont aux mêmes places. En cas d'erreur, la borne
   le dit et redemande la clé, autant de fois que nécessaire.
   La clé acceptée, la borne démarre.
4. Sur la borne : Administration (PIN) → **Serveur** → « Disque : démarré par la clé de secours »
   → **Sceller au TPM** → saisir la même clé → **Sceller**. Le disque s'ouvre de nouveau par le
   TPM ; une **nouvelle** clé de secours est créée et déposée au serveur. L'ancienne ne sert plus dès que le serveur a la nouvelle.
5. Détruire le fichier téléchargé.

## 12.9 Réinstaller une borne sans perdre son historique

1. Exporter si besoin les journaux et rapports locaux de la borne (Administration → **Journaux**).
2. Préparer une **ISO personnalisée** pour le **même site** (§12.2), réinstaller la borne (TPM et Secure Boot activés), puis l'enrôler (§12.3).
3. Console, **Enrôlement**, **Examiner** : le serveur reconnaît la machine à sa puce TPM et propose l'ancienne borne, déjà choisie (v2.15.0).
4. Retaper l'empreinte affichée par la borne, puis **Valider**. Elle garde son nom, son identifiant et son historique ; l'ancien certificat est
   révoqué.
5. Refaire le PIN de la borne et ses clés enrôlées localement.

![Borne réinstallée reconnue, ancienne borne proposée](preuves/serveur-web/captures/demande-jour.png)

Machine non reconnue : choisir la borne dans **« Réinstallation d'une borne de ce site »** et cocher **Machine vérifiée sur place**. C'est le cas après
un changement de carte mère, ou si la borne ne s'est jamais connectée avec la 2.15.0. Un choix qui contredit la preuve est refusé sans cette case.

Par commande : `borne.demandes`, puis `borne.valider … --remplace UUID`. Messages et limites : `docs/suite/reconnaissance-machine.md`.

# 13. Dépannage du serveur et des Bornes connectées

| Symptôme | Cause probable / action |
|---|---|
| Le serveur demande une clé au démarrage | TPM effacé, carte mère ou démarrage sécurisé modifiés : saisir la **clé de secours** (coffre). |
| L'installation du serveur s'arrête aussitôt | Pas de TPM 2.0 actif : l'activer dans le micrologiciel. |
| Construction refusée : ports | Avec les ISO de bornes embarquées, `--port` et `--port-enrolement` doivent être ceux de l'ISO en ligne. |
| Console : connexion refusée sans page | Certificat d'administrateur absent, révoqué, ou **CRL des administrateurs expirée** : la republier. |
| « Identifiant ou mot de passe refusé » répété | Compte verrouillé après 5 échecs : attendre, ou vérifier que le certificat est bien celui du compte. |
| Liaison bornes ou Console arrêtées, « condition non remplie » | PKI (ou CA des administrateurs) pas encore déposée : §10.5. |
| Bandeau « administrateur seul » | Double validation désactivée : la rétablir page Serveur (§10.6 bis). |
| « Aucun support de sauvegarde » ou sauvegarde en échec | Support débranché ou plein : le rebrancher, puis **Sauvegarder maintenant**, page Serveur (§10.8). |
| Configuration refusée | Un champ inconnu ou hors limites est cité : corriger, relancer `configuration.verifier`, reprendre la nouvelle empreinte. |
| Borne « injoignable » | Câble, réseau des bornes, adresse ou ports du serveur ; la borne réessaie seule. |
| Installation par le réseau : le poste ne démarre pas | Certificat absent ou ancien dans le BIOS, adresse mal saisie, fenêtre fermée ou poste non choisi : voir §10.15. Sinon, clé USB. |
| Borne sans adresse | Adresses données par le serveur : borne pas déclarée, voir l'alerte page Serveur, **Réseau des bornes** (§10.13). Par le SI : voir l'équipe réseau. |
| Borne « horloge dérivée » | Régler l'heure du serveur (§10.4) ; la borne prend l'heure du serveur. |
| Jeton refusé sur la borne | Jeton expiré (1 h), déjà utilisé, ou d'un autre port d'enrôlement : en créer un nouveau. |
| Validation d'enrôlement refusée | Empreinte mal retapée : relire la page Serveur de la borne. |
| Dépôt de mise à jour refusé | Lire le motif (Journal) : pas de plancher, pas de clé des bornes, signature, version. |
| « Borne hors service » sur une Borne connectée | File des rapports pleine : rétablir la liaison avec le serveur. |
| Borne : « PIN nominatifs périmés » ou « aucun cache valide » | Plus de 7 jours sans liaison, ou aucune liste reçue : rétablir la liaison avec le serveur (§12.6). |
| Borne : « identifiant verrouillé » | 5 PIN faux pour cet identifiant : attendre 15 min, ou se connecter avec un autre compte. |
| Borne : « journal d'administration en attente plein » | Plus de 1000 actions non transmises : rétablir la liaison avec le serveur. |

# 14. Sécurité et limites

## 14.1 Autorité : PKI de TEST et production

En production, la PKI est créée lors d'une **cérémonie** : racine hors ligne, puis CA des bornes,
du serveur et des administrateurs (politique de certification, `docs/suite/politique-certification.md`).
Les clés ne sont **jamais** dans une ISO de production : celles du serveur naissent dans son TPM,
la racine et la CA serveur restent hors ligne (deux clés USB chiffrées au coffre) ; seuls des
certificats sont déposés sur le serveur après la cérémonie (§10.5, v2.4.0). Un serveur de production
refuse tout certificat de la PKI de TEST.

## 14.2 Mesures en place (v2.17.0)

- Serveur : disque chiffré LUKS2 scellé au TPM, pare-feu en liste blanche, aucune route par
  défaut, aucun accès distant, services en conteneurs sans root, journal persistant 1 an.
- Liaisons : TLS 1.3 mutuel seulement, liste de révocation relue à chaque connexion ; cryptographie
  conforme au RGS (P-384/P-256, AES-256-GCM, Argon2id).
- Console : certificat + mot de passe, quatre rôles, comptes nominatifs gérés dans la Console,
  double validation des actions sensibles, protection CSRF, aucun JavaScript.
- Installation des bornes par le réseau (v2.16.0) : fermée par défaut, fenêtre courte, postes choisis, double validation (§10.15).
- Borne autonome (v2.17.0), en option : utilisateur identifié avant chaque transfert, badge toujours avec le PIN.
- Aucun nom de fichier transmis ; mises à jour toujours signées hors ligne et revérifiées.
- Clés du serveur (TLS, CA des bornes et des administrateurs, audit, sauvegardes, Syslog) et secrets
  (poivre des PIN, pseudonymes, quarantaine) dans le **TPM 2.0**, utilisés par un service dédié ; la
  Liaison bornes ne détient aucune clé de CA ; aucune clé privée en fichier.
- Borne connectée (v2.5.0) : disque chiffré LUKS2 ouvert par son TPM 2.0 (PCR 7) ; clé de secours
  déposée chiffrée pour une clé du TPM du serveur, remise par double validation au seul demandeur ;
  espace de travail effacé au démarrage et après abandon, swap à clé éphémère sur toutes les bornes.
- Noyau de lecture USB : usbsas 0.3.5 du CEA (v2.5.1 : bac à sable renforcé, lecture limitée à la
  partition, options inconnues refusées ; v2.15.0 : un fichier en lecture seule ne peut pas être vidé).
- Réseau des bornes et Checkmk (v2.15.0) : fermés par défaut, double validation, seuls les équipements déclarés et une seule adresse servis.

## 14.3 Limites connues

- **Pas d'homologation** : décision de l'autorité d'homologation ; produits agréés hors projet
  (chiffreur IP DR entre sites, chiffrement de disque agréé, authentification forte, poste
  d'administration dédié).
- Preuves faites avec un **TPM logiciel** (swtpm) seulement ; à vérifier sur un TPM matériel. Perte
  du TPM = nouvelle cérémonie et ré-enrôlement des bornes.
- **Installation par le réseau (option)** : un serveur piraté, ou sa clé copiée, peut installer une fausse borne, et Secure Boot ne l'empêche pas.
  Essayée en machine virtuelle seulement.
- Certificat d'administrateur sur carte à puce ou clé de sécurité : possible depuis la 2.11.0, page Comptes, mais aucune vraie carte ni clé
  essayée. FIDO2 : pas encore.
- Disques de 2 à 4 To, DVD, Blu-ray et poste physique : pas encore essayés (`docs/performances.md`, `docs/preuves/README.md`).

## 14.4 Prévu

La feuille de route complète est dans `AVANCEMENT.md`, à la racine du dépôt.

- **2.15.0** : DHCP du serveur pour le réseau des bornes (facultatif, le DHCP du SI reste le défaut), adresses MAC
  autorisées, alerte « nouvel équipement », borne réinstallée reconnue, supervision du serveur par Checkmk.
- **2.18.0** : borne connectée, clé dans le TPM, rapports attribués et signés, badge.
- **3.0.0** : vrai matériel (TPM, démarrage sécurisé), relecture de sécurité, documentation finale, nouvelle clé de signature.
- **Hors logiciel** : homologation par l'autorité de l'organisme, produits agréés (chiffreur IP, disque, poste
  d'administration), cérémonie réelle de la racine.
