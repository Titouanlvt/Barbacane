# Décisions de la suite (journal)

Niveau visé : **Diffusion Restreinte** (DR, II 901 du 28/01/2015 ; l’IGI 1300 ne couvre que Secret et Très Secret). Il n'y a pas d'autorité d'homologation (AH) :
Claude en tient le rôle « au mieux », en appliquant les recommandations ANSSI pour un SI DR. Claude ne
peut **ni homologuer ni fournir de produit agréé** : ce qui l'exige est listé à part dans
`dossier-homologation.md` (§6 et §7). Une décision ne change que par une nouvelle entrée datée.

| N° | Date | Sujet | Décision | Raison | Alternative écartée |
|---|---|---|---|---|---|
| D1 | 19/11/2026 | Statut du serveur | Le serveur est **traité comme un SI DR** : disque chiffré, poste d'administration dédié, authentification à deux facteurs, journalisation et audit renforcés, **aucune interconnexion avec un réseau de niveau inférieur**. | Rapports, journaux et (option) quarantaine peuvent révéler des informations DR ; la borne traite des supports DR. | Serveur « non DR » sans aucune donnée sensible : impose de ne jamais activer la quarantaine et rend fragile toute évolution. |
| D2 | 19/11/2026 | Noms de fichiers | **Jamais transmis en clair** : sha256, extension et taille seulement ; nom complet consultable sur la borne. | Minimisation : un nom de fichier peut être lui-même une information DR. | Noms en clair (confort d'enquête) : expose du DR dans tous les rapports. |
| D3 | 19/11/2026 | Quarantaine | **Implémentée (étape 11), désactivée par défaut.** Fichiers chiffrés sur la borne pour une clé dont la partie privée n'est pas sur le serveur ; accès conforme DR (rôle analyste, double validation, journalisation). *(Verrou retiré le 21/11/2026, voir plus bas.)* À l'origine : activation refusée par le code tant que `dossier-homologation.md` n'indique pas les mesures DR du serveur comme en place (champ machine `mesures_dr_serveur: en place`, §8). | Fonction utile à l'investigation mais la plus risquée ; le verrou évite une activation « par commodité ». | Pas de quarantaine du tout (perte d'investigation) ; quarantaine active par défaut (DR sur le serveur dès l'installation). |
| D4 | 19/11/2026 | Port d'écoute de la passerelle | **Port aléatoire** tiré à l'installation (20000–60000, hors ports connus), inscrit dans le jeton d'enrôlement. | Choix de l'utilisateur ; discrétion. La sécurité repose sur mTLS + CRL + pare-feu. | Port fixe documenté (filtrage et homologation plus simples) : reste possible par réglage. |
| D5 | 19/11/2026 | Liaison entre sites | **Routée (niveau 3) et chiffrée.** Lab : **WireGuard** entre routeurs virtuels. **Production : chiffreur IP agréé DR** (produit à acquérir, §7 du dossier). | Un VPN logiciel non agréé ne suffit pas pour du DR hors d'une zone protégée. | Niveau 2 étendu (VXLAN) : domaine de diffusion partagé ; VPN logiciel en production : non agréé. |
| D6 | 19/11/2026 | Cryptographie | Conforme au **RGS** et au **guide des mécanismes cryptographiques** de l'ANSSI : ECDSA **P-384**/SHA-384 (CA), **P-256**/SHA-256 (bornes, serveur), TLS 1.3 seul (`TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, groupes `secp384r1`, `secp256r1`), AES-256-GCM pour les données au repos, Argon2id pour les PIN, Ed25519 (minisign) pour les `.bcu` (déjà en v1). | Mécanismes recommandés, disponibles dans rustls, le TPM 2.0 et Debian. | RSA 2048 (taille limite), TLS 1.2 (suites à risque), SHA-1. |
| D7 | 19/11/2026 | Racine PKI | **Hors ligne.** Lab : générée sur une VM `barbacane-9xx` **sans carte réseau**, clé de TEST marquée « TEST — NE PAS UTILISER EN PRODUCTION ». Production : cérémonie documentée (`politique-certification.md` §8). | La racine ne doit jamais toucher un système en réseau ; la clé de test ne doit pas pouvoir être confondue. | Racine sur le serveur (une compromission du serveur emporterait toute la PKI). |
| D8 | 19/11/2026 | Révocation | **CRL** par CA intermédiaire, validité 7 jours, republiée chaque jour ; la passerelle refuse si la CRL est expirée. | Rien n'est joignable hors du LAN ; fail-closed. | OCSP (service supplémentaire exposé, inutile à 100 bornes). |
| D9 | 19/11/2026 | TPM | **Exigé** sur bornes en ligne et serveur. Lab : `swtpm` (TPM logiciel de Proxmox), marqué comme tel dans les preuves. | Clés non exportables, disque scellé. | Clés dans des fichiers (exportables en cas de vol). |
| D10 | 19/11/2026 | Interface web | Pages générées par le serveur Rust, **sans JavaScript** sauf exception justifiée ; charte v2. Joignable uniquement sur l'interface d'administration. | Surface minimale, pas de dépendance navigateur. | Application JavaScript monopage (surface, dépendances). |
| D11 | 19/11/2026 | Conteneurs | **Podman sans root**, images construites hors ligne, chargées depuis l'ISO, racine en lecture seule. | Pas de démon root, pas d'Internet. | Docker (démon root) ; paquets installés directement (pas d'isolation). |
| D12 | 19/11/2026 | Profils de l'ISO borne | `build-iso.sh` sans option = **hors-ligne**, identique à la v1 ; l'agent n'existe que dans `--profil en-ligne` ; `tests/iso/hors-ligne.sh` refuse toute trace réseau. | La v1 reste le produit de référence (conception §10). | Une seule ISO avec l'agent désactivé (code réseau présent sur une borne hors ligne). |
| D13 | 19/11/2026 | Mode utilisateur par défaut | **Aucun** (comme la v1) ; Identification ou Authentification choisies par site. Aucun est **interdit si la quarantaine est activée**. | Comportement d'une borne neuve inchangé ; traçabilité nominative seulement où elle est justifiée (AIPD). | Authentification obligatoire partout (surcoût, données personnelles inutiles). |
| D14 | 19/11/2026 | GPU du lab | Pas de passthrough de la RTX 4000 (seule carte d'affichage de l'hôte) ; rendus 3D en CPU. | Règle de l'exception accordée (`docs/lab/gpu-passthrough.md`). | Passthrough malgré tout (hôte sans console locale). |

**Écart à D4 (20/11/2026, `serveur-iso-bornes.md`), à faire valider par l'utilisateur et l'AH** : quand
le serveur embarque les ISO des bornes, l'ISO générique en ligne porte déjà l'adresse et les ports de
la passerelle (pare-feu et `agent.toml` de la borne). Le port est donc **tiré une fois, à la
construction** (`build-iso-serveur.sh --port N`, valeur aléatoire choisie par le constructeur), et
non à l'installation. Discrétion conservée (port non standard, propre au site) ; sécurité inchangée
(mTLS + CRL + pare-feu).

## 21/11/2026 — décisions de l'utilisateur

- **D4 (écart validé)** : le port de la passerelle est fixé à la construction de l'ISO serveur (`--port` obligatoire avec les ISO de bornes embarquées), plus tiré à l'installation.
- **Annuaire LDAPS** : TLS 1.3 par défaut ; TLS 1.2 accepté **en option**, désactivée par défaut, suites ECDHE-AES-GCM seulement, activation auditée.
- **Dossier d'homologation** : pas installé par l'ISO serveur (la quarantaine reste donc inactivable sur un serveur installé tant que ce choix n'est pas revu ; levé par la décision suivante).
- **Quarantaine** : « La quarantaine est une option que l'administrateur choisit d'activer ou non. » Le verrou `mesures_dr_serveur` est retiré du logiciel (la ligne reste dans le dossier d'homologation, à titre d'information) ; gardés : désactivée par défaut, activation et export par double validation, désactivation par un seul, audit, AES-256-GCM, 30 jours. Avertissement DR affiché avant l'activation et journalisé avec elle (`docs/suite/quarantaine.md`).
- **Blanchiment et politique USB** : le blanchiment reste autorisé sur toute clé, même non enrôlée et même avec une politique de site (il n'écrit aucune donnée sortante) ; seule la sortie de fichiers (copie, gravure) exige une clé enrôlée pour la sortie.
- **Publication** : « Les points PRÉVU seront la v2.1.0. » La **v2.0.0** sort avec ce qui est FAIT ; tous les points PRÉVU (`docs/suite/README.md`, colonne PRÉVU) sont reportés en **v2.1.0**.

## Décisions du 22/11/2026 (suite à l'étude E1, `etude-conformite-e1.md`)
- **Niveaux visés : les trois**, par profil de déploiement :
  - **SI non sensible** : hygiène ANSSI + RGPD/CNIL ;
  - **Diffusion Restreinte (II 901)** : Borne autonome et suite en ligne, sous homologation de l'autorité de l'organisme ;
  - **Classifié (IGI 1300)** : **Borne autonome hors ligne seule**, intégrée à un SI classifié déjà homologué, sur décision de son autorité ; la suite en ligne n'est pas prévue pour ce niveau. Barbacane ne revendique aucune conformité IGI 1300 par lui-même.
  Chaque fonction de la feuille de route indique les profils où elle est permise (ex. Dépôt vers le SI, Contrôle postes : à soumettre à l'analyse d'interconnexion II 901).
- **Conservation des rapports et journaux : configurable par l'administrateur** dans la Console (valeur par défaut 1 an, plafond imposé, changement audité et par double validation), avec purge effective des rapports de passage, rotation du journal d'audit par segments scellés et purge des sauvegardes (version 2.3). L'AIPD est mise à jour en conséquence.
- **CSPN : non** (pas de certification visée pour l'instant).
- **E1-bis (grilles ANSSI ligne à ligne, registre, plan MCS) : non** ; les écarts bloquants de l'étude restent traités dans les versions 2.2 à 2.4.

## 22/11/2026 — v2.2.0 (comptes de la Console, double validation, D13), choix de Claude à valider

Pris sans l'utilisateur, selon la consigne « sécurité d'abord » ; détail :
`comptes-administrateurs.md`. À confirmer ou corriger par une nouvelle entrée datée.

- **Rôles** : administrateur, **opérateur** (exploitation du parc, ni comptes ni quarantaine ni
  journal), auditeur (lecture seule avec journal, comptes et utilisateurs), **lecture seule**
  (supervision seulement, aucune donnée personnelle). Matrice : `comptes-administrateurs.md` §2.
- **Double validation généralisée** (§3.10) : création, suppression, élévation et réactivation de
  compte, émission et révocation de certificat d'administrateur, révocation de toutes les bornes
  d'un site, activation et export de la quarantaine. Désactivation et rétrogradation d'un compte,
  réinitialisation d'un mot de passe, **désactivation de la quarantaine** : un seul administrateur
  (sens sûr, journalisé), jamais contre le dernier administrateur.
- **Amorçage** : tant qu'il n'existe qu'un administrateur utilisable et qu'aucun second n'a jamais
  existé, il crée **seul** le second administrateur (journalisé) ; c'est la seule exception (sinon
  aucun second administrateur ne pourrait jamais exister). Ensuite, seul `barbacane-web reamorcer`
  sur la console locale du serveur la rouvre.
- **Séparation des remises** : à la création, le `.p12` va au validateur et le mot de passe
  provisoire au demandeur ; qui détient l'un des deux secrets d'un compte ne peut pas obtenir
  l'autre (réinitialisation, nouveau certificat).
- **CA « administrateurs » sur le serveur** (clé en fichier 0400, comme la CA bornes ; TPM en 2.4)
  pour que la Console émette les `.p12` et republie la CRL des administrateurs ; facultative
  (absente : pas d'émission dans la Console) ; refusée si lisible par d'autres comptes (0400).
- **D13 raccordée** : `quarantaine_active()` lit l'état réel ; refus dans les deux sens et jeton
  d'enrôlement refusé pour un site en mode Aucun tant que la quarantaine est active.

## 22/11/2026 — décisions de l'utilisateur sur les choix v2.2.0

- **Désactivation de la quarantaine : un seul administrateur** (décision du 21/11 maintenue) ;
  activation et export restent en double validation ; la désactivation est journalisée
  (`desactivation`) et ne viole jamais D13 (seule l'activation est contrôlée). Le passage en
  double validation proposé dans la v2.2.0 est retiré.
- **Amorçage unique + `barbacane-web reamorcer`** : validé tel quel.
- **Séparation des remises** : validée telle quelle.

## 23/11/2026 — v2.3.0 (journal structuré, Syslog, conservation), choix de Claude à valider

Pris sans l'utilisateur, selon la consigne « sécurité d'abord » ; détail :
`journal-structure.md`, `journal-syslog.md`, `journal-conservation.md`. À confirmer ou corriger
par une nouvelle entrée datée.

- **Bornes de la conservation** : défaut 365 jours, **minimum 180 jours** (bas de la fourchette
  CNIL), **plafond 730 jours** (au-delà d'1 an, justification à consigner dans l'AIPD ; rappel
  dans la Console). Une seule durée pour passages, journal d'audit (dont journal des
  administrateurs), correspondances identifiant ↔ pseudonyme et sauvegardes ; quarantaine (30 j)
  et journald (1 an) inchangés.
- **Préavis de 7 jours** pour toute réduction et pour la valeur posée au premier démarrage
  (migration 2.2.0 : aucune purge pendant 7 jours, puis purge tracée de ce qui dépasse 365 jours) ;
  augmentation immédiate.
- **Segments quotidiens** (UTC) du journal d'audit, **ancre signée** (`segment_ouvert`) en tête de
  chaque segment ; purge des plus anciens seulement, jamais sur une chaîne altérée ; schéma chaîné
  passé en **version 2** (retour arrière vers la 2.2.0 non pris en charge : signalé, pas silencieux).
- **Tâche de conservation en root** (seul compte qui lit la clé d'audit), bac à sable systemd
  (écriture limitée au registre, sans réseau) plutôt qu'un compte dédié avec la clé en
  « credential ».
- **File d'attente Syslog = le journal lui-même** + curseur (aucune copie des données) ; seuil de
  **débordement à 100 000 événements** = alerte, sans troncature (la conservation borne la file) ;
  événement purgé avant remise signalé `perte`.
- **Remise confirmée** par fermeture ordonnée (le collecteur doit fermer après notre FIN, comme
  rsyslog et syslog-ng) ; renvoi marqué `reprise="1"` avec le même `id` ; UDP sans confirmation.
- **Nouvelle cible Syslog** : reçoit tout le journal encore conservé.
- **Désactivation de l'export par double validation** aussi (elle réduit la sécurité).
- **Cible limitée au réseau d'administration**, adresse IPv4 sans DNS, sortie autorisée au seul
  compte barbacane-svc (nftables `meta skuid`) ; les conteneurs, sous le même compte, peuvent la
  joindre (limite).
- **Clé client mTLS tirée par le serveur** (demande de certificat affichée), jamais importée.
- **SD-ID `barbacane@32473`** (numéro réservé à la documentation, RFC 5612) en attendant un numéro
  d'entreprise privé ; facilité 13 (« log audit ») ; gravités du `journal-structure.md` §3.
- **Consultations journalisées** avec la cible (rapport de passage consulté, pseudonyme de la fiche),
  export du journal structuré ouvert aux auditeurs (journalisé).

## 01/12/2026 — décisions de l'utilisateur (validation 2.3.0, cadrage 2.4.0)

- **Choix v2.3.0 validés** : conservation 180–730 j (défaut 365), préavis de 7 j, segments d'audit quotidiens, alerte à 100 000 événements Syslog en attente, collecteur limité au réseau d'administration.
- **TPM cible (2.4)** : TPM 2.0 générique (discret ou firmware), rien de propre à un constructeur ; labo sur swtpm, vérification sur un TPM matériel quand un serveur réel sera disponible.
- **Racine de la PKI de production** : poste hors ligne (live Debian, sans réseau), cérémonie scriptée, clé racine chiffrée sur 2 clés USB rangées au coffre, procès-verbal. Pas de jeton matériel ni de HSM pour l'instant.
- **Facteur matériel des administrateurs (FIDO2 / carte à puce)** : plus tard, version à part, après la 2.6 ; la 2.4 reste centrée sur TPM + PKI.

## 01/12/2026 — v2.4.0 (clés dans le TPM, CA hors de la passerelle, PKI de production), choix de Claude à valider

Pris sans l'utilisateur, selon la consigne « sécurité d'abord » ; détail : `cles-tpm.md`,
`politique-certification.md` v0.2. À confirmer ou corriger par une nouvelle entrée datée.

- **TPM par `tpm2-tools`** (paquet Debian, `/dev/tpmrm0`) plutôt qu'une bibliothèque liée (`tss-esapi`) :
  aucun code C dans le processus, aucune crate nouvelle, TPM générique ; une commande par signature.
- **Un service dédié `barbacane-cles`** (compte `barbacane-cles`, sans réseau) est le SEUL utilisateur
  du TPM ; quatre sockets par rôle (passerelle, console, syslog, racine), appelant identifié par le
  noyau ; la socket « console » n'est montée que dans le conteneur de la Console. Limite assumée :
  passerelle et Console partagent le compte `barbacane-svc` (comptes distincts en 2.8).
- **Aucune signature arbitraire par une CA** : profils fixés dans le service ; renouvellement d'une
  borne lié à un certificat émis, valide, non révoqué, à mi-vie ; révocations tenues par le service
  (CRL qui ne fait que grossir).
- **CA « serveur » gardée HORS LIGNE avec la racine** (elle ne signe que le certificat du serveur,
  1 an, à la cérémonie) ; CA bornes et administrateurs dans le TPM du serveur.
- **Clés nées dans le TPM**, sauf P-384 non prise en charge par le TPM : clé tirée par le service et
  **scellée** (P-384 est facultative dans le profil PC Client ; D6 l'exige pour les CA).
- **Secrets de 32 octets scellés** (poivre, pseudonymes, quarantaine) et calculs faits par le service
  (Argon2id, HMAC, AES-GCM) : le secret ne sort jamais du service ; **débit PIN limité** (rafale 20,
  puis 1 toutes les 2 s).
- **Pas de politique PCR** sur les objets du TPM (le disque est déjà scellé au PCR 7 ; une politique
  par objet ferait perdre CA et poivre à la première mise à jour du micrologiciel).
- **Perte du TPM** = nouvelle cérémonie, ré-enrôlement, PIN réinitialisés (aucun séquestre des clés,
  conformément à « clés non exportables »).
- **Migration** : clé TLS, CA, client Syslog **importées** (certificats inchangés, bornes et comptes
  acceptés) ; poivre, pseudonymes, quarantaine **scellés avec leur valeur** ; clé d'audit et de
  sauvegarde **remplacées** (transition signée au journal, schéma 3 ; anciennes clés publiques
  gardées) ; fichiers effacés (réécrits puis supprimés ; limite documentée : journal du système de
  fichiers / SSD, sous LUKS2).
- **Mode** : production par défaut ; test seulement pour une ISO de TEST, bandeau « MODE TEST » ;
  un serveur de TEST ne passe pas en production (réinstallation). **Aucune installation sans TPM**,
  même en test (essais sans TPM : moteur « fichiers » hors ISO, en mode test seulement).
- **Cérémonie** : clé racine et CA serveur chiffrées en PKCS#8 (scrypt N=2^14, r=8, p=16 ;
  AES-256) par une **phrase en deux moitiés** (une par détenteur, 12 caractères au moins chacune),
  sur deux clés USB ext4 ; base des CA (publique) sur les coffres, à resynchroniser ; procès-verbal
  à chaque commande, tentative interrompue consignée.
- **Sauvegardes, format 2** : signature d'un condensé SHA-384 du paquet par la clé du TPM (le format 1,
  CMS signé par une clé en fichier, reste lu).
- **Racine attendue facultative** si absente (serveurs migrés de la 2.3.0) : contrôle de la marque
  TEST seul, signalé au démarrage.

## 02/12/2026 — v2.5.0 (chiffrement des bornes, clé de secours, S-08), choix de Claude (validés par l'utilisateur le 08/12)

Pris sans l'utilisateur, selon la consigne « sécurité d'abord » ; détail : `chiffrement-bornes.md`.
À confirmer ou corriger par une nouvelle entrée datée.

- **Disque des bornes en ligne** : LUKS2 AES-XTS 512 bits → LVM, déverrouillé par le TPM 2.0 de la
  borne, **PCR 7 seul** (état du démarrage sécurisé ; écartés : PCR 0/2, qui changent à chaque mise
  à jour du micrologiciel, et PCR 4/8/9, qui changent à chaque mise à jour de noyau). Démarrage
  sécurisé et mot de passe du micrologiciel exigés par le manuel sur les bornes en ligne.
- **Sans TPM : installation refusée** (pas de mode dégradé : un disque en clair passerait inaperçu,
  une phrase à chaque démarrage est inexploitable en libre-service).
- **Clé de secours créée au premier enrôlement**, pas à l'installation (installation sans réseau :
  aucune clé du serveur ne peut être vérifiée ; une borne jamais enrôlée ne contient rien et se
  réinstalle) ; remplacée après chaque rescellement.
- **Chiffrée par la borne pour une clé d'échange P-256 née dans le TPM du serveur** (ECIES :
  ECDH, HKDF-SHA-256, AES-256-GCM), clé **attestée par la clé TLS du serveur** et vérifiée par un
  processus root SANS réseau contre la CA épinglée de l'ISO (l'agent, exposé au réseau, ne voit
  jamais la clé en clair et ne peut pas choisir la clé de chiffrement).
- **Remise dans la Console** : double validation (mécanisme 2.2), **rôle administrateur seul**
  pour la demande comme pour la validation, clé remise au **seul demandeur**, téléchargement
  **unique**, **1 h**, en mémoire seulement ; ouverture par la seule socket « console » du service
  des clés.
- **Rescellement au TPM** après une récupération : jamais automatique ; dans l'administration de
  la borne (PIN), avec la clé de secours ; une nouvelle clé de secours est alors créée.
- **S-08** : espace de travail recréé aussi au démarrage de l'interface et après **10 min sans
  action** sur les écrans d'après l'analyse ; borne **hors service** si l'effacement échoue ;
  **swap à clé éphémère sur toutes les bornes**, hors ligne comprises (ancien contenu effacé à la
  conversion).
- **Borne hors ligne (v1) : disque inchangé** (D12) ; seules la swap et l'espace de travail sont à
  clé éphémère. Chiffrement du disque hors ligne (avec clé de secours imprimée) laissé à décider.
- **Migration 2.4.0 → 2.5.0 : réinstallation** (pas de re-chiffrement en place, jugé trop risqué
  sans console), avec **validation en remplacement** : même identifiant, nom, site et historique,
  ancien certificat révoqué « remplacé » ; validation par un seul exploitant, comme un enrôlement.
- **Serveur 2.4.0 → 2.5.0** : `barbacane-cles initialiser … secours` (clé d'échange), sans autre
  changement.

## 07/12/2026 — v2.5.1 (reprise d'usbsas 0.3.5, dependabot), choix de Claude à valider
- **Renommage amont suivi** : crate et binaire `usbsas` (`/usr/libexec/usbsas`) au lieu de
  `usbsas-usbsas`, pour rester au plus près de l'amont ; le paquet garde le nom `usbsas-server`.
- **Version des crates du noyau = version de Barbacane** (héritage `[workspace.package]`, comme
  l'amont unifie les siennes sur 0.3.5) : paquet `usbsas-server` 0.3.4 → 2.5.1 ; `usbsas-hid` garde sa
  version propre comme en amont (0.5.0 → 0.5.1).
- **Crates corrigées copiées** (`noyau/ntfs`, `noyau/bootsector`, en plus de `noyau/fscommon`) aux
  révisions épinglées par l'amont, plutôt que des dépendances git (dépôt autonome).
- **Valeurs des nouvelles options** : `max_disk_images = 0` (ajouté par le `postinst` des bornes
  mises à jour), `max_entries` 100 000 par défaut, `write_dest = false` maintenu (D2),
  suppression des fichiers de travail au démarrage active.
- **Mémoire du service usbsas** : l'amont fixe `MemoryHigh=3G`/`MemoryMax=4G` ; la borne garde
  `MemoryMax=8G` et met `MemoryHigh=7G`.
- **S-06 « réduit » et non « corrigé »** : la limite de 3 périphériques HID et l'avertissement ne
  remplacent pas le réglage de `ports_hid` sur chaque modèle (aucune valeur sûre par défaut).
- **Exception RUSTSEC-2026-0253** (lru 0.16 tiré par cryoglyph d'iced, sans version corrigée) dans
  `.cargo/audit.toml`, à réexaminer à la prochaine version d'iced.
- Non repris : client graphique amont, TLS de l'analyseur amont, ISO live, constructions
  reproductibles de l'amont (Docker, `cargo-deb` épinglé) ; voir `docs/noyau/ecarts.md`.

## 07/12/2026 — décisions de l'utilisateur sur les choix v2.5.1

- **Validés** : renommage `usbsas-usbsas` → `usbsas` ; version des crates du noyau = version de Barbacane ; copie dans le dépôt des crates durcies `ntfs` et `bootsector` ; `max_disk_images = 0` ; mémoire du service usbsas `MemoryHigh=7G` / `MemoryMax=8G`.
- **S-06** : classé « réduit » ; `ports_hid` à régler quand un modèle de borne matériel sera choisi.
- **RUSTSEC-2026-0253** (lru, via iced) : exception gardée, **revue à chaque version** et retirée dès qu'un correctif existe.

## 08/12/2026 — décisions de l'utilisateur : choix v2.5.0 (entrée du 02/12) validés

- **Validés** : tous les choix de la v2.5.0 consignés le 02/12 (chiffrement des bornes en ligne,
  refus sans TPM, clé de secours créée au premier enrôlement et chiffrée pour une clé d'échange née
  dans le TPM du serveur, remise dans la Console, rescellement manuel, S-08, borne hors ligne au
  disque inchangé, migration 2.4.0 → 2.5.0 par réinstallation validée en remplacement, serveur
  2.4.0 → 2.5.0).

## 08/12/2026 — ménage et non-régression (branche `menage`), choix de Claude (décidés par l'utilisateur le 08/12 au soir)

- **Cargo.lock minimal** pour les PR dependabot #12 (actix-web 4.21.0) et #13 (cc 1.13.0) : `cargo
  update -p … --precise` réécrivait aussi des arêtes sans rapport (syn 3 → 2, windows-sys 0.61 →
  0.52) ; seuls les blocs des paquets mis à jour ont été gardés (`cargo metadata --locked` accepté).
  Choix de Claude à valider.
- **Clé d'installation Windows (Rufus, NTFS) refusée** : comportement de la v2.1.0 gardé (plafond de
  4 Go d'images disque analysées intégralement, `install.wim` compris) ; message de refus corrigé.
  Laisser passer une telle clé demanderait d'étendre la liste signée aux fichiers d'une clé
  (empreinte de `install.wim`) : non fait, à décider. Choix de Claude à valider.
- **Unité swap générée par systemd** (« Failed to activate swap … Swap Partition » au démarrage
  de la borne, depuis la v2.5.0) : laissée telle quelle (sans effet : la partition n'a plus de
  signature en clair) ; la masquer est un changement de la borne à faire dans une version.
  Choix de Claude à valider.
- **Captures de la borne** (`docs/captures/borne`) remplacées par celles de la campagne 950 du 08/12
  (borne 2.5.1, charte v1). Choix de Claude à valider.
## 01/12/2026 — v2.6.0 (PIN d'administration nominatifs des bornes en ligne), choix de Claude à valider

Pris sans l'utilisateur, selon la consigne « sécurité d'abord » ; détail : `pin-administrateurs.md`.
À confirmer ou corriger par une nouvelle entrée datée.

- **Rôles qui administrent une borne** : administrateur et opérateur (droit « Exploiter » de la
  matrice), compte actif avec certificat lié non expiré ; jamais auditeur ni lecture seule.
- **PIN de 6 chiffres exactement**, ni suite ni chiffre répété ; défini par son titulaire dans la
  Console avec **son mot de passe** (pas de double validation : secret personnel sans remise ; la
  double validation couvre déjà la création, l'élévation, la réactivation et le certificat du compte) ;
  retrait sans double validation (sens sûr), par le titulaire ou un administrateur.
- **Vérification sur la borne contre un cache haché** (et non en ligne par le serveur) : la borne reste
  administrable si le serveur est momentanément injoignable ; aucun PIN ne transite par le réseau ni
  par l'agent. Empreinte Argon2id 64 Mio / 3 passes avec sel par PIN et **poivre des bornes** (secret
  Argon2) **dérivé par le service des clés du poivre des PIN scellé dans le TPM** (le poivre des PIN
  des utilisateurs reste dans le service).
- **Limite acceptée** : le poivre des bornes est présent sur chaque borne en ligne (indispensable pour
  vérifier sans le serveur) ; un disque de borne lu en clair permet d'essayer les 10⁶ PIN. Mesures :
  chiffrement du disque des bornes (2.5.0), 32 entrées au plus, validité 7 jours ; **procédure : à la
  perte ou au vol d'une borne, faire changer les PIN de tous les comptes du cache**. Rotation du poivre
  des bornes : non prévue en 2.6.0 (étiquette versionnée pour une rotation future).
- **Cache** : 32 entrées au plus (les PIN définis le plus récemment), validité **7 jours** depuis la
  dernière liaison ; périmé → aucune connexion nominative (borne toujours utilisable pour l'analyse).
  Mis à jour à chaque battement accepté (révocation propagée en ≈ 1 min) ; un cache plus ancien est
  ignoré (agent et admind).
- **Transition** : sur une borne en ligne, PIN partagé accepté tant qu'aucun PIN nominatif n'a été
  reçu (actions rapportées `pin-partage`) ; au premier cache non vide, mode nominatif **définitif** et
  empreinte du PIN partagé **effacée**. Borne hors ligne (v1) : PIN partagé inchangé.
- **Verrouillage** : par administrateur 5 échecs (15 min, doublé), global 10 échecs tous identifiants
  confondus (15 min, doublé), persistants. Le message révèle qu'un identifiant est verrouillé (pour que
  l'administrateur comprenne) ; un identifiant inconnu reçoit le même message qu'un PIN faux.
- **Événements** : chaque connexion et chaque opération faite avec le jeton (y compris refusée) est
  rapportée au serveur, administrateur `inconnu` si l'identifiant saisi est absent du cache (la saisie
  n'est jamais transmise) ; file de 1000 événements, pleine → plus de connexion. Événement d'audit
  dédié `administration_borne` (schéma 4).
- **Intégrité du cache** : protégée par mTLS jusqu'à l'agent, revalidée par admind ; non signée par le
  serveur (un agent compromis pourrait déposer un faux cache, mais il faut alors la présence physique
  à la borne). Signature du cache par une clé du serveur : à étudier avec la séparation des rôles (2.8).

## 08/12/2026 (soir) — décisions de l'utilisateur

- **Syslog « au moins une fois »** (correctif v2.5.1, `fcae742`) : **validé**. Après une coupure, au
  plus un lot (500 messages) peut arriver en double, toujours marqué `reprise="1"` avec le même `id`.
- **Clé d'installation Windows (Rufus) > 4 Go d'images** : **refus gardé** (plafond de la v2.1.0),
  sauf image officielle déclarée dans la liste signée.
- **« Failed to activate swap … Swap Partition »** au démarrage des bornes en ligne : **à masquer**
  (désactiver l'unité générée par systemd pour la partition GPT de swap) dans la prochaine version.
- **Captures de la borne** remplacées par celles de la campagne du 08/12 : acquis.

## 22/12/2026 — décisions de l'utilisateur

- **Charte** : pas de charte v2 ni de séquences 3D sur la borne avant la 2.7.0 (travail rangé sur la
  branche `borne-v2`) ; seuls les 11 défauts relevés par la revue du 22/12 sont corrigés, dans la 2.6.0.
- **CI** : vérifications **locales** seulement (VM de développement du labo) ; une branche est fusionnée
  dans `main` quand la CI locale est verte, sans attendre GitHub. Pas de runner GitHub auto-hébergé :
  le dépôt est public, une pull request d'un tiers exécuterait son code dans le labo (choix de Claude à
  valider).

## 22/12/2026 — v2.7.0, mises à jour signées du serveur (choix de Claude, à valider)

- **Clé de signature du serveur distincte** de celle des bornes. Elle est à créer par l'utilisateur sur
  son poste hors ligne avant la première installation 2.7.0.
- **Retour arrière : données gardées** si l'ancienne version sait les lire ; sinon refus, sauf accord
  explicite (`--restaurer-donnees`), car une borne révoquée depuis redeviendrait acceptée.
- **Paquets Debian jamais rétrogradés** ; **une seule** version précédente gardée ; certificats déposés
  après la mise à jour laissés en place.
- **Console système seulement** (root), sans bouton dans la Console ni double validation : l'opération
  arrête la Console et exige le support sur place. Tracée au journal d'audit.
- **Plan de MCS** : délais de correction proposés dans [plan-mcs.md](plan-mcs.md).

## 23/12/2026 — feuille de route révisée (décision de l'utilisateur)

- **2.8.0** borne en charte v2 et 3D ; **2.9.0** création des ISO et installeur à boutons ; **2.10.0** premier
  démarrage du serveur guidé, sauvegardes et réglages dans la Console.
- Les versions suivantes gardent leur ordre et se décalent de trois : installation modulaire et rôles séparés
  2.8 → 2.11, utilisateurs hybride 2.9 → 2.12, liste blanche 2.10 → 2.13, quarantaine par la borne 2.11 → 2.14,
  dépôt vers le SI 2.12 → 2.15, ergonomie et statistiques 2.13 → 2.16 ; 3.0.0 inchangée. Les entrées
  antérieures de ce fichier et `point-serveur-2026-11-21.md` gardent les anciens numéros.

## 23/12/2026 — installable et configurable par une IA extérieure (décision de l'utilisateur)

- Barbacane doit pouvoir être installé et configuré par une personne **ou** par une IA extérieure (Claude, Codex, Qwen
  ou autre), sans dépendre d'un fournisseur. **Aucune IA n'est intégrée** au serveur ni à la borne.
- Chaque action d'installation et de réglage existe en écran ou en menu, et en commande sans question (options,
  résultat lisible par un programme, code de sortie clair).
- Mise en œuvre à partir de la 2.9.0, qui commence par l'inventaire des actions (choix de Claude, à valider).
  Aucun accès nouveau à la borne.

## 24/12/2026 — feuille de route révisée (décision de l'utilisateur)

Quatre modifications proposées par Claude, acceptées par l'utilisateur (« Ajouté ça a la roadmap ») :
- **Étape « première borne réelle »** après la 2.10.0, sans numéro : poste physique fourni par l'utilisateur, clé de
  signature neuve créée hors ligne par lui.
- **Deuxième antivirus et liste blanche avancés** en 2.12.0, avant les utilisateurs hybride (2.13.0) : l'ANSSI demande
  plusieurs moteurs pour qualifier une station blanche (E2, C4).
- **Journaux gardés 12 mois au moins pour le niveau DR**, en 2.10.0 (E2, C3).
- **Chiffrement du disque des bornes hors ligne**, en 2.12.0 (E2, C4).

2.11.0 (installation modulaire, rôles séparés), 2.14.0 et suivantes inchangées. Les entrées antérieures gardent les anciens numéros.

Le même jour, l'utilisateur retire le **module SOC/SIEM** prévu après la 3.0.0 (« Ne le fait pas »). L'export Syslog du
journal, déjà livré, est conservé : le serveur continue d'envoyer ses événements au collecteur de l'organisme.

Il accepte aussi deux ajouts à la **2.10.0** : la **mise à jour du serveur lancée depuis la Console**, avec double validation,
et la **préparation du paquet du serveur dans le menu de l'Atelier**. La clé de signature de production reste à l'étape
« première borne réelle ».

Toujours le 24/12/2026, l'utilisateur ajoute à la **2.10.0** :
- un mode **« administrateur seul »** : la double validation peut être désactivée. Le mot de passe est alors redemandé pour
  chaque action sensible, tout est noté au journal et la Console affiche un avertissement permanent. S'il existe plusieurs
  administrateurs, la désactivation demande elle-même l'accord d'un second ;
- des **préréglages** en un clic (Standard ; NIS 2 et ISO 27001 ; Diffusion Restreinte), avec aperçu des changements ;
- une **page comparant les réglages réels aux textes** : respecté, écart, à la charge de l'organisme. But donné par
  l'utilisateur : préparer une future homologation. La page fournira donc un état daté à joindre au
  [dossier](dossier-homologation.md). Elle dit « réglages alignés sur », jamais « conforme » : l'homologation porte sur
  l'organisme et son système.

Il retient aussi l'**IGI 1300 comme objectif futur**, pour la **borne autonome hors ligne seule** : étude E3 après la 2.12.0,
avec la liste de ce qui manque. Il n'y a pas de préréglage IGI 1300. D'ici là, aucun choix ne doit rendre la borne autonome
dépendante d'un serveur ou d'un réseau.

## 24/12/2026 — v2.11.0 (modules et rôles séparés), choix de Claude à valider

- **Une machine, comptes séparés**, plutôt qu'une seconde machine pour l'autorité de certification : retenu par Claude, qui coordonne le
  projet, et non par l'utilisateur. Le passage à une seconde machine reste possible ([roles-separes.md](roles-separes.md)).
- **Trois modules** : quarantaine, export Syslog, ISO des bornes. Tous présents par défaut ([modules.md](modules.md)).
- **Clé sur support** : le mot de passe provisoire va au validateur, pas au demandeur ([comptes](comptes-administrateurs.md) §4.1).
- **Verrouillage** : 5 échecs, 15 minutes, réouverture automatique ; pas de verrouillage définitif, le compte étant souvent unique.
- **Intégrité** : AIDE, contrôle quotidien, référence gardée sur le serveur et tracée au journal ([durcissement.md](durcissement.md)).

## 25/12/2026 — v2.12.0 (traçabilité de la borne autonome)

L'utilisateur demande de viser l'IGI 1300 au plus près, par les profils. Il remplace ainsi « il n'y a pas de préréglage IGI 1300 » du 24/12.
Choix de Claude, à valider :
- **Le profil s'appelle « Préparation IGI 1300 »** et vit sur la borne autonome, pas sur le serveur. Il rappelle à l'écran qu'il n'autorise
  pas à traiter des informations classifiées ([profils-borne.md](profils-borne.md)).
- **Rien d'ancien n'est supprimé avant un export confirmé**, plutôt qu'une suppression à date fixe. Contrepartie : sans export, la durée
  choisie est dépassée ; à signaler dans l'[AIPD](aipd.md).
- **Heure** : réglable sur la borne autonome seulement. Sur une borne connectée, reculer l'heure prolongerait la validité des PIN gardés.
- **Mises à jour Debian depuis l'ISO**, toujours cumulées, avec un format que les bornes plus anciennes refusent.

## 25/12/2026 — disque des bornes hors ligne (2.12.0, choix de Claude, à valider)

- Chiffré automatiquement si le poste a un TPM 2.0 et démarre en UEFI ; sinon installé en clair, et affiché comme tel.
  Écartés : refuser les postes sans TPM, demander une phrase à chaque démarrage, une option de construction de l'ISO.
- Clé de secours créée par l'administrateur après l'installation, affichée une seule fois, notée sur papier et gardée
  au coffre. Écartés : l'afficher à la fin de l'installation (personne n'est devant l'écran), l'écrire sur une clé USB.
- Présenté comme une défense en profondeur, jamais comme la protection d'une information classifiée
  ([chiffrement-bornes.md](chiffrement-bornes.md) §6).

## 25/12/2026 — antivirus et fichiers autorisés (2.12.0, décisions de l'utilisateur)

- **Liste des fichiers autorisés signée sur le poste de préparation** (« Garde ce choix »), et non gérée sur le serveur comme prévu le
  21/11 : un serveur piraté ne peut pas faire accepter un virus aux bornes.
- **Aucun antivirus payant** (« Si rien en gratuit, on peut pas ») : ClamAV est le seul antivirus fourni (le moteur YARA est présent, sans règle). Le raccord d'un
  deuxième antivirus reste, facultatif. Le point « plusieurs moteurs » du profil ANSSI PG-076 n'est donc pas couvert d'origine.
- **Règles YARA Forge « Core », gratuites et filtrées, après la 2.12.0** (choix laissé à Claude, « Comme tu veux ») : téléchargées par le poste de
  préparation, facultatives, ni dans le dépôt ni dans l'ISO ([moteurs-et-liste-blanche.md](moteurs-et-liste-blanche.md) §4).

## 25/12/2026 — borne réservée à l'entrée (après la 2.12.0, choix à présenter à l'utilisateur)

- **À l'entrée, seulement des clés enrôlées**, dans le sens de sa demande (« être le plus conforme possible » à l'IGI 1300). Écarté : accepter
  toute clé sur le port d'entrée, plus simple pour un visiteur. Facile à changer.
- Aucun disque optique dans ce mode ; une clé n'a qu'un rôle ; aucun transfert tant qu'un port ou une clé manque ; une borne déjà dans le
  profil « Préparation IGI 1300 » n'est pas changée par la mise à jour ([entree-seule.md](entree-seule.md)).

## 25/12/2026 — comptes administrateurs de la borne autonome (après la 2.12.0, choix à présenter à l'utilisateur)

- Le premier compte remplace le PIN partagé sans retour possible ; sinon, le PIN connu de tous resterait une porte anonyme.
- PIN provisoire à changer à la première connexion ; tous les comptes ont les mêmes droits.
- Seul compte et PIN oublié : réinstallation. Écarté : un code de secours, qui serait un accès de plus à garder.
- Profil « Préparation IGI 1300 » : l'administration attend la création d'un compte, les transferts continuent
  ([comptes-borne-autonome.md](comptes-borne-autonome.md)).

## 25/12/2026 — export signé de la borne (après la 2.12.0, choix à présenter à l'utilisateur)

- Toujours actif, sur toutes les bornes : aucun réglage à oublier. Une clé par borne, créée par elle, jamais exportée.
- Format minisign, déjà utilisé pour les mises à jour, et `sha256sum` : vérifiable sans Barbacane.
- La confiance vient de l'empreinte notée à la mise en service, pas d'une autorité : la borne autonome n'a pas de PKI
  ([export-signe.md](export-signe.md)).

## 25/12/2026 — numéro 2.13.0 donné à la borne autonome (choix de Claude)

- La suite « entrée seule », comptes, export signé et les règles YARA Forge forment la **2.13.0**. Les versions prévues gardent leur ordre et
  se décalent d'un cran : utilisateurs hybride 2.13 → 2.14, quarantaine par la borne 2.14 → 2.15, dépôt vers le SI 2.15 → 2.16, ergonomie
  et statistiques 2.16 → 2.17 ; 3.0.0 inchangée. Les études E1 à E3 et les entrées antérieures gardent les anciens numéros.

## 26/12/2026 — feuille de route révisée (acceptée par l'utilisateur)

- 2.15.0 DHCP du serveur, adresses MAC, alerte, borne réinstallée, Checkmk ; 2.16.0 installation par le réseau (UEFI HTTPS Boot) et choix de
  l'amorçage ; 2.17.0 utilisateur identifié hors ligne ; 3.0.0 vrai matériel, relecture de sécurité, nouvelle clé de signature.
- Quarantaine par la borne, dépôt vers le SI, ergonomie et statistiques, contrôle des postes : sans version pour l'instant. Les entrées
  antérieures et les études E1 à E3 gardent les anciens numéros.
- IPv4 seulement. Le DHCP du SI reste le défaut ; PXE classique non livré.

## 26/12/2026 — reconnaître une borne réinstallée (demande de l'utilisateur, v2.15.0)

- Le serveur **propose**, l'administrateur valide ; l'empreinte reste à comparer.
- Preuve : une signature du TPM, déjà exigé sur les bornes connectées. Écarté : numéro de série ou adresse MAC, falsifiables.
- Un choix contraire à la preuve est refusé sans confirmation, dans la Console comme en commande (choix de Claude)
  ([reconnaissance-machine.md](reconnaissance-machine.md)).

## 26/12/2026 — réseau des bornes (v2.15.0)

Décidé par l'utilisateur : le serveur peut donner les adresses des bornes, ou les laisser au SI ; IPv4 seulement ; liste blanche d'adresses MAC, saisies à
l'avance ou autorisées depuis une alerte ; tout dans l'interface et par commande. Installation par le réseau dans une version suivante, l'administrateur
choisissant le type d'amorçage.

Choix de Claude, faciles à changer :

- **mode SI par défaut** ; mode et plage en double validation, équipement autorisé ou retiré par un seul administrateur ;
- **systemd-networkd** comme service DHCP : aucun paquet ajouté ; tri des adresses MAC dans le pare-feu ;
- **pas de DNS** : les bornes n'en ont pas besoin ;
- **pas de PXE classique** : même avec Secure Boot, un faux serveur peut fournir son propre installateur, car seuls le chargeur et le noyau sont vérifiés ;
- écart affiché en Diffusion Restreinte quand le serveur donne les adresses.

## 26/12/2026 — installation par le réseau, HTTPS Boot (v2.16.0)

Décidé par l'utilisateur, une fois le risque expliqué : livrée quand même, **option décochée**, risque affiché. Un serveur piraté, ou sa clé copiée, peut
installer une fausse borne, et Secure Boot ne l'empêche pas ([installation-reseau.md](installation-reseau.md)).

Choix de Claude, faciles à changer :

- fenêtre de 8 heures et 20 postes au plus ; permettre et ouvrir en double validation, fermer et désactiver par un seul administrateur ;
- **stunnel** (OpenSSL), à part, pour TLS 1.2 et RSA : la passerelle reste en TLS 1.3 et n'a aucun code de plus ;
- clé **scellée par le TPM** mais utilisée en mémoire pendant une fenêtre ; née et utilisée dans le TPM, elle demanderait un module OpenSSL de plus ;
- mot **EFFACER** tapé devant le poste, à la place d'un code affiché par la Console : l'installateur, sans réseau, ne pourrait pas le vérifier ;
- ISO générique seulement : les ISO personnalisées portent un jeton, donc un secret.

## 26/12/2026 — supervision par Checkmk (demande de l'utilisateur, v2.15.0)

- Lecture seule, facultative, fermée par défaut : Checkmk lit une page de la Console avec son propre certificat, depuis une seule adresse.
- Écartés : agent officiel (root, un port de plus) et SNMP. Raisons et protections : [checkmk.md](checkmk.md).
- « Barbacane Enrôlements » porte aussi l'alerte « nouvel équipement » du réseau des bornes, sans adresse MAC.

## 27/12/2026 — feuille de route révisée et lecteurs de badge (acceptées par l'utilisateur)

- Ordre : 2.17.0 utilisateur identifié et badge sur la borne autonome ; 2.18.0 borne connectée (clé dans le TPM, rapports attribués et signés, badge) ;
  2.19.0 essais en retard, sans fonction nouvelle ; première borne réelle ; 3.0.0. Ensuite : ergonomie et statistiques, quarantaine par la borne,
  dépôt vers le SI, contrôle des postes.
- Lecteurs prévus : ACR122U et ACR1252U, sans essai physique possible aujourd'hui. Badge **et** PIN.
- Clé de signature de production créée à l'étape « première borne réelle », et non à la 3.0.0 : l'ISO installée la contient.

Choix de Claude, faciles à changer : pilote de Debian plutôt qu'un pilote maison ; option décochée et signalée tant qu'aucun vrai lecteur n'a été
essayé ; identifiant tapé toujours possible ([lecteurs-badge.md](lecteurs-badge.md)).

## 27/12/2026 — utilisateurs de la borne autonome (v2.17.0)

Choix de Claude, faciles à changer :

- identification valable **un passage**, oubliée après 10 minutes sans action ; option cochée, un transfert qui ne peut pas être inscrit est refusé ;
- **verrous séparés** de ceux des administrateurs ; PIN oublié : l'utilisateur est retiré puis recréé, comme un administrateur ;
- le profil « Préparation IGI 1300 » active l'option **quand on le choisit** ; une borne déjà dans ce profil n'est pas bloquée par la mise à jour ;
- nom absent de la clé de sortie : il ne sort de la borne que par l'export signé ;
- badge associé après **deux poses**, pour écarter les numéros changeants ;
- polkit, exigé par `pcscd`, réduit à une seule permission.

28/12/2026 : la première 2.17.0 était refusée par les bornes 2.16.0, car `barbacane` exigeait `pcscd`. La lecture des badges passe dans un paquet à part.
Règle : **`barbacane` et `usbsas-*` n'exigent jamais un paquet Debian absent des bornes installées** ; c'est la version déjà installée qui lance apt.
Contrôle : `tests/maj/depuis-2.16.sh`, et refus par l'outil de préparation.
