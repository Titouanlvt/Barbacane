# Comptes de la Console, double validation, D13 (v2.2.0, 22/11/2026)

Étude E1 (`etude-conformite-e1.md` §2.2, écarts bloquants n° 4) : comptes nominatifs gérés dans la
Console, séparation des rôles, double validation généralisée (conception §3.10). Code :
`serveur/web/src/{comptes,validations,admin_comptes,pages_comptes,pkcs12}.rs`,
`serveur/passerelle/src/{quarantaine,utilisateurs,admin,ca}.rs`. Preuves : §8.

## 1. Comptes

| Donnée | Contenu | Remarque |
|---|---|---|
| Identifiant | `[a-z0-9._-]`, 1 à 32 | nominatif, jamais partagé |
| Numéro | entier unique, jamais réutilisé | distingue un compte recréé sous le même identifiant |
| Rôle | §2 | |
| Actif | oui / non | désactivé : aucune connexion, sessions fermées |
| Certificat | SHA-256 du certificat client, numéro de série, échéance | un seul certificat par compte (mTLS obligatoire avant toute page) |
| Mot de passe | hachage **Argon2id** (19 Mio, 2 passes) | jamais conservé ni journalisé en clair |
| Changement imposé | oui après création ou réinitialisation | seule la page « Mot de passe » (et la déconnexion) est alors servie |
| Créé le, créé par, dernier accès, mot de passe changé le | dates et acteur | liste « dernier accès » de la Console |

Base : `<registre>/administrateurs/comptes.json` (0600, refusée si plus ouverte, verrou exclusif,
écriture atomique, contrôle de cohérence à chaque lecture : identifiants, numéros et certificats
uniques, hachages `$argon2id$`). Chaque requête relit la base : un compte désactivé, supprimé,
dont le rôle ou le certificat change perd sa session immédiatement.

**Politique de mot de passe** (ANSSI, authentification multifacteur et mots de passe) : 12 à 128
caractères ; trois types parmi minuscules, majuscules, chiffres et autres, **ou** une phrase de
passe d'au moins 20 caractères ; au moins 6 caractères distincts ; sans l'identifiant ; différent
de l'actuel. Mot de passe provisoire : 4 groupes de 5 caractères sans ambiguïté (≈ 113 bits),
affiché une fois. Anti force brute inchangé (5 échecs : 15 min, doublé, par compte et par
certificat), aussi sur la page de changement de mot de passe.

## 2. Rôles et matrice des droits

Contrôle par `droit_route` (méthode + chemin) **avant la lecture du corps** ; une route POST
inconnue exige le droit le plus fort (refus par défaut). Les liens de navigation interdits ne
sont pas affichés.

| Droit (routes) | Administrateur | Opérateur | Auditeur | Lecture seule |
|---|:-:|:-:|:-:|:-:|
| Consulter : Parc, Enrôlement, Mises à jour, Sites et modes, Clés Barbacane | ✔ | ✔ | ✔ | ✔ |
| Données personnelles : Utilisateurs, Passages | ✔ | ✔ | ✔ (identifiants en clair) | — |
| Journal d'audit et sa vérification | ✔ | — | ✔ | — |
| Comptes et demandes de double validation (lecture) | ✔ | — | ✔ | — |
| Exploiter : jetons, validation/refus d'enrôlement, révocation d'UNE borne (nom retapé), plancher, dépôt et diffusion des mises à jour, ISO des bornes, PIN, déverrouillage, annuaire, modes de site, clés USB | ✔ | ✔ | — | — |
| Administrer : comptes, double validation, Quarantaine, révocation de toutes les bornes d'un site | ✔ | — | — | — |
| Son propre mot de passe, déconnexion | ✔ | ✔ | ✔ | ✔ |
| Son **PIN de borne** (v2.6.0, `pin-administrateurs.md`) : administrer les bornes en ligne à son nom | ✔ | ✔ | — | — |
| Retirer le PIN de borne d'un autre compte (v2.6.0) | ✔ | — | — | — |

Comptes de la v2.1.0 : `administrateur` et `auditeur` gardent leurs droits (l'auditeur garde la
lecture du journal et des utilisateurs). Nouveaux rôles : `operateur`, `lecture`.

## 3. Actions sur les comptes

| Action | Qui | Double validation | Garde-fous |
|---|---|:-:|---|
| Créer un compte (tout rôle) | administrateur | **oui** — sauf le **second administrateur** à l'amorçage (§3.1) | identifiant libre ; **séparation des remises** (§3.2) : `.p12` au validateur, mot de passe provisoire au demandeur |
| Supprimer | administrateur | **oui** | jamais le dernier administrateur utilisable ; certificat révoqué (CRL) |
| Passer administrateur (élévation) | administrateur | **oui** | |
| Réactiver | administrateur | **oui** | |
| Nouveau certificat (.p12) | administrateur | **oui** | ancien certificat révoqué (motif « remplacé ») |
| Révoquer le certificat | administrateur | **oui** | jamais celui du dernier administrateur ; compte délié |
| Désactiver | administrateur | non (sens sûr) | jamais le dernier administrateur, ni soi-même sans un second |
| Rétrograder (rôle autre qu'administrateur) | administrateur | non (sens sûr) | idem |
| Réinitialiser le mot de passe d'un autre | administrateur | non | provisoire affiché une fois, changement imposé ; pas sur son propre compte ; refusé à qui a reçu le certificat en cours de ce compte (§3.2) |
| Changer son mot de passe | tout compte | non | ancien mot de passe exigé, politique |
| Définir ou changer son PIN de borne (v2.6.0) | administrateur, opérateur | non (secret personnel, sans remise) | mot de passe de la Console exigé, 6 chiffres, ni suite ni répétition, différent de l'actuel ; jamais affiché ni journalisé |
| Retirer un PIN de borne (v2.6.0) | le titulaire ; un administrateur pour un autre compte | non (sens sûr) | propagé aux bornes au battement suivant |

« Administrateur utilisable » : actif, rôle administrateur, certificat lié.

### 3.1 Amorçage

Tant qu'il n'existe qu'**un** administrateur utilisable et qu'**aucun second administrateur n'a
jamais existé** (`second_administrateur_cree`, posé dès qu'un administrateur est créé ou élevé, ou
à la migration de deux administrateurs v2.1.0), il crée **seul** le second administrateur
(journalisé `creation-sans-double-validation:<id>:seul-administrateur`) et reçoit ses deux
secrets. L'amorçage ne se rouvre jamais par la Console : sinon un administrateur pourrait
rétrograder ou désactiver l'autre (actions seules) puis créer seul un complice. Pour remplacer un
administrateur qui part, créer le remplaçant **avant** de supprimer le partant. Seul recours si un
seul administrateur reste : `sudo barbacane executer compte.seul` sur la **console locale** du serveur (`barbacane-web reamorcer` avant la 2.10.0 ;
compte d'administration système), refusé s'il reste plusieurs administrateurs, journalisé
`reamorcage-local` (acteur `admin:<compte système>`).

### 3.2 Séparation des remises

Un compte s'ouvre avec deux secrets : la clé privée (`.p12`) et le mot de passe. Personne d'autre
que le titulaire ne doit détenir les deux.

- Création validée : le `.p12` (et son mot de passe) va au **validateur** ; le mot de passe
  provisoire au **demandeur**, qui le récupère une fois (1 h, mémoire seulement) dans « Remises en
  attente » de la page Comptes. Demandeur et validateur étant distincts, aucun des deux ne peut
  se connecter seul au nouveau compte.
- Chaque compte retient qui a reçu son certificat en cours (`certificat_remis_a`) et qui connaît
  son mot de passe provisoire en cours (`mot_de_passe_remis_a`, effacé quand le titulaire choisit le
  sien) : la réinitialisation du mot de passe est refusée au premier, la remise d'un nouveau
  certificat (validation de « Nouveau certificat ») est refusée au second.

- **Clé née sur le support du titulaire** (§4.1) : le demandeur a fourni la demande de certificat et pourrait détenir la clé. Le mot de
  passe provisoire va donc au **validateur**, et le demandeur compte comme celui qui « a le certificat ».

### 3.3 Mode administrateur seul (v2.10.0)

Page **Serveur**. Pour un organisme qui n'a qu'un administrateur : la double validation est remplacée par le **mot de passe redemandé** à
chaque action sensible.

- **Désactiver** la double validation : aussitôt si aucun second administrateur n'a jamais existé ; sinon il faut l'accord d'un second.
  Un administrateur ne peut donc pas écarter les autres pour décider seul.
- **Confirmer seul** : la demande est créée comme d'habitude, puis son auteur la valide avec son mot de passe. Un mot de passe faux
  compte dans le verrouillage du compte. Le Journal note `validation-seul` à côté de l'action.
- **Bandeau permanent** sur toutes les pages, et point en écart dans la comparaison avec les textes.
- **Rétablir** la double validation : immédiat, par n'importe quel administrateur.
- En 2.10.0, la séparation des remises (§3.2) ne s'applique pas à une demande confirmée seul : l'administrateur reçoit les deux secrets.

La marque est le fichier `administrateurs/administrateur-seul` du registre, écrit par la Console. Ce mode est un choix à justifier dans un
dossier d'homologation (ANSSI, administration sécurisée ; ISO 27001 5.3).

## 4. Certificats et `.p12`

- **CA « administrateurs » sur le serveur** (décision du 22/11, §9) : clé P-384 **dans le TPM**
  depuis la v2.4.0, utilisée par le service `barbacane-cles` à la demande de la Console (socket
  « console », `cles-tpm.md`) ; en 2.2–2.3 : fichier 0400. Absente du service : la Console n'émet rien
  (création et nouveau certificat refusés avec un message), le reste fonctionne.
- Émission : clé **P-256 tirée par le serveur**, certificat 1 an (`clientAuth`, CN
  `administrateur <identifiant>`), puis `.p12` construit en mémoire : clé PKCS#8 chiffrée en
  **PBES2** (PBKDF2-HMAC-SHA256, 210 000 itérations, AES-256-CBC), certificats (compte + CA), MAC
  **HMAC-SHA256** (10 000 itérations). Mot de passe du `.p12` : 24 caractères tirés, **affiché une
  seule fois** ; `.p12` **téléchargeable une seule fois**, 10 min, par l'administrateur qui l'a
  obtenu ; jamais écrit sur disque ; la clé privée n'est conservée nulle part.
- **CRL des administrateurs publiée par la Console** (`<registre>/administrateurs/crl-administrateurs.pem`) :
  initialisée avec les révocations de la CRL de la cérémonie, republiée à chaque révocation et
  quand il lui reste moins de 4 jours (validité 7 jours, D8) : la Console ne s'arrête plus à
  l'échéance de la CRL de la cérémonie. Les CRL d'autres CA d'administrateurs restent lues du
  fichier configuré (fail-closed si expirées).
- Certificat antérieur à la v2.2.0 : numéro de série relevé à la première connexion ; s'il n'a
  jamais été vu, la révocation délie le compte (plus de session possible) sans entrée de CRL.

### 4.1 Carte à puce ou clé de sécurité (v2.11.0)

La clé naît sur le support du titulaire et n'en sort pas ; le serveur ne reçoit qu'une **demande de certificat** (PKCS#10, ECDSA P-256).

1. Le titulaire crée sa clé et sa demande sur son support. Exemple avec une clé YubiKey, à adapter au support :
   `ykman piv keys generate --algorithm ECCP256 9a cle.pub` puis `ykman piv certificates request 9a cle.pub demande.pem --subject "CN=nom"`.
2. Il calcule l'empreinte : `openssl req -in demande.pem -outform DER | sha256sum`, et la donne au validateur de vive voix.
3. Page Comptes : coller la demande à la création du compte, ou dans « Certificat sur carte à puce ou clé de sécurité » pour un compte existant.
4. Le validateur **compare l'empreinte**, valide, puis télécharge le certificat (`.pem`, aucun secret).
5. Le titulaire l'importe : `ykman piv certificates import 9a barbacane-nom.pem`.

Le nom inscrit dans la demande est ignoré : le certificat porte celui du compte. L'ancien certificat est révoqué. Le premier
administrateur reçoit toujours un `.p12` à l'installation ; il passe ensuite sur son support par l'étape 3.

**Limite** : la Console prouve que le titulaire détient la clé, pas qu'elle est sur un support matériel. À l'organisme de s'en assurer ;
la page des réglages le classe donc « à la charge de l'organisme ».

## 5. Double validation (conception §3.10)

Une action sensible est **demandée** par un administrateur, puis **validée** par un **second**
administrateur utilisable, distinct (identifiant **et** numéro de compte), dans l'**heure** :

- auto-validation refusée et journalisée (`validation-refusee:auto-validation:<id>`), la demande
  reste en attente ; validation par un non-administrateur refusée de même ;
- demande expirée, ou dont le demandeur n'est plus administrateur utilisable (désactivé,
  supprimé, rétrogradé, certificat révoqué) : retirée ;
- les garde-fous sont revérifiés **au moment de l'exécution** (dernier administrateur, compte
  recréé depuis la demande) ; une exécution refusée retire la demande ;
- demande identique déjà en attente : refusée ; 32 demandes au plus ; annulation par tout
  administrateur (journalisée) ;
- audit des deux temps : `demande:<action>:<cible>:<id>` (demandeur) puis
  `validation:<action>:<cible>:<id>` (validateur) et l'effet (`compte-cree`, `certificat-revoque`…).

**Actions couvertes**

| Action | File |
|---|---|
| Création, suppression, élévation au rôle administrateur, réactivation d'un compte | Comptes |
| Émission et révocation d'un certificat d'administrateur | Comptes |
| Révocation **massive** : toutes les bornes actives d'un site (nom du site retapé, une seule CRL) | Comptes |
| Activation de la quarantaine | Quarantaine |
| Export d'un élément de la quarantaine | Quarantaine |
| Changement de la durée de conservation (décision du 22/11) | Conservation et export (v2.3.0, `journal-conservation.md`) |
| Réglage, changement et désactivation de l'export Syslog | Conservation et export (v2.3.0, `journal-syslog.md`) |

Hors double validation (sens sûr ou réversible, toujours journalisé) : **désactivation de la
quarantaine** (un seul administrateur, décision du 21/11 maintenue le 22/11 ; ne viole jamais
D13), désactivation et rétrogradation d'un compte, réinitialisation d'un mot de passe, révocation d'**une** borne (nom
retapé), modes de site, PIN, clés USB, mises à jour (les paquets restent signés hors ligne).

**v2.5.0** : remise de la **clé de secours** du disque d'une borne (page « Disques des bornes ») :
demande et validation par deux administrateurs distincts, clé déchiffrée par la socket « console »
du service des clés à la validation et remise au **seul demandeur** (téléchargement unique, 1 h,
mémoire seulement) ; refus et téléchargements audités (`chiffrement-bornes.md` §3).

## 6. D13 — mode Aucun et quarantaine

`quarantaine_active()` lit désormais l'état réel (fail-closed : état illisible = active).

- Quarantaine active → passer un site en mode **Aucun** est refusé (« mode Aucun interdit : la
  quarantaine est activée (D13) ; désactivez-la d'abord »). Le contrôle se fait
  sous le verrou de la quarantaine : une activation validée au même moment ne peut pas s'intercaler.
- Un site en mode Aucun → **demander et valider** l'activation est refusé (« D13 : la quarantaine
  ne peut pas être activée tant qu'un site est en mode Aucun… (sites en mode Aucun : …) »),
  journalisé `activation-refusee-d13`. Sites pris en compte : réglés, des bornes actives, des
  jetons valides, des demandes d'enrôlement en attente et des clés USB (un site jamais réglé est
  en mode Aucun).
- Quarantaine active → un **jeton d'enrôlement** pour un site encore en mode Aucun est refusé
  (une nouvelle borne y arriverait en mode Aucun).

## 7. Migration depuis la v2.1.0

Au premier démarrage de la 2.2.0, si `comptes.json` n'existe pas, le fichier texte de la v2.1.0
(clé `comptes` de `web.conf`, 0600 exigé) est importé **sans perte** : identifiant, rôle,
empreinte du certificat et hachage Argon2id repris tels quels (même mot de passe, pas de
changement imposé), créé par `migration-2.1.0`, journalisé `migration-comptes-2.1.0:<n>`. Le
fichier v2.1.0 n'est ni modifié ni relu ensuite (retour arrière en 2.1.0 possible : la 2.1.0 le
relit, mais ignore les comptes créés en 2.2.0). `--verifier-config` n'écrit rien (il contrôle le
fichier qui serait importé). `barbacane-web compte` produit toujours une ligne v2.1.0 : c'est ainsi
que l'ISO pose le premier compte.

Mise à jour d'un serveur 2.1.0 (antérieur aux mises à jour signées, [maj-serveur.md](maj-serveur.md)) :
nouvelle image `barbacane-web` 2.2.0, puis, pour l'émission dans la Console, déposer la clé de la
CA des administrateurs (`~barbacane-svc/web/cle-ca-administrateurs.pem`, 0400) et ajouter
`cle_ca_administrateurs = /web/cle-ca-administrateurs.pem` à `web.conf`.

## 8. Preuves

| Test / banc | Ce qui est prouvé |
|---|---|
| `comptes::tests::*` | migration sans perte, politique, matrice des droits, garde-fous (dernier administrateur), base refusée si altérée ou 0644, rien d'écrit sans audit |
| `validations::tests::auto_validation_expiration_et_non_administrateur` | auto-validation, non-administrateur, doublon, expiration à 1 h, exécution unique, demande d'un compte désactivé retirée |
| `pkcs12::tests::der_et_aes` | DER, AES-256-CBC (SP 800-38A F.2.5) |
| `serveur/web/tests/comptes.rs` | migration, CSRF, dernier administrateur, amorçage du 2e administrateur puis amorçage refusé et `reamorcer`, séparation des remises (remise unique au demandeur, réinitialisation et nouveau certificat refusés au détenteur de l'autre secret), clé de la CA 0644 refusée, `.p12` relu par `openssl pkcs12` (et mauvais mot de passe refusé), téléchargement unique, changement imposé, auto-validation refusée, rôles opérateur et lecture seule refusés, révocation d'un certificat (poignée de main refusée), révocation d'un site, suppression, journal sans secret, CRL de la cérémonie reprise, pas de réimportation |
| `serveur/web/tests/quarantaine.rs` | D13 dans les deux sens, jeton refusé, désactivation par un seul administrateur, journalisée |
| `serveur/passerelle/tests/maj.rs` `quarantaine_refusee_par_la_passerelle_si_desactivee` | D13 sur l'état réel, `sites_en_mode_aucun`, jetons |
| `tests/serveur/migration-comptes.sh` | vrais binaires 2.1.0 puis 2.2.0 sur les mêmes fichiers : comptes conservés |
| `tests/serveur/qemu-serveur.sh` | ISO installée : 2e administrateur, `.p12`, double validation, D13, lecture seule refusée |

## 8 bis. PIN de borne (v2.6.0)

Chaque compte administrateur ou opérateur actif, avec un certificat, peut définir un PIN personnel de
6 chiffres qui ouvre le mode administrateur des **bornes en ligne** à son nom (le PIN partagé de la
borne disparaît dès la distribution des PIN nominatifs). Champ `pin_borne` de `comptes.json` (sel,
empreinte Argon2id poivrée par le poivre des bornes, date) ; liste publiée pour les bornes à chaque
écriture de la base. Référence : `pin-administrateurs.md`.

## 9. Limites

- Une collusion du demandeur et du validateur reste possible (limite de toute double validation) ;
  à l'amorçage, le seul administrateur reçoit les deux secrets du second (changement imposé du mot
  de passe et journal). Facteur matériel (carte à puce, FIDO2) : P8 de l'étude E1.
- Clé de la CA des administrateurs en fichier (TPM : 2.4) ; elle est lisible par le service web.
- Avec un seul administrateur, aucune action sensible n'est possible (sauf créer le second).
