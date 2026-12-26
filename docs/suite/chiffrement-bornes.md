# Chiffrement des bornes (v2.5.0, bornes hors ligne : 2.12.0)

Écarts traités : E1 « chiffrement des données au repos sur la borne » et « effacement des données
résiduelles » (S-08). Choix pris par Claude, à valider : `decisions.md`, entrée du 02/12/2026
(v2.5.0). Décisions de l'utilisateur appliquées : TPM 2.0 **générique** (01/12/2026), double
validation pour les actions sensibles (v2.2.0).

## 1. Ce qui est chiffré, sur quelle borne

| Donnée | Borne EN LIGNE (2.5.0) | Borne HORS LIGNE |
|---|---|---|
| Disque système (racine, journaux, rapports, état de l'agent, clé de la borne) | **LUKS2 AES-XTS 512 bits**, déverrouillé par le **TPM 2.0** de la borne (PCR 7) ; clé de secours chiffrée pour le serveur | **2.12.0** : idem si le poste a un TPM 2.0 et démarre en UEFI, clé de secours notée et gardée au coffre ; sinon en clair (§6) |
| Espace de travail (fichiers lus sur les clés, fichiers sains préparés, disques optiques) | dm-crypt, clé aléatoire jetée **à chaque fin de session** et à chaque démarrage | idem |
| Swap | dm-crypt, clé aléatoire **à chaque démarrage** (`barbacane-swap`) | idem (**nouveau en 2.5.0**) |
| `/tmp` | en mémoire (tmpfs de Debian 13) ; ses pages échangées vont dans la swap chiffrée | idem |

## 2. Disque de la borne en ligne : LUKS2 + TPM

Installation (`systeme/iso/partman-chiffre.cfg`, `chiffrer-disque.sh`) : `EFI | /boot (ext4,
non chiffré) | LUKS2 → LVM « barbacane » (racine, swap)`. L'installateur crée le volume avec une
phrase **temporaire tirée au hasard à chaque construction d'ISO** ; à la fin de l'installation, le
volume est scellé au TPM (`systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7`) puis la phrase
est **effacée** (`--wipe-slot=password`). L'initramfs (dracut, comme le serveur) ouvre le disque
par le TPM ; sinon il demande la clé de secours sur la console.

**Choix des PCR : PCR 7 seul** (même choix que le serveur, v2.0) :
- le PCR 7 mesure l'état du démarrage sécurisé : activé ou non, bases PK/KEK/db/dbx, autorités
  qui ont vérifié le chargeur (shim) et le noyau. Il change si l'on désactive le démarrage
  sécurisé, si l'on modifie les clés de confiance ou si l'on démarre une chaîne signée par une
  autre autorité ; il **ne change pas** à chaque mise à jour du noyau, de GRUB ou de shim signés
  par les mêmes autorités : les mises à jour signées des bornes n'exigent aucun rescellement ;
- écartés : **PCR 0/2** (micrologiciel et pilotes de cartes) : changent à chaque mise à jour du
  micrologiciel, sans gain contre le vol du disque ; **PCR 4/8/9** (chargeurs, ligne de
  commande, noyau, initramfs) : changent à chaque mise à jour de noyau ou d'initramfs, ce qui
  exigerait un rescellement prévisionnel (`systemd-pcrlock`) non outillé ici ; **PCR 11/15** :
  non utilisés par Debian 13 sans image noyau unifiée.
- Ce que cela protège : un **disque retiré** de la borne (vol, réforme, réparation) est illisible ;
  un démarrage dont l'état sécurisé diffère n'obtient pas la clé du TPM.
- Limite assumée (comme toute solution TPM sans PIN) : sur la **borne entière** volée, le disque
  s'ouvre au démarrage normal ; l'accès reste alors gardé par le PIN d'administration, l'absence
  de compte et de console, GRUB verrouillé. Une chaîne de démarrage signée par la même autorité
  (autre distribution signée Microsoft) garde le même PCR 7 : le **mot de passe du micrologiciel
  et l'ordre de démarrage verrouillé** (manuel, §2) restent exigés. Sans démarrage sécurisé, le
  PCR 7 ne distingue plus les chaînes de démarrage : le manuel l'exige activé sur les bornes en
  ligne (le banc QEMU fonctionne sans, marqué comme tel).

**Sans TPM : installation REFUSÉE** (`chiffrer-disque.sh`, message à l'écran), en accord avec
D9 (« TPM exigé sur les bornes en ligne »). Un mode dégradé (disque en clair, ou phrase à saisir
à chaque démarrage) a été écarté : le premier contredit l'objectif sans que l'exploitant le voie,
le second est inexploitable sur une borne en libre-service. La borne hors ligne reste
installable sans TPM.

## 3. Clé de secours : créée sur la borne, chiffrée pour le serveur

Elle sert quand le TPM n'ouvre plus le disque : carte mère ou TPM remplacé, TPM effacé,
démarrage sécurisé modifié.

```
 agent (sans privilège, réseau)          barbacane-secours (root, SANS réseau)        serveur
 POST /secours/cle (mTLS) ────────────────────────────────────────────────────────▶ passerelle
   ◀── clé d'échange P-256 (née dans le TPM du serveur) + attestation + chaîne ─────
 secours-demande.json ──────────────▶ vérifie la chaîne (CA épinglée de l'ISO, nom) et
                                      l'attestation (signature par la clé TLS du serveur)
                                      systemd-cryptenroll --recovery-key
                                        --unlock-tpm2-device=auto
                                      chiffre la clé (ECIES) ; écrit secours.json
 POST /secours/depot (mTLS) ──────────────────────────────────────────────────────▶ registre/secours/<borne>.json
 secours-confirme ─────────────────▶ efface les anciennes clés de secours
```

- **Création** : au premier enrôlement (et après un rescellement, voir §4), par le service root
  `barbacane-secours` déclenché par l'agent ; elle remplace les anciennes clés de secours. Rien avant l'enrôlement : une borne jamais enrôlée n'a que le TPM
  (elle ne contient encore aucune donnée ; en cas de panne, on la réinstalle).
- **La clé du serveur ouvre toujours le disque (v2.15.0)** : les anciennes clés ne sont effacées qu'une fois la nouvelle
  reçue par le serveur. La borne représente son dépôt à chaque démarrage puis chaque heure, sans effet si le serveur l'a déjà :
  un serveur restauré d'une sauvegarde retrouve la dernière clé. Une création échouée est refaite dix minutes plus tard.
  Borne réinstallée : la Console ne propose plus la clé de l'ancien disque. Jusqu'à la 2.14.0, l'ancienne clé était effacée
  avant l'envoi, un serveur restauré gardait une clé périmée, et un échec arrêtait la création jusqu'au redémarrage.
  À la mise à jour depuis une version antérieure, chaque borne en crée donc une neuve, une fois.
  Essai : `tests/suite/secours-depot.sh` arrête le script avant chacune de ses commandes ; la clé du serveur ouvre à chaque fois.
  Limite : deux copies d'un même disque, chacune en service, se remplacent l'une l'autre au serveur.
- **Jamais en clair hors de la borne**, ni sur son disque : la clé ne vit que dans la mémoire du
  script root et de l'outil qui la chiffre ; seul le dépôt chiffré est écrit.
- **Chiffrement** (D6) : ECDH P-256 éphémère avec la clé d'échange `secours` du serveur, HKDF-SHA-256
  (sel = points éphémère et serveur), AES-256-GCM ; données associées : identifiant LUKS du disque
  et empreinte de la clé du serveur (`serveur/protocole/src/secours.rs`).
- **Attestation** : la clé d'échange est signée par la clé TLS du serveur ; le processus root
  vérifie la chaîne du serveur contre la CA « serveur » épinglée dans l'ISO. Un agent compromis
  ne peut donc pas faire chiffrer la clé de secours pour sa propre clé.
- **Serveur** : clé d'échange **née dans le TPM** (`tpm2_create … ecc256:ecdh`, jamais
  exportable) ; l'ouverture (`tpm2_ecdhzgen` puis AES-GCM) n'est permise qu'à la socket « console »
  du service des clés (jamais à la passerelle, exposée aux bornes) et journalisée.
- **Serveur réinstallé** (nouvelle clé d'échange) : l'agent le voit au dépôt suivant et fait créer
  une nouvelle clé de secours pour la nouvelle clé.

### Remise dans la Console (double validation)

Page **« Disques des bornes »** (administrateurs) : état du disque de chaque borne (chiffré,
NON chiffré : installée avant la 2.5.0, inconnu) et date de la clé déposée.

1. un administrateur **demande** la clé de secours d'une borne ;
2. un **second administrateur** (distinct : identifiant et numéro de compte) **valide** dans l'heure
   (mécanisme 2.2, `validations.rs`) ; l'auto-validation est refusée et journalisée ;
3. le service des clés déchiffre ; la clé est **remise au seul demandeur**, téléchargement
   **unique**, valable **1 h**, gardée en mémoire seulement (jamais sur le disque du serveur) ;
4. demande, refus, validation, ouverture (avec le demandeur), téléchargement et toute tentative de
   téléchargement non permise sont inscrits au journal d'audit, jamais la clé.

Rôle : **administrateur** seulement, pour la demande comme pour la validation (opérateur, auditeur
et lecture seule : 403). La clé ouvre tout le disque d'une borne : c'est le droit le plus sensible
du parc, au niveau de l'export de la quarantaine.

## 4. Récupération par la clé de secours et rescellement

1. Au démarrage, le TPM n'ouvre plus le disque : la borne affiche « clé de secours du disque » (clavier USB de service
   branché sur la borne). Module dracut `90barbacane-clavier` (2.12.0) :
   - il charge les pilotes de clavier USB, interdits par `hid.conf` jusque dans l'initramfs, quand la clé est demandée,
     et les retire avant de démarrer le système, qui n'a donc toujours aucun pilote clavier ;
   - `barbacane-cle` remplace l'agent de systemd. L'initramfs est en QWERTY et systemd exige les tirets : le « - » d'un
     clavier AZERTY y devient « 6 ». Seules les lettres comptent donc, aux mêmes places sur les deux claviers ;
   - `tries=0` dans `/etc/crypttab` : une faute de frappe est signalée et la clé redemandée. La clé fait 256 bits :
     des essais illimités ne l'affaiblissent pas.

   Jusqu'à la 2.11.0, seul un clavier PS/2 marchait, avec les tirets exacts et un seul essai par démarrage.
2. La clé est obtenue dans la Console (§3) puis saisie : la borne démarre.
3. Dans l'administration de la borne (PIN), page **Serveur** : « Disque : démarré par la clé de
   secours » → **Sceller au TPM**, saisir la même clé : le disque est scellé au TPM dans l'état de
   démarrage actuel (`barbacane-disque resceller` : anciens jetons TPM2 effacés D'ABORD, puis
   nouveau jeton sur le PCR 7, contrôlé ; `systemd-cryptenroll` ne réinscrit pas un jeton dont les
   PCR sont identiques, même scellé par un autre TPM, constaté au banc).
4. La clé saisie a été vue : une **nouvelle** clé de secours est aussitôt créée, déposée au
   serveur, et l'ancienne effacée du disque.

Le rescellement n'est jamais automatique : il exige la clé de secours (donc deux administrateurs
du serveur). Un démarrage modifié ne peut pas se faire accepter seul.

## 5. S-08 : rien d'une session ne reste en clair

- Espace de travail : clé jetée à la fin de chaque session (retour à l'accueil) comme avant, et
  désormais aussi : au démarrage de l'interface (arrêt brutal pendant une session), après **10 min
  sans action** sur un écran d'après l'analyse (résultat, sortie, fin, erreur), et **borne hors
  service** si le renouvellement échoue (nouvel essai chaque minute, aucune analyse entre-temps).
- Swap : clé éphémère à chaque démarrage, ancien contenu en clair effacé à la conversion
  (installation ou mise à jour, toutes les bornes) ; plus de reprise d'hibernation.
- Limite : pendant la session elle-même, les fichiers sont lisibles par root dans le volume
  monté (nécessaire au traitement).

## 6. Borne hors ligne (2.12.0)

**Automatique, sans question ni option.** L'installateur (`choisir-disque.sh`) regarde le poste :

| Poste | Disque système |
|---|---|
| TPM 2.0 actif **et** démarrage UEFI | LUKS2 scellé au TPM, exactement comme la borne en ligne (§2, mêmes fichiers `partman-chiffre.cfg` et `chiffrer-disque.sh`) |
| sinon (vieux poste, TPM 1.2, démarrage BIOS) | en clair, partitionnement et initramfs de la v1 ; **« NON chiffré » affiché** dans Administration → État de la borne et → Disque |

- **Pourquoi ne pas refuser l'installation sans TPM**, comme en ligne : la borne hors ligne vise aussi des postes
  anciens, et n'a entre deux sessions que ses journaux et rapports (noms de fichiers). Une phrase à saisir à chaque
  démarrage a été écartée : inexploitable en libre-service, et elle finirait notée sur le poste.
- **Pour un usage DR**, choisir un poste avec TPM 2.0 : le profil ANSSI des stations blanches demande le chiffrement
  complet du disque (E2, C4) ; une borne « NON chiffré » n'y répond pas.
- **TPM présent mais défaillant** : l'installation s'arrête avec un message. L'effacer dans le micrologiciel, ou le
  désactiver pour installer sans chiffrement.
- **Bornes déjà installées** : la mise à jour ne chiffre pas le disque (§7, mêmes raisons) ; réinstaller.

**Clé de secours.** Aucun serveur ne la garde. Administration (PIN) → **Disque** → **Créer la clé de secours** :
elle est affichée **une seule fois**, à noter sur papier. Tant qu'elle n'existe pas, le menu d'administration le
rappelle. Elle n'est écrite dans aucun fichier, journal ni export ; elle ne vit que dans la mémoire du script root,
d'`admind` et de l'interface, le temps de l'affichage. La remplacer efface la précédente. Sa création exige que le
TPM ouvre le disque : un démarrage modifié n'en obtient pas.

**Récupération** : même déroulé qu'au §4, avec la clé du coffre et la page **Disque**. La clé reste valable ensuite.
Le TPM est lié au poste, pas au port : un disque retiré (rangé dans un meuble de sécurité) puis remis dans le **même**
poste s'ouvre sans saisie ; dans un autre poste, il demande la clé de secours.

**Ce que ce chiffrement n'est pas** (étude E3, IGI 1300) :
- LUKS2 n'est pas, à notre connaissance, agréé par l'ANSSI : c'est une **défense en profondeur**, jamais le moyen qui
  protège une information classifiée ;
- perdre ou effacer la clé ne permet **ni de réaffecter ni de déclasser** le disque : il garde le niveau de ce qu'il a
  contenu et suit la procédure de destruction de l'organisme ;
- la clé de secours se conserve **hors de la borne**, protégée au même niveau que ses données ;
- TPM et clé perdus, les journaux le sont aussi : **les exporter régulièrement**, avant toute réparation ou
  réinstallation, et les garder la durée exigée (IGI 1300 : 3 ans au niveau Secret, 5 ans au niveau Très Secret).

### Essais

[Liste de la 2.12.0](essais-2.12.0.md), partie C ; résultats dans les [notes de version](../notes-de-version/v2.12.0.md#preuves).

## 7. Migration d'une borne en ligne 2.4.0

Le chiffrement d'un disque système **en place** (re-chiffrement LUKS2 depuis l'initramfs,
partition `/boot` à créer sur la swap) a été écarté : trop risqué sans console sur la borne (une
coupure ou un échec laisserait une borne inutilisable à distance). Procédure retenue :

1. **Mise à jour signée 2.5.0** (`.bcu`, depuis le serveur comme d'habitude) : S-08 appliqué (swap
   à clé éphémère, espace de travail), et la borne déclare au serveur « disque NON chiffré » : la
   Console l'affiche dans « Disques des bornes ».
2. **Réinstallation** depuis l'ISO 2.5.0 (ISO personnalisée du même site) : le disque est chiffré.
3. **Validation en remplacement** : à l'examen de la demande, choisir « Réinstallation d'une
   borne de ce site » (ou `barbacane-registre … valider ID EMPREINTE --remplace UUID`). La borne
   garde son **identifiant, son nom, son site et son historique** (rapports, supervision) ; son
   ancien certificat est révoqué (« remplacé ») et l'ancienne installation n'est plus admise.
   Prévu en 2.15.0 : la Console propose elle-même la borne reconnue ([reconnaissance-machine.md](reconnaissance-machine.md)).

Perdus à la réinstallation (locaux, à refaire) : PIN d'administration de la borne, clés
enrôlées localement, préférences d'affichage. Les rapports locaux sont à exporter avant
(menu Exporter) si l'organisme les garde.

Serveur 2.4.0 → 2.5.0 : `barbacane-cles initialiser /etc/barbacane-cles/cles.conf secours`
(crée la clé d'échange dans le TPM), puis redémarrer `barbacane-cles`, la passerelle et la
Console ; aucune autre donnée ne change.

## 8. Preuves

`serveur/protocole/src/secours.rs` (tests), `serveur/cles/tests/service.rs`,
`borne/agent/tests/secours.rs`, `borne/agent/tests/passerelle.rs` (réinstallation),
`serveur/web/tests/disques.rs`, `borne/admind` (rescellement), `tests/serveur/tpm.sh` (ECDH dans
swtpm), `tests/iso/en-ligne.sh` et `hors-ligne.sh` (ISO), `tests/iso/qemu-chiffrement.sh` (banc
QEMU swtpm), `tests/iso/migration-v250.sh` ; résultats : notes de version 2.5.0.
Borne hors ligne : `borne/client` (écrans), `borne/admind` (session exigée, clé refusée en ligne),
`tests/iso/qemu-hors-ligne-chiffre.sh`.
