# Chiffrement des bornes (v2.5.0)

Écarts traités : E1 « chiffrement des données au repos sur la borne » et « effacement des données
résiduelles » (S-08). Choix pris par Claude, à valider : `decisions.md`, entrée du 02/12/2026
(v2.5.0). Décisions de l'utilisateur appliquées : TPM 2.0 **générique** (01/12/2026), double
validation pour les actions sensibles (v2.2.0).

## 1. Ce qui est chiffré, sur quelle borne

| Donnée | Borne EN LIGNE (2.5.0) | Borne HORS LIGNE (v1, inchangée) |
|---|---|---|
| Disque système (racine, journaux, rapports, état de l'agent, clé de la borne) | **LUKS2 AES-XTS 512 bits**, déverrouillé par le **TPM 2.0** de la borne (PCR 7) ; clé de secours chiffrée pour le serveur | en clair (comme la v1) |
| Espace de travail (fichiers lus sur les clés, fichiers sains préparés, disques optiques) | dm-crypt, clé aléatoire jetée **à chaque fin de session** et à chaque démarrage | idem |
| Swap | dm-crypt, clé aléatoire **à chaque démarrage** (`barbacane-swap`) | idem (**nouveau en 2.5.0**) |
| `/tmp` | en mémoire (tmpfs de Debian 13) ; ses pages échangées vont dans la swap chiffrée | idem |

## 2. Disque de la borne en ligne : LUKS2 + TPM

Installation (`systeme/iso/partman-en-ligne.cfg`, `chiffrer-en-ligne.sh`) : `EFI | /boot (ext4,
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

**Sans TPM : installation REFUSÉE** (`chiffrer-en-ligne.sh`, message à l'écran), en accord avec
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
                                        --unlock-tpm2-device=auto --wipe-slot=recovery
                                      chiffre la clé (ECIES) ; écrit secours.json
 POST /secours/depot (mTLS) ──────────────────────────────────────────────────────▶ registre/secours/<borne>.json
```

- **Création** : au premier enrôlement (et après un rescellement, voir §4), par le service root
  `barbacane-secours` déclenché par l'agent ; elle remplace les anciennes clés de secours (effacées
  après l'ajout de la nouvelle). Rien avant l'enrôlement : une borne jamais enrôlée n'a que le TPM
  (elle ne contient encore aucune donnée ; en cas de panne, on la réinstalle).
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

1. Au démarrage, le TPM n'ouvre plus le disque : la borne affiche « Please enter recovery key »
   (clavier de service branché sur la borne).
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

## 6. Borne hors ligne (v1)

**Inchangée pour le disque** (D12 : l'ISO hors ligne reste celle de la v1 ; `tests/iso/hors-ligne.sh`
le vérifie). Raisons : pas de serveur pour garder une clé de secours (une phrase par borne serait à
saisir à chaque démarrage, ou une clé de secours à conserver hors système, à décider par
l'organisme) ; le TPM n'y est pas exigé ; la borne hors ligne ne garde que ses journaux et rapports
(noms de fichiers) entre deux sessions, les contenus étant dans l'espace de travail et la swap,
désormais tous deux à clé éphémère. Évolution possible : option de construction
`--chiffrement` (TPM + clé de secours remise à l'installation). **Retenu le 24/12/2026 pour la 2.12.0**
([decisions.md](decisions.md)) ; la forme de la clé de secours reste à choisir.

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
