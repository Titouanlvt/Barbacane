# Clés du serveur dans le TPM 2.0 et CA hors de la passerelle (v2.4.0)

Décisions de l'utilisateur du 01/12/2026 (`decisions.md`) : TPM 2.0 **générique** (discret ou
micrologiciel, rien de propre à un constructeur ; labo : swtpm), racine de production hors ligne sur
deux clés USB chiffrées, pas de HSM. Écart E1 n° 2 (« secrets du serveur en fichiers ») traité.
Choix pris par Claude, à valider : `decisions.md`, entrée du 01/12/2026 (v2.4.0).

## 1. Architecture

```
 bornes ──mTLS──▶ passerelle (conteneur, barbacane-bornes)   Console (conteneur, barbacane-svc)
                    │ /cles = socket « passerelle »            │ /cles = socket « console »
                    ▼                                          ▼
              ┌──────────── barbacane-cles (compte barbacane-cles, sans réseau) ────────────┐
              │ sockets /run/barbacane-cles/{passerelle,console,syslog,racine}/socket        │
              │ appelant identifié par le noyau (SO_PEERCRED) ; opérations permises par rôle  │
              │ magasin /var/lib/barbacane-cles (blocs du TPM seulement)                     │
              └──────────────── tpm2-tools → /dev/tpmrm0 (gestionnaire du noyau) ────────────┘
     exportateur Syslog (socket « syslog ») ; outils root : audit, sauvegarde (socket « racine »)
```

- **Seul** `barbacane-cles` utilise le TPM et les clés. La passerelle, exposée aux bornes, ne détient
  aucune clé : elle demande une signature TLS (clé du serveur), un renouvellement ou une CRL.
- **Aucune signature arbitraire par une CA** : le service construit lui-même les certificats (profil
  de la politique §3 : sujet, noms, extensions, durée) ; il refuse une demande non P-256 ou mal signée,
  un nom, un site ou un identifiant hors format.
- Renouvellement d'une borne : seulement pour un certificat **émis par cette CA**, non expiré, **non
  révoqué** (révocations tenues par le service) et à **mi-vie** ; même identité.
- **CRL qui ne fait que grossir** : l'état des révocations est tenu par le service ; un appelant
  compromis ne peut pas « dérévoquer » une borne.
- Journal du service (journald, 1 an) : chaque émission (série, site, identifiant, empreinte de la
  demande), renouvellement, CRL, ouverture d'enveloppe de quarantaine, signature d'audit ou de
  sauvegarde, refus (compte, opération), avec le compte et le processus appelants ; les signatures
  TLS et les PIN sont comptés.
- Débit des opérations PIN limité (rafale 20, puis 1 toutes les 2 s) : un appelant compromis ne
  devient pas un oracle rapide de force brute.

| Socket (montée où) | Compte admis | Opérations |
|---|---|---|
| `passerelle` (conteneur de la passerelle seulement) | barbacane-bornes (barbacane-svc avant la 2.11.0) | signature TLS (clé `serveur`), renouvellement d'une borne, CRL des bornes, pseudonyme, PIN, envelopper (quarantaine) |
| `console` (conteneur de la Console ; outil `barbacane-registre` sur l'hôte) | barbacane-svc | idem + émission d'une borne, CA des administrateurs (émission, CRL), ouverture d'enveloppe, clé client Syslog, état |
| `syslog` (exportateur sur l'hôte) | barbacane-svc | signature TLS du client Syslog |
| `racine` | root | signatures d'audit et de sauvegarde, demandes de certificat pour la cérémonie, état |

**v2.11.0** : passerelle et Console ont chacune leur compte ([roles-separes.md](roles-separes.md)) ; un processus
sorti du conteneur de la passerelle est refusé sur la socket « console ». Avant : même compte, séparées par le seul montage.

## 2. TPM générique (tpm2-tools)

- Outils `tpm2-tools` (Debian) par `/dev/tpmrm0` : aucun pilote ni bibliothèque de constructeur,
  aucun code C lié au service (pas de crate `tss-esapi`).
- **Clé primaire** : modèle ECC P-256 de la TCG (SRK), **recréée à chaque démarrage** (déterministe :
  même graine du propriétaire), jamais rendue persistante (aucune écriture en NV, aucun emplacement
  persistant occupé). Hiérarchie du propriétaire sans mot de passe attendue.
- Contextes chargés sauvés dans `/run/barbacane-cles/travail` (tmpfs, 0700), valables jusqu'au
  redémarrage du TPM ; chaque signature est une commande `tpm2_sign` (condensé SHA-256/384).
- Sur le disque : des **fiches JSON** (0600) avec les blocs `TPM2B_PUBLIC`/`TPM2B_PRIVATE`, chiffrés et
  authentifiés par la clé primaire : **inutilisables sur un autre TPM** (prouvé : `tests/serveur/tpm.sh`).

## 3. Choix par clé

| Clé | Nouvelle installation | Migration 2.3.0 | Pourquoi |
|---|---|---|---|
| TLS du serveur (P-256) | **née dans le TPM** (`fixedtpm`, `sensitivedataorigin`), demande pour la cérémonie | reprise (`tpm2_import`), même certificat | non exportable ; certificat inchangé à la migration |
| CA bornes, CA administrateurs (P-384) | **nées dans le TPM** si le TPM connaît P-384 ; sinon tirées par le service et **scellées** | reprises (`tpm2_import`, ou scellées) | P-384 est facultative dans le profil PC Client (D6 exige P-384 pour les CA) ; reprise : les bornes et administrateurs restent acceptés |
| Audit (P-384) | née dans le TPM | **remplacée** (née dans le TPM) + transition signée au journal | une clé sortie d'un fichier n'est jamais aussi sûre qu'une clé née dans le TPM ; la transition garde la chaîne vérifiable |
| Sauvegardes (P-384) | née dans le TPM | remplacée ; ancien certificat gardé (`signature-2.3.pem`) | idem ; les anciennes sauvegardes restent vérifiables |
| Client Syslog (P-256) | née dans le TPM (régénérable dans la Console) | reprise | certificat du collecteur inchangé |
| Poivre des PIN, clé des pseudonymes, clé de quarantaine (32 octets) | tirés par le service et **scellés** | **valeur conservée**, scellée | Argon2id, HMAC et AES-GCM ne se calculent pas dans un TPM générique ; le secret est descellé dans la mémoire du seul service, qui fait le calcul ; changer leur valeur invaliderait les PIN, les pseudonymes et la quarantaine |

Clés importées : sans politique de duplication (authPolicy vide), donc non extractibles du TPM.

**Pas de politique PCR sur ces objets** (choix à valider) : le disque qui les porte est déjà scellé au
PCR 7 (LUKS2) ; un attaquant root sur le système démarré utilise le TPM dans l'état mesuré attendu,
une politique PCR ne l'arrête pas ; elle ferait en revanche perdre les CA et le poivre à la première
mise à jour du micrologiciel ou du démarrage sécurisé (aucune voie de reprise sans exporter les clés).

**Perte du TPM** (carte mère remplacée, TPM effacé) : les clés sont perdues par construction.
Reprise : réinstallation, nouvelle cérémonie (CA bornes, CA administrateurs, serveur), ré-enrôlement
des bornes, PIN réinitialisés (nouveau poivre), quarantaine perdue (30 jours au plus). Le disque, lui,
s'ouvre avec la clé de secours LUKS. Les sauvegardes ne contiennent pas le magasin : après une réinstallation, même
avec le même TPM, le poivre est neuf et **aucun ancien PIN n'est accepté**. Depuis la 2.14.0, la base garde un repère du
poivre (condensé, sans valeur pour un attaquant) : les PIN restaurés passent « à refaire » dans la Console et dans
`utilisateur.lister`. Sauvegarde faite avant la 2.14.0 : pas de repère, la liste montre encore « choisi ».

## 4. Service `barbacane-cles`

- Unité système `barbacane-cles.service` : compte dédié (groupe `tss`), `DeviceAllow=/dev/tpmrm0`,
  `PrivateNetwork`, `AF_UNIX` seul, système en lecture seule, sans capacités, filtre d'appels système,
  512 Mio au plus.
- Configuration `/etc/barbacane-cles/cles.conf` (sans secret) : `mode`, `moteur` (`tpm` ;
  `fichiers` = essais, **refusé en production**), `tcti`, dossiers, comptes admis, certificats des CA
  et racine attendue.
- Démarrage refusé si : moteur « fichiers » en production ; certificat de CA ou racine portant la
  marque **TEST** en production ; CA non émise par la racine attendue ; clé du magasin qui ne
  correspond pas à sa fiche ou au certificat de la CA ; magasin d'un autre TPM.
- Outil : `barbacane-cles initialiser | importer | reprendre-crl | etat | demande | publique | signer
  | crl | administrateur | appel | essai-emission` (en-tête de `serveur/cles/src/bin/barbacane-cles.rs`).

## 5. Mode production et mode test

- `/etc/barbacane-serveur/mode` : **production** par défaut ; **test** seulement pour une ISO construite
  avec `--pki-test`. En test : bandeau « MODE TEST » sur chaque page de la Console et dans l'état du
  serveur ; les clés de la PKI de TEST (présentes dans l'ISO de test) sont reprises dans le TPM puis
  effacées à l'installation.
- En production : passerelle, Console et service refusent tout certificat (chaîne du serveur, CA
  bornes, CA administrateurs, racine) qui porte la marque TEST ; les certificats de borne ou
  d'administrateur de la PKI de TEST tombent donc aussi (ancre différente).
- **TPM absent** : l'installation s'arrête (disque et clés, D9), en production comme en test. Les
  essais sans TPM (CI) utilisent le moteur « fichiers » hors ISO, seulement en mode test.
- Un serveur installé depuis une ISO de TEST ne passe pas en production (ses clés viennent de
  fichiers de TEST) : réinstaller depuis l'ISO de production.

## 6. Migration 2.3.0 → 2.4.0

`barbacane-migrer-2.4` (root, après installation des fichiers de la 2.4.0) : arrêt des services,
compte et configuration du service, reprise de chaque clé et secret puis **effacement** du fichier
(réécrit par des zéros puis de l'aléa, tronqué, supprimé ; limite : sur un système de fichiers
journalisé ou un SSD, d'anciens blocs peuvent subsister, sous le chiffrement LUKS2), reprise des
révocations publiées, clé d'audit remplacée (transition signée, ancienne clé publique gardée), clé
de sauvegarde remplacée, configurations réécrites sans clé, marques `secrets-dans-le-tpm` (un
composant sans service des clés refuse alors de recréer un secret en fichier), contrôle final :
aucune clé privée en fichier. Retour arrière : restaurer la sauvegarde 2.3.0 (la 2.3.0 refuse la
configuration 2.4.0, jamais en silence). Preuve : `tests/serveur/migration-v240.sh`.

### Transition de la clé d'audit (schéma 3)

L'événement `cle_audit_remplacee` porte l'ancienne et la nouvelle clé publique et la signature, par
l'ANCIENNE clé, du numéro et de l'empreinte de l'enregistrement précédent et de la nouvelle clé ;
il suit un point de contrôle de l'ancienne clé et précède un point de contrôle de la NOUVELLE. La
vérification suit la chaîne des clés : l'auditeur peut fournir l'ancienne clé publique (la confiance
avance par les signatures) ou la nouvelle (elle doit alors avoir signé au moins un point, sinon une
chaîne de clés inventée passerait). Après le remplacement, l'ancienne clé ne scelle plus.

## 7. Dépendances

Aucune crate nouvelle dans `Cargo.lock` : `nix` (déjà présente, fonctions `socket` et `user` pour
SO_PEERCRED sans code `unsafe`), `zeroize`, `argon2`, `rcgen`, `rustls`, `x509-parser`, `ring`.
Paquets ajoutés à l'ISO serveur : `libtss2-tcti-device0t64`, `tpm-udev` (déjà tirés par les
dépendances de `tpm2-tools`, désormais explicites).

## 8. Preuves

`serveur/cles/tests/service.rs`, `serveur/passerelle/tests/cles.rs`, `serveur/audit/tests/transition.rs`
(CI), `tests/serveur/tpm.sh` (swtpm, CI locale), `tests/iso/serveur-config.sh`,
`tests/serveur/migration-v240.sh`, `tests/serveur/ceremonie-qemu.sh`, banc QEMU
`tests/serveur/qemu-cles.sh` ; résultats : notes de version 2.4.0.
