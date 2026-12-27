# Barbacane v2 — la suite en ligne (Serveur Barbacane + Borne connectée)

État au 26/12/2026 (v1.0.0 à v2.14.0 publiées). Ce document est la porte d'entrée : il ne décide rien
(les décisions sont dans [decisions.md](decisions.md)) et ne fait que reprendre les sections
FAIT / PRÉVU des documents ci-dessous et de [AVANCEMENT.md](../../AVANCEMENT.md).

## À retenir

- **Version** : la **v2.14.0** contient ce qui est FAIT (v2.0.0 à v2.14.0, une famille de fonctions par
  version, [notes](../notes-de-version/)) ; les points PRÉVU suivent la feuille de route de
  [AVANCEMENT.md](../../AVANCEMENT.md).
- **La borne autonome reste sans réseau** (D12) : l'agent réseau n'existe que dans `--profil en-ligne`,
  et `tests/iso/hors-ligne.sh` le vérifie sur l'ISO produite. Elle a aujourd'hui ses propres fonctions : disque chiffré,
  profils, comptes nominatifs, entrée seule, exports signés (v2.12.0 et v2.13.0).
- **Charte v2 partout** : Console (sans JavaScript, D10) et, depuis la v2.8.0, borne autonome et en ligne
  (relief, scènes 3D pré-calculées).
- **Quarantaine optionnelle, désactivée par défaut** : depuis la décision du 21/11, c'est un choix
  des administrateurs (double validation, avertissement DR affiché et journalisé) ; le verrou
  `mesures_dr_serveur` n'est plus dans le logiciel ([quarantaine.md](quarantaine.md)).
- **Niveau visé : Diffusion Restreinte** (II 901). Le projet n'homologue pas : la décision
  revient à l'autorité d'homologation de l'organisme ([dossier-homologation.md](dossier-homologation.md)).
  Fait depuis la v2.0.0 : comptes administrateurs et double validation (v2.2.0), journal structuré
  et export Syslog (v2.3.0), clés et secrets du serveur dans le **TPM** et cérémonie de la racine
  (v2.4.0), disque des bornes en ligne chiffré LUKS2/TPM avec clé de secours (v2.5.0), rôles séparés et
  certificat d'administrateur sur carte à puce (v2.11.0, pas encore essayé avec une vraie carte).
  Manque encore, notamment : preuve sur machine physique avec TPM matériel et démarrage sécurisé
  (preuves faites avec `swtpm` seulement), re-scellement TPM ;
  hors projet : chiffreur IP agréé DR entre sites, éventuel chiffrement de disque agréé, poste
  d'administration dédié. `mesures_dr_serveur: non`.

## Architecture en bref

```
 site A                                   LAN d'administration
 ┌──────────────┐  mTLS 1.3 (P-256)       ┌────────────────────────────────────┐
 │ borne en     │ ──────────────────────► │ serveur Barbacane (ISO durcie,      │
 │ ligne        │  enrôlement / battement │ LUKS2 + TPM, nftables, sans route   │
 │ barbacane-   │  /maj/* /rapport/passage│ par défaut, chrony local)           │
 │ agent        │  /utilisateurs/*        │  passerelle (rustls) · registre     │
 └──────────────┘                         │  audit chaîné P-384 · web (mTLS     │
 ┌──────────────┐                         │  admin, charte v2) · quarantaine    │
 │ borne hors   │  aucun réseau (v1)      │  (option) · ISO des bornes          │
 │ ligne v1     │                         └────────────────────────────────────┘
 └──────────────┘       PKI : racine hors ligne → CA bornes / serveur / administrateurs
```

Les bornes ne transmettent jamais de nom de fichier (D2 : sha256, extension, taille). Les mises à
jour restent des `.bcu` signés hors ligne et revérifiés par la borne.

## Index des documents

| Document | Contenu |
|---|---|
| [../conception-barbacane-suite.md](../conception-barbacane-suite.md) | Conception d'ensemble de la suite et plan par étapes (§8). |
| [decisions.md](decisions.md) | Journal des décisions D1–D14 et décisions de l'utilisateur du 21/11. |
| [revue-conception-2026-11-19.md](revue-conception-2026-11-19.md) | Revue de sécurité et de conformité de la conception (19/11). |
| [dossier-homologation.md](dossier-homologation.md) | Dossier d'homologation DR (EBIOS RM simplifié), mesures, écarts, produits agréés à acquérir. |
| [aipd.md](aipd.md) | Trame d'analyse d'impact relative à la protection des données. |
| [politique-certification.md](politique-certification.md) | Politique de certification de la PKI (racine hors ligne, CA, CRL, cérémonie). |
| [serveur-socle.md](serveur-socle.md) | Jalon 1 du socle : PKI de test et passerelle mTLS. |
| [protocole-agent.md](protocole-agent.md) | Protocole borne ↔ serveur v1 : enrôlement, battement, ajouts mises à jour, rapports, utilisateurs. |
| [serveur-iso.md](serveur-iso.md) | ISO du serveur : LUKS2 + TPM, pare-feu, heure, sauvegarde/restauration. |
| [serveur-maj-audit.md](serveur-maj-audit.md) | Journal d'audit chaîné et mises à jour centralisées. |
| [serveur-web.md](serveur-web.md) | Interface web d'administration (mTLS, Argon2id, CSRF, charte v2). |
| [annuaire.md](annuaire.md) | Comptes locaux et annuaire (Active Directory, LDAP) : règles, réglage, messages. |
| [utilisateurs-borne-autonome.md](utilisateurs-borne-autonome.md) | Borne autonome : identifiant et PIN avant chaque transfert, badge en option (v2.17.0). |
| [lecteurs-badge.md](lecteurs-badge.md) | Lecteurs de badge ACR122U et ACR1252U : raisons, limites, essai final. |
| [installation-reseau.md](installation-reseau.md) | Installer les bornes par le réseau (HTTPS Boot), option décochée : risque, compatibilité d'un poste, procédure (v2.16.0). |
| [reseau-bornes.md](reseau-bornes.md) | Adresses des bornes par le SI ou par le serveur : DHCP, équipements autorisés, alertes, homologation. |
| [checkmk.md](checkmk.md) | Supervision du serveur par Checkmk : lecture seule, choix, protections, essais ; mise en place : manuel, §10.14. |
| [serveur-utilisateurs.md](serveur-utilisateurs.md) | Utilisateurs (identifiant/PIN, LDAPS), sites et modes, clés USB. |
| [serveur-iso-bornes.md](serveur-iso-bornes.md) | ISO des bornes personnalisées et téléchargées depuis le serveur. |
| [borne-en-ligne.md](borne-en-ligne.md) | Profil `en-ligne` de l'ISO borne, `barbacane-agent`, écrans identifiant/PIN. |
| [quarantaine.md](quarantaine.md) | Quarantaine côté serveur, optionnelle, désactivée par défaut. |
| [pin-administrateurs.md](pin-administrateurs.md) | PIN d'administration nominatifs des bornes en ligne (v2.6.0) : Console, cache haché, actions journalisées au nom de l'administrateur. |
| [commandes.md](commandes.md) | Actions par commande (`barbacane`) : chaque action, son écran et sa commande ; fichier de configuration du serveur. |
| [sauvegarde-planifiee.md](sauvegarde-planifiee.md) | Sauvegardes planifiées : supports, plan, alertes (v2.10.0). |
| [preregles.md](preregles.md) | Préréglages, comparaison avec les textes, état daté (v2.10.0). |
| [modele-incident.md](modele-incident.md) | Modèle de déclaration d'incident : 24 h, 72 h, un mois. |
| [etude-conformite-e1.md](etude-conformite-e1.md) | Étude E1 : conformité ANSSI, RGPD/CNIL, II 901, IGI 1300 ; écarts et questions ouvertes. |
| [etude-conformite-e2.md](etude-conformite-e2.md) | Étude E2 : NIS 2, ISO 27001, installation et configuration par une IA ; écarts et versions proposées. |
| [etude-conformite-e3.md](etude-conformite-e3.md) | Étude E3 : IGI 1300 et borne autonome hors ligne ; ce que peut le logiciel, ce qui dépend d'un agrément, ce qui revient à l'organisme. |
| [profils-borne.md](profils-borne.md) | Profils de la borne autonome (v2.12.0), dont « Préparation IGI 1300 » : ce qui est couvert, ce qui manque, ce qui revient à l'organisme. |
| [comptes-borne-autonome.md](comptes-borne-autonome.md) | Comptes administrateurs de la borne autonome : identifiant et PIN personnels, essais à faire. |
| [export-signe.md](export-signe.md) | Exports de la borne signés, numérotés et vérifiables, essais à faire. |
| [entree-seule.md](entree-seule.md) | Borne autonome réservée à l'entrée : ports et clés par rôle, fonctions retirées, essais à faire. |
| [moteurs-et-liste-blanche.md](moteurs-et-liste-blanche.md) | Deuxième antivirus facultatif, fichiers autorisés, règles YARA Forge. |
| [essais-2.12.0.md](essais-2.12.0.md) · [essais-2.14.0.md](essais-2.14.0.md) | Essais de la 2.12.0 et de la 2.14.0 sur le PVE. |
| [point-serveur-2026-11-21.md](point-serveur-2026-11-21.md) | Point du 21/11 : feuille de route par versions et architecture cible. |
| [comptes-administrateurs.md](comptes-administrateurs.md) | v2.2.0 : comptes de la Console (4 rôles), double validation, D13. |
| [journal-structure.md](journal-structure.md) · [journal-syslog.md](journal-syslog.md) · [journal-conservation.md](journal-conservation.md) | v2.3.0 : journal structuré, export Syslog RFC 5424 (remise « au moins une fois » depuis la v2.5.1), conservation et purges. |
| [cles-tpm.md](cles-tpm.md) | v2.4.0 : service des clés `barbacane-cles` (TPM 2.0), CA hors de la passerelle, cérémonie de la racine, PKI de production. |
| [chiffrement-bornes.md](chiffrement-bornes.md) | v2.5.0 : disque des bornes en ligne LUKS2/TPM, clé de secours chiffrée pour le serveur, page « Disques des bornes », S-08. |
| [reconnaissance-machine.md](reconnaissance-machine.md) | Borne réinstallée reconnue à sa puce TPM, proposée par la Console (v2.15.0). |
| [maj-serveur.md](maj-serveur.md) | v2.7.0 : mises à jour signées du serveur, retour automatique et retour demandé. |
| [roles-separes.md](roles-separes.md) | v2.11.0 : Liaison bornes et Console sous deux comptes. |
| [modules.md](modules.md) | v2.11.0 : modules du serveur à ajouter ou retirer. |
| [durcissement.md](durcissement.md) | v2.11.0 : verrouillage après échecs, contrôle d'intégrité (AIDE). |
| [plan-mcs.md](plan-mcs.md) | Plan de maintien en condition de sécurité (projet, délais à valider). |

## Ordre de lecture

- **Exploitant** : [Manuel Barbacane](../Barbacane-installation.pdf) ([source](../Barbacane-installation.md)), puis ce README → [borne-en-ligne.md](borne-en-ligne.md) → [serveur-iso.md](serveur-iso.md)
  (installation, sauvegarde) → [serveur-web.md](serveur-web.md) → [serveur-utilisateurs.md](serveur-utilisateurs.md)
  → [serveur-iso-bornes.md](serveur-iso-bornes.md) → [comptes-administrateurs.md](comptes-administrateurs.md)
  → [journal-syslog.md](journal-syslog.md) → [cles-tpm.md](cles-tpm.md) → [chiffrement-bornes.md](chiffrement-bornes.md)
  → [maj-serveur.md](maj-serveur.md)
  → [quarantaine.md](quarantaine.md).
- **Homologation** : [decisions.md](decisions.md) → [dossier-homologation.md](dossier-homologation.md)
  → [revue-conception-2026-11-19.md](revue-conception-2026-11-19.md) → [aipd.md](aipd.md)
  → [politique-certification.md](politique-certification.md) → tableau ci-dessous et preuves.
- **Développeur** : [../conception-barbacane-suite.md](../conception-barbacane-suite.md) →
  [protocole-agent.md](protocole-agent.md) → [serveur-socle.md](serveur-socle.md) →
  [serveur-maj-audit.md](serveur-maj-audit.md) → [serveur-web.md](serveur-web.md) → les autres.

## FAIT / PRÉVU par composant

« FAIT » = livré en v2.0.0 ou dans la version indiquée, fusionné avec CI locale verte ; la colonne preuve renvoie à
`docs/preuves/` quand une preuve de lab existe (sinon : tests automatiques du dépôt). « PRÉVU » =
encore à faire au 26/12/2026 ; ~~barré~~ = fait depuis, dans la version indiquée. La non-régression
de toute la suite sur la v2.5.1 : [2026-12-08-regression](../preuves/2026-12-08-regression/README.md).

| Composant | FAIT (v2.0.0) | Preuve | PRÉVU (fait depuis : barré) |
|---|---|---|---|
| PKI et passerelle mTLS ([serveur-socle.md](serveur-socle.md)) | PKI de TEST (racine/CA P-384, feuilles P-256), TLS 1.3 seul, certificat client obligatoire, CRL relue à chaque connexion, fail-closed ; CA administrateurs de test | tests `mtls.rs`, `enrolement.rs` | ~~clés dans le TPM, refus des certificats TEST en production, service PKI séparé, cérémonie de la racine~~ (v2.4.0) ; CRL de la racine et republication quotidienne automatique |
| Enrôlement, battement, heure ([protocole-agent.md](protocole-agent.md)) | jeton 1 h à usage unique, validation par empreinte, certificat 90 jours, renouvellement à mi-vie, mode dégradé | [QEMU en ligne](../preuves/2026-11-21-qemu-en-ligne/README.md) | ~~double validation des révocations massives~~ (v2.2.0) ; PostgreSQL |
| ISO serveur ([serveur-iso.md](serveur-iso.md)) | ISO durcie, LUKS2 scellé TPM (PCR 7), aucune route par défaut, ports du service et de l'enrôlement seuls ouverts, Podman sans root, sauvegarde/restauration (QEMU + swtpm 42/42) | [2026-11-20-serveur-iso](../preuves/2026-11-20-serveur-iso/qemu-serveur.txt) | machine physique avec TPM matériel et démarrage sécurisé, re-scellement (shim, `systemd-pcrlock`), ~~faillock, AIDE~~ (v2.11.0), GNSS/radio, ~~sauvegarde planifiée~~ (v2.10.0) et PostgreSQL |
| Audit et mises à jour ([serveur-maj-audit.md](serveur-maj-audit.md)) | audit chaîné SHA-384 + points de contrôle ECDSA P-384, `.bcu` vérifiés, plancher signé, routes `/maj/*` | tests du dépôt | ~~scellement quotidien~~ (v2.3.0), ~~clé d'audit dans le TPM~~ (v2.4.0) ; export automatique des empreintes, `chattr +a`, clé distincte pour le `.bcu` serveur, plancher étendu, diffusion par lot avec double validation |
| Interface web ([serveur-web.md](serveur-web.md)) | mTLS admin + Argon2id, rôles, CSRF, CSP, sans JS ; enrôlement, révocation, mises à jour, audit, Passages ; Supervision corrigée à 1280 px | [captures Jour/Nuit](../preuves/serveur-web/captures/audit-jour.png) | ~~TPM~~ (v2.4.0), ~~double validation~~ (v2.2.0), ~~page « Disques des bornes »~~ (v2.5.0) ; service systemd durci, pare-feu d'administration, comparaison aux exports d'audit, lecture de la fin du journal |
| Utilisateurs et clés USB ([serveur-utilisateurs.md](serveur-utilisateurs.md)) | modes par site, PIN Argon2id poivré, anti force brute, pseudonymisation, LDAPS (TLS 1.2 en option auditée), pages web ; côté borne : écrans identifiant/PIN, politique USB | [950 : 43 OK](../preuves/2026-11-21-borne-utilisateurs/campagne-v1-950.txt) (non-régression) | ~~secrets dans le TPM~~ (v2.4.0) ; rattachement aux rapports, ~~synchronisation périodique, comptes locaux~~ (v2.14.0), mode par borne, rôles de site ; LDAPS prouvé avec un Active Directory Samba, pas avec Windows Server |
| Borne en ligne ([borne-en-ligne.md](borne-en-ligne.md)) | profil `en-ligne`, `barbacane-agent`, pare-feu, page Serveur, mises à jour depuis le serveur ; ISO hors ligne identique à v1.0 | [profil en ligne](../preuves/2026-11-20-profil-en-ligne/README.md), [borne en ligne 2](../preuves/2026-11-20-borne-en-ligne-2/README.md), [QEMU en ligne](../preuves/2026-11-21-qemu-en-ligne/README.md) | ~~disque chiffré LUKS2/TPM et clé de secours~~ (v2.5.0) ; clé de la borne dans le TPM, session jointe aux rapports, captures des nouveaux écrans |
| PIN d'administration nominatifs ([pin-administrateurs.md](pin-administrateurs.md), v2.6.0) | PIN de 6 chiffres par compte administrateur/opérateur défini dans la Console, cache haché (Argon2id poivré, poivre dérivé du TPM) distribué aux bornes en ligne, PIN partagé refusé après la transition, verrous par administrateur et global, actions de la borne au journal d'audit nominatif | [notes v2.6.0](../notes-de-version/v2.6.0.md) | signature du cache par le serveur, rotation du poivre des bornes ; borne autonome : ~~PIN partagé~~, comptes nominatifs (v2.13.0) |
| Rapports de passage ([protocole-agent.md](protocole-agent.md) §10) | route `/rapport/passage` sans nom de fichier, file et rejeu de l'agent, page Passages | [QEMU en ligne](../preuves/2026-11-21-qemu-en-ligne/README.md) (analyse simulée), [950 : 43 OK](../preuves/2026-11-20-rapports-passage/campagne-v1-950.txt) | ~~rétention/purge~~ (v2.3.0) ; PostgreSQL, rapport d'analyse en échec, signature par la borne, analyse réelle de bout en bout |
| ISO des bornes ([serveur-iso-bornes.md](serveur-iso-bornes.md)) | remaster sur la vraie ISO en ligne (seule différence `parametres.conf`), page web, ISO serveur construite avec les ISO des bornes embarquées, enrôlement sans saisie en QEMU | [v2.0.0](../preuves/2026-11-21-v2.0.0/README.md) | — |
| Quarantaine ([quarantaine.md](quarantaine.md)) | option désactivée par défaut, double validation, AES-256-GCM, 30 jours, avertissement DR | tests du dépôt | ~~clé dans le TPM~~ (v2.4.0) ; chiffrement sur la borne pour une clé d'analyste hors serveur, envoi par l'agent, fichiers > 4 Mio |
| Deuxième antivirus et liste blanche ([moteurs-et-liste-blanche.md](moteurs-et-liste-blanche.md), v2.12.0) | raccord facultatif, aucun antivirus fourni en plus de ClamAV, YARA livré sans règle, YARA Forge au choix (v2.13.0) ; liste signée de fichiers autorisés par empreinte | [2026-12-25-v2.12.0](../preuves/2026-12-25-v2.12.0/borne.txt) | un vrai deuxième antivirus, gestion de la liste dans la Console |
| Homologation ([dossier-homologation.md](dossier-homologation.md)) | dossier, AIPD, politique de certification, décisions | — | décision de l'AH, produits agréés (chiffreur IP, disque, FIDO2/carte à puce, poste d'administration), cérémonie de la racine |
