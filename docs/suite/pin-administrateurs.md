# PIN d'administration nominatifs des bornes en ligne (v2.6.0, 01/12/2026)

Borne autonome : [comptes-borne-autonome.md](comptes-borne-autonome.md).

Remplace, sur les bornes **en ligne**, le PIN d'administration unique et partagé de la borne par un
**PIN personnel de 6 chiffres par compte de la Console** (`comptes-administrateurs.md`). Chaque action
faite sur une borne est inscrite au journal d'audit du serveur **au nom de l'administrateur**. Écart
« compte partagé » de l'étude E1 (§2.2, R1/R5) traité pour l'administration locale des bornes en ligne.
Choix pris par Claude, à valider : `decisions.md`, entrée du 01/12/2026 (v2.6.0).

Code : `serveur/protocole/src/administration.rs` (messages, empreinte), `serveur/cles` (poivre des
bornes), `serveur/web/src/{comptes,admin_comptes,pages_comptes}.rs` (Console),
`serveur/passerelle/src/pins_admin.rs` (liste, cache, événements), `borne/agent/src/pins.rs`,
`borne/admind/src/nominatif.rs`, `borne/client/src/admin_ui.rs`.

## 1. Architecture

```
 Console (compte + mot de passe)          passerelle (mTLS bornes)              borne en ligne
 « Mon PIN de borne » ──▶ comptes.json ──▶ administrateurs/pins-bornes.json ──▶ agent ──▶ pins-administrateurs.json
   empreinte = Argon2id(PIN, sel,           (liste publiée, version)          /administration/pins   │ (cache, 0600)
     secret = poivre des bornes)                     │                                                  ▼
                                    service des clés : poivre des bornes                admind : identifiant + PIN
                                    = HMAC(poivre des PIN scellé dans le TPM)           → session au nom de l'administrateur
 journal d'audit ◀── administration_borne ◀── /administration/evenement ◀── agent ◀── file admin-*.json (admind)
```

- **Aucun PIN n'est conservé ni transmis** : la Console calcule l'empreinte au moment où le titulaire
  choisit son PIN puis l'oublie ; le serveur et les bornes ne connaissent que des empreintes.
- **Empreinte** : Argon2id (64 Mio, 3 passes, 1 voie, RFC 9106 2e choix) du PIN avec un **sel de
  16 octets propre à chaque PIN** et comme *secret* Argon2 le **poivre des bornes**. Le poivre des
  bornes est dérivé (HMAC-SHA256, étiquette fixe) du **poivre des PIN scellé dans le TPM** du serveur
  par le service `barbacane-cles` (opération `poivre-pins-bornes`, sockets « console » et
  « passerelle » seulement) : le poivre des PIN des utilisateurs ne sort jamais du service.
- **Même calcul** côté Console et côté borne (`empreinte_pin`), comparaison en temps constant.

## 2. Rôles autorisés à administrer une borne

| Rôle (Console) | Administre une borne en ligne | Raison |
|---|:-:|---|
| Administrateur | ✔ | droit « Exploiter » de la matrice §2 de `comptes-administrateurs.md` |
| Opérateur | ✔ | même droit « Exploiter » : l'administration locale d'une borne (enrôlement de clés, limites, mises à jour signées, jeton, arrêt) est de l'exploitation du parc |
| Auditeur | — | lecture seule : n'agit jamais sur le parc |
| Lecture seule | — | idem |

Un compte figure dans le cache s'il est **actif**, a un **certificat lié** (non révoqué) et non expiré,
un rôle **administrateur ou opérateur** et un PIN défini. Toute autre situation l'en retire
(désactivation, suppression, rétrogradation, révocation ou expiration du certificat, PIN retiré).

## 3. Console

| Action | Qui | Garde-fous |
|---|---|---|
| Définir ou changer **son** PIN (« Mon PIN de borne », lien sous le nom du compte) | administrateur, opérateur (route `Exploiter`) | **mot de passe de la Console exigé** (en plus du certificat de la session), échecs comptés avec ceux de la connexion (5 → 15 min, doublé) ; exactement 6 chiffres, ni suite (123456, 987654) ni chiffre répété ; différent de l'actuel ; nouveau sel ; jamais affiché ni journalisé |
| Retirer **son** PIN | administrateur, opérateur | sens sûr, sans mot de passe |
| Retirer le PIN d'**un autre** compte (page Comptes) | administrateur | sens sûr, sans double validation |

**Double validation** : non retenue pour le PIN. Un PIN est un secret personnel que seul son titulaire
choisit (personne d'autre ne le connaît : il n'y a pas de remise) ; la double validation porte déjà
sur ce qui rend un compte capable d'administrer (création, élévation, réactivation, certificat).
Le retrait va dans le sens sûr.

Journal (acteur `web:<compte>`) : `pin-borne-defini`, `pin-borne-refuse`, `pin-borne-verrouille`,
`pin-borne-retire:<compte>`.

**Liste publiée** : `<registre>/administrateurs/pins-bornes.json` (0600), réécrite à chaque écriture
de la base des comptes (et au démarrage de la Console) ; `version_cache` (gardée dans `comptes.json`)
croît à chaque changement de son contenu.

**Serveur réinstallé puis restauré (v2.14.0)** : le poivre n'est pas dans la sauvegarde, les anciens PIN ne valent plus rien. Au démarrage, la
Console le voit (repère du poivre dans `administrateurs/pins-repere.json`), les retire de la liste publiée et les marque « à refaire » :
tableau de bord, page Comptes, « Mon PIN de borne ». Une borne neuve reste donc en `transition` jusqu'au premier PIN refait, au lieu de
passer en `nominatif` avec des PIN que personne ne peut saisir. Journal : `pins-bornes-a-refaire:<nombre>`.

## 4. Distribution et cache sur la borne

- L'agent demande le cache après **chaque battement accepté** (`POST /administration/pins`, 60 s) :
  **une révocation atteint une borne connectée en une minute environ**.
- Cache : `version_cache`, `heure_serveur`, `valide_jusqua` (= heure du serveur + **7 jours**),
  poivre des bornes, **32 entrées au plus** (les PIN définis le plus récemment ; identifiant, sel,
  empreinte). Schéma strict (identifiants, longueurs, doublons, validité ≤ 30 jours).
- L'agent garde le cache dans `/var/lib/barbacane-agent/pins-administrateurs.json` (0600) s'il n'est
  **pas plus ancien** que l'enregistré ; admind retient aussi la version la plus récente vue et
  ignore un cache plus ancien (aucune connexion nominative alors).
- **Borne déconnectée** : le dernier cache reste valable jusqu'à `valide_jusqua` (il est prolongé une
  fois par jour tant que la liaison existe) ; au-delà, **aucune connexion nominative** n'est possible
  (message « PIN nominatifs périmés… rétablissez la liaison »). La borne continue de servir les
  utilisateurs (analyse) ; seul le mode administrateur est fermé. Recours : rétablir la liaison, ou
  réinstaller la borne.

## 5. Borne : modes du PIN

| Mode | Quand | Connexion |
|---|---|---|
| `partage` | **borne hors ligne (v1)** | PIN partagé de la borne, **inchangé** (premier PIN choisi au premier démarrage, `--set-pin`) |
| `transition` | borne en ligne, aucun PIN nominatif encore reçu (serveur 2.4/2.5 ou cache vide) | PIN partagé ; chaque action est rapportée au serveur au nom de `pin-partage` |
| `nominatif` | dès le **premier cache non vide** reçu — **définitif** (marque `pins-nominatifs`) | identifiant du compte de la Console + PIN de 6 chiffres ; **l'empreinte du PIN partagé est effacée** : l'ancien PIN est refusé, même si le cache redevient vide |

Écran (charte v1) : en mode nominatif, « Mode administrateur » demande d'abord l'identifiant (clavier
virtuel, texte visible), puis le PIN (masqué) ; le menu affiche « Connecté : <identifiant> » et le
bouton « Changer le PIN » disparaît (changement dans la Console seulement ; l'opération `set_pin`
est refusée par admind).

**Verrouillages** (état persistant, `/var/lib/barbacane/admin/`) :

- **par administrateur** : 5 échecs → identifiant verrouillé 15 min, doublé à chaque échec suivant
  (6 fois au plus) ; les autres administrateurs gardent l'accès ;
- **global** : 10 échecs, tous identifiants confondus (inconnus compris) → mode administrateur
  verrouillé 15 min, doublé ;
- identifiant inconnu : calcul Argon2id factice (même durée), compté dans le verrou global ;
  message identique (« identifiant ou PIN incorrect »).

## 6. Actions au nom de l'administrateur

- admind ouvre la session au nom de l'administrateur ; **chaque opération** faite avec le jeton
  (y compris refusée, et la déconnexion) et **chaque tentative de connexion** produit un événement
  `{identifiant unique, heure de la borne, administrateur, action, réussite|échec}` déposé dans la
  file de l'agent (`admin-<ns>-<uuid>.json`, 1000 au plus) et dans le journal local de la borne.
- Administrateur rapporté : l'identifiant du compte, `pin-partage` (transition) ou **`inconnu`**
  (identifiant absent du cache : la saisie n'est jamais transmise, elle pourrait contenir un PIN).
- L'agent revalide chaque événement (schéma strict) et l'envoie (`POST /administration/evenement`) ;
  la passerelle l'inscrit au journal d'audit (`administration_borne`, schéma 4 : borne, administrateur,
  action, résultat, heure de la borne) ; un rejeu (même identifiant) est accusé sans nouvelle ligne.
- **File pleine** (serveur injoignable longtemps) : aucune nouvelle connexion (pas d'action sans
  trace) ; les événements restent jusqu'au retour du serveur.

## 7. Migration 2.4/2.5 → 2.6.0 et transition

1. **Serveur** : nouvelle Console 2.6.0 ; au démarrage elle publie la liste (vide). `comptes.json`
   est relu tel quel (champs nouveaux facultatifs) et réécrit au format 2.6.0 ; journal d'audit :
   lignes de schéma 4 à la suite des lignes de schéma 3 (vérification de bout en bout inchangée).
2. **Ordre** : le serveur **avant** les bornes. Une borne 2.6.0 face à un serveur 2.4/2.5 reste en
   transition et garde ses événements en file (route inconnue du serveur) : au-delà de 1000, plus de
   connexion jusqu'à la mise à jour du serveur.
3. **Bornes** : mise à jour 2.6.0 (admind, agent, interface). Tant qu'aucun PIN nominatif n'est
   publié, elles restent en **transition** (PIN partagé accepté, actions rapportées `pin-partage`).
4. **Distribution** : chaque administrateur et opérateur définit son PIN dans la Console. Au premier
   cache non vide, chaque borne connectée passe en mode nominatif et **refuse l'ancien PIN partagé**.
   Conseil : faire définir les PIN par tous les administrateurs concernés **avant** de mettre à jour
   les bornes d'un site, puis vérifier dans le journal d'audit qu'aucune action `pin-partage`
   n'apparaît plus.
5. **Retour arrière** : la Console 2.4/2.5 refuse la base des comptes 2.6.0 (champs inconnus, jamais
   en silence) : restaurer la sauvegarde. Une borne revenue en 2.5 n'a plus de PIN partagé (effacé) :
   `barbacane-admind --set-pin` à la console locale, ou réinstallation.

Preuve : `tests/serveur/migration-v260.sh` (vrais binaires 2.4.0 et 2.6.0 sur les mêmes fichiers).

## 8. Analyse de sécurité et limites

| Menace | Mesure | Reste |
|---|---|---|
| Vol de la base des comptes ou de la liste | empreintes poivrées : sans le poivre des bornes (dérivé du TPM), aucune attaque hors ligne | — |
| Vol d'une borne en ligne | disque chiffré (2.5.0) ; cache limité à 32 empreintes valables 7 jours | **le poivre des bornes est sur la borne** (sans quoi elle ne pourrait pas vérifier hors liaison) : un attaquant qui lit le disque peut essayer les 10⁶ PIN (Argon2id 64 Mio : quelques dizaines d'heures-cœur). **Procédure** : à la perte d'une borne, faire changer les PIN de tous les comptes du cache (`decisions.md`) |
| Agent compromis (réseau) | l'agent ne voit jamais de PIN ; admind revalide le cache et refuse un cache plus ancien | un agent compromis pourrait déposer un faux cache ; il faut en plus la présence physique à la borne ; signature du cache par le serveur : à étudier (2.11, rôles séparés) |
| Administrateur révoqué | retiré au battement suivant (≈ 1 min) | borne déconnectée : jusqu'à 7 jours |
| Essais de PIN sur la borne | verrou par administrateur (5) et global (10), progressifs, persistants | — |
| Rejeu d'événement | identifiant unique, retenu côté serveur (20 000 derniers) | — |

## 9. Preuves

| Test / banc | Ce qui est prouvé |
|---|---|
| `barbacane-protocole` `administration::tests` | 6 chiffres, politique, empreinte salée et poivrée, cache et événement stricts, poivre masqué au débogage |
| `barbacane-cles` `tests/service.rs` | poivre des bornes dérivé, identique console/passerelle, refusé aux rôles syslog et racine |
| `barbacane-web` `comptes::tests::liste_des_pins_de_borne`, `tests/comptes.rs::pin_de_borne_defini_publie_et_retire` | rôles autorisés, version croissante, révocation par désactivation/rétrogradation/certificat ; mot de passe exigé, politique, empreinte vérifiée, aucun PIN en clair, journal |
| `barbacane-agent` `tests/passerelle.rs::pins_administrateurs_et_evenements` | vraie passerelle : cache distribué, vérifiable avec le poivre reçu, révocation propagée, événement nominatif au journal, rejeu sans doublon, événement non conforme mis de côté |
| `barbacane-admind` `tests::pin_nominatif_*` | transition, passage définitif au mode nominatif, ancien PIN refusé, actions au nom de l'administrateur, révocation, cache plus ancien ignoré, cache périmé, verrous par administrateur et global, aucun PIN écrit |
| `tests/serveur/migration-v260.sh` | migration 2.4.0 → 2.6.0 (serveur et borne, vrais binaires) |
| `tests/serveur/qemu-pins.sh` (banc serveur QEMU) | ISO serveur installée, TPM : Console, distribution, retrait et désactivation propagés, audit nominatif |
| `tests/iso/qemu-chiffrement.sh` avec `PINS_ESSAI` (banc borne QEMU) | borne en ligne installée : transition, ancien PIN refusé, PIN nominatifs, PIN révoqué refusé, verrouillage, actions au journal du serveur |
