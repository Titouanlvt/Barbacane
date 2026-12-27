# Actions d'administration : écran et commande (inventaire de la 2.10.0)

État du code au 24/12/2026 (v2.10.0). But : tout ce qu'un écran ou un menu permet doit aussi se faire par une commande
**sans question**, pour une personne, un script ou une IA extérieure ([E2 §5](etude-conformite-e2.md)). Aucune IA dans le produit.

**OUI** : une commande suffit. **PARTIEL** : une commande existe, il manque ce qui est noté. **NON** : écran ou menu seulement.
Poste de préparation et serveur suivent les mêmes règles : `--simuler`, `--json`, mêmes codes de retour (manuel §3.6).

## 1. Poste de préparation (menu de l'Atelier)

FAIT en 2.9.0 : `systeme/barbacane executer ACTION` (manuel §3.6), et le menu lance ces mêmes actions.

| Action | Écran | État |
|---|---|---|
| `iso.creer`, `iso.etat`, `iso.arreter`, `iso.lister` | Créer une ISO | **OUI** |
| `usb.lister`, `usb.copier-iso` | Copier une ISO | **OUI** |
| `maj-borne.preparer`, `maj-borne.copier` | Mettre à jour | **OUI**, phrase de passe sur l'entrée standard |
| `maj-serveur.preparer`, `maj-serveur.copier` | Mettre à jour, Le serveur | **OUI**, phrase de passe sur l'entrée standard |
| `export.verifier` | Vérifier un export | **OUI**, lecture seule |
| `maj-borne.plancher` | — | **OUI**, absente du menu |
| `configuration.exemple`, `verifier` | — | **OUI**, voir §2.2 ; `verifier` contrôle ici le fichier seul |
| `cle.etat`, `cle.creer`, `cle.copier` (`--pour bornes` ou `serveur`) | Clé de signature | **OUI**, création réservée à une personne |
| `kit.creer`, `kit.copier` | Poste sans Internet | **OUI** |
| cérémonie de la racine | — | par `ceremonie-racine.sh` seulement : deux personnes, poste hors ligne |

## 2. Serveur (Console web, console locale)

FAIT en 2.10.0 : `sudo barbacane` à la console du serveur. Il n'y a pas d'accès SSH, et cela reste ainsi.
Sans argument : les étapes de la mise en service, une par une. Avec `chercher` ou `executer` : les actions ci-dessous, sans question.

### 2.1 Actions

| Action | Écran | État |
|---|---|---|
| `serveur.etat`, `cle-secours`, `heure`, `source-heure` | guide de premier démarrage | **OUI**, clé de secours réservée à une personne |
| `serveur.maj-cle`, `maj-verifier`, `maj-appliquer`, `maj-revenir`, `maj-etat` | page Serveur (sauf retour arrière) | **OUI** |
| `configuration.exemple`, `controler`, `verifier`, `appliquer` | — | **OUI**, voir §2.2 |
| `serveur.integrite`, `integrite-accepter` (v2.11.0) | alerte dans la Console | **OUI**, acceptation à la console du serveur seulement |
| `module.lister`, `ajouter`, `retirer` (v2.11.0) | page Serveur, carte Modules | **OUI** ; `ajouter` et `retirer` avant l'ouverture de la Console seulement |
| `prereglage.apercu`, `appliquer`, `comparer` | Réglages et textes | **OUI** ; `appliquer` avant l'ouverture de la Console seulement |
| `sauvegarde.*` : supports, plan, lancer, vérifier, restaurer | page Serveur (plan, lancer) | **OUI** ; vérifier et restaurer : une personne, avec la clé du coffre |
| `pki.demandes`, puis signature hors ligne, `deposer`, `premier-administrateur` | guide de premier démarrage | **OUI**, premier compte réservé à une personne |
| `borne.lister`, `jeton`, `demandes`, `valider`, `refuser`, `revoquer`, `maj-*` | Parc, Enrôlement, Mises à jour | **OUI** ; le jeton ne s'affiche qu'à l'écran, devant une personne |
| `site.lister`, `mode`, `entree` ; `cle-usb.lister`, `enroler`, `retirer` | Sites, Clés Barbacane | **OUI** |
| `utilisateur.lister`, `creer`, `renommer`, `supprimer`, `lier`, `delier`, `deverrouiller`, `pin` | Utilisateurs | **OUI**, PIN réservé à une personne |
| `annuaire.etat`, `essayer`, `synchroniser` | Annuaire | **OUI** ([annuaire](annuaire.md)) |
| `reseau.etat`, `autoriser`, `retirer` | page Serveur, Réseau des bornes | **OUI** ([réseau des bornes](reseau-bornes.md)) |
| `reseau.regler` | page Serveur, Réseau des bornes | **OUI**, avant l'ouverture de la Console seulement |
| `annuaire.configurer`, `arreter` | Annuaire | **OUI**, avant l'ouverture de la Console seulement |
| `installation.etat`, `fermer`, `desactiver`, `certificat` (v2.16.0) | Serveur, Installation des bornes | **OUI** ([installation par le réseau](installation-reseau.md)) |
| `installation.activer --accepter-risque`, `ouvrir` (v2.16.0) | Serveur, Installation des bornes | **OUI**, avant l'ouverture de la Console seulement |
| `checkmk.etat`, `essayer` (v2.15.0) | Serveur, Supervision par Checkmk | **OUI** ([checkmk](checkmk.md)) |
| `checkmk.configurer`, `arreter` (v2.15.0) | Serveur, Supervision par Checkmk | **OUI**, avant l'ouverture de la Console seulement |
| `journal.verifier`, `conservation.etat` | Journal | **OUI** |
| `compte.seul` | — | **OUI**, une personne : voir [comptes](comptes-administrateurs.md) §3.1 |

Restent volontairement dans la Console, parce qu'une commande sauterait un contrôle :

| Action | Raison |
|---|---|
| comptes, rôles, certificats d'administrateur | double validation |
| durée de conservation, export Syslog, annuaire, adresses des bornes, lecture par Checkmk, plan de sauvegarde après l'ouverture de la Console | double validation |
| quarantaine, clé de secours d'une borne | double validation |
| consultation des passages | données personnelles : droit et trace nominative |
| PIN de borne d'un administrateur | personnel : chacun pose le sien |
| ISO personnalisée d'une borne | construite dans le conteneur de la Console |

### 2.2 Fichier de configuration

Un fichier TOML décrit les réglages d'un serveur : responsable, préréglage, source d'heure, conservation, sauvegarde, sites, clés USB.
Il ne contient **aucun secret**. Une IA extérieure ou un script peut l'écrire ; une **personne** le relit et l'applique.

```
sudo barbacane executer configuration.exemple                                              modèle commenté
sudo barbacane executer configuration.verifier  --fichier usb:serveur.toml                 changements et empreinte
sudo barbacane executer configuration.appliquer --fichier usb:serveur.toml --confirmer EMPREINTE
```

- « Changements et empreinte » : sur le **serveur** seulement, qui connaît ses réglages actuels. Sur le poste de préparation,
  `configuration.verifier` contrôle les valeurs du fichier, avant l'ISO.
- Un site en `identification` ou en `authentification` demande des comptes, absents du fichier : les deux contrôles le disent
  (`a_prevoir`). Les créer (`utilisateur.creer`, puis `utilisateur.pin`) ou relier un [annuaire](annuaire.md).
- `usb:` désigne la clé USB branchée : elle est montée en lecture, puis démontée.
- Un champ inconnu ou une valeur hors limites fait refuser tout le fichier. Ce qui est absent n'est pas changé.
- L'empreinte lie l'accord au texte relu : si le fichier change entre-temps, il est refusé.
- Le fichier peut aussi être mis dans l'ISO du serveur : `iso.creer … --configuration serveur.toml`, contrôlé avant la construction.
  Il n'est **pas** appliqué tout seul : le guide de premier démarrage le propose. Sur le serveur, il est dans
  `/etc/barbacane-serveur/configuration.toml` : donner ce chemin à `--fichier`, sans clé USB.
- Une fois la Console ouverte, ce qui demande une double validation (préréglage, conservation, sauvegarde) y est renvoyé.

## 3. Borne

La borne n'a volontairement ni accès distant, ni terminal, ni clavier : une commande n'y serait lancée par personne.

| Réglage | Écran | Sans question aujourd'hui | Proposition |
|---|---|---|---|
| limites d'analyse, thème, animations, clés de sortie enrôlées | Administration | **NON** | valeurs de départ fournies à `iso.creer`, inscrites dans l'ISO |
| premier PIN | Administration | **NON** | reste choisi sur la borne par une personne : jamais dans une ISO |
| mise à jour | Mettre à jour | paquet signé sur clé USB, ou diffusé par le serveur | rien à ajouter |
| export, redémarrage, arrêt | Administration | **NON** | sur place, inchangé |

## 4. Deux écarts de l'étude E2 traités avec l'inventaire

- **C1, nom de la personne** : FAIT. L'audit inscrit `admin:<compte>`, d'après l'identité de connexion gardée par le noyau
  (`/proc/self/loginuid`), que ni `sudo` ni le passage sous `barbacane-svc` ne changent. L'ISO ne crée qu'un compte,
  `barbadmin` : pour une trace nominative, un compte système **par personne** reste à créer.
- **C2, antivirus périmé** : FAIT. Âge dans Parc et `barbacane-registre supervision`, alerte au-delà de 7 jours, comme sur la
  borne. L'agent annonce la date de publication de la base, et non celle du fichier (une ISO ancienne paraissait à jour).

## 5. Forme retenue

```
barbacane chercher "créer une ISO"                         l'action, ses options, un exemple
barbacane executer iso.creer --type autonome --simuler     ce qui sera fait, sans rien changer
barbacane executer iso.creer --type autonome --json        lance, résultat structuré
```

- Actions de la liste seulement, jamais de code libre. Le menu lance les mêmes actions : une seule logique, un seul jeu d'essais.
- `barbacane` sans argument ouvre le menu, comme aujourd'hui sur le poste sans Internet.
- Aucun secret en argument ni dans le résultat : lu sur l'entrée standard ou saisi au clavier.
- Une action qui efface ou révoque exige `--confirmer` avec le nom exact de la cible (disque, borne).
- Les contrôles des écrans restent les mêmes, double validation comprise ; aucune option ne les saute.

## 6. Ordre de travail proposé

1. C1 et C2 : FAIT.
2. `barbacane` sur le poste de préparation : `iso.*`, `usb.*`, `kit.*`, `maj-*`, menu branché dessus : FAIT.
3. 2.10.0, `barbacane` sur le serveur (§2) : FAIT.
4. `compte.*`, `quarantaine.*`, `disque.*` : restent dans la Console, car elles touchent à la double validation.
