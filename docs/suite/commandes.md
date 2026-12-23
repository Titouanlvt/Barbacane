# Actions d'administration : écran et commande (inventaire de la 2.9.0)

État du code au 23/12/2026 (v2.8.0). But : tout ce qu'un écran ou un menu permet doit aussi se faire par une commande
**sans question**, pour une personne, un script ou une IA extérieure ([E2 §5](etude-conformite-e2.md)). Aucune IA dans le produit.

**OUI** : une commande suffit. **PARTIEL** : une commande existe, il manque ce qui est noté. **NON** : écran ou menu seulement.
Manque commun aux commandes du serveur (§2) : résultat en texte (pas de JSON), codes de retour non documentés, simulation rare.

## 1. Poste de préparation (menu de l'Atelier)

FAIT en 2.9.0 : `systeme/barbacane executer ACTION` (manuel §3.6), et le menu lance ces mêmes actions.

| Action | Écran | État |
|---|---|---|
| `iso.creer`, `iso.etat`, `iso.arreter`, `iso.lister` | Créer une ISO | **OUI** |
| `usb.lister`, `usb.copier-iso` | Copier une ISO | **OUI** |
| `maj-borne.preparer`, `maj-borne.copier` | Mettre à jour | **OUI**, phrase de passe sur l'entrée standard |
| `maj-serveur.preparer`, `maj-borne.plancher` | — | **OUI**, absentes du menu |
| `cle.etat`, `cle.creer`, `cle.copier` | Clé de signature | **OUI**, création réservée à une personne |
| `kit.creer`, `kit.copier` | Poste sans Internet | **OUI** |
| cérémonie de la racine | — | par `ceremonie-racine.sh` seulement : deux personnes, poste hors ligne |

## 2. Serveur (Console web, console locale)

Les commandes se lancent à la console du serveur, avec `sudo` : il n'y a pas d'accès SSH, et cela reste ainsi.

| Action proposée | Écran | Commande aujourd'hui | État | Manque |
|---|---|---|---|---|
| `serveur.etat` | console au démarrage | `barbacane-serveur-etat` | **OUI** | |
| `borne.lister` | Parc | `barbacane-registre supervision` | **OUI** | |
| `borne.jeton`, `borne.demandes`, `borne.valider`, `borne.refuser`, `borne.revoquer` | Enrôlement | `barbacane-registre` | **OUI** | |
| `borne.maj-plancher`, `maj-deposer`, `maj-diffuser`, `maj-etat` | Mises à jour | `barbacane-registre` | **OUI** | |
| `borne.iso` (ISO personnalisée) | ISO des bornes | `barbacane-iso-borne` | **PARTIEL** | à enchaîner à la main avec `jeton` |
| `serveur.maj-verifier`, `maj-appliquer`, `maj-revenir`, `maj-etat` | — | `barbacane-maj-serveur` | **OUI** | absent de la Console |
| `serveur.sauvegarder`, `verifier`, `restaurer` | — | `barbacane-sauvegarde` | **OUI** | planification : 2.10.0 |
| `serveur.premier-administrateur`, certificats | — | `barbacane-pki` | **OUI** | |
| `compte.*` (créer, rôle, certificat, retirer) | Comptes | — | **NON** | double validation à garder |
| `site.mode`, `site.entree` | Sites | — | **NON** | double validation à garder quand elle est exigée |
| `cle-usb.lister`, `enroler`, `retirer` | Clés Barbacane | — | **NON** | |
| `utilisateur.*` (synchroniser, PIN, déverrouiller) | Utilisateurs | — | **NON** | le PIN ne passe jamais en argument |
| `pin-borne.*` | PIN des bornes | — | **NON** | personnel : chacun pose le sien |
| `journal.lister`, `exporter`, `verifier`, `syslog` | Journal | `barbacane-audit` | **PARTIEL** | réglage Syslog dans la Console seulement |
| `passage.lister` | Passages | — | **NON** | données personnelles : droit et trace à garder |
| `quarantaine.*`, `disque.*` (clé de secours) | Quarantaine, Disques | — | **NON** | double validation à garder |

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
3. 2.10.0, `barbacane` sur le serveur : d'abord les commandes qui existent, puis `site.*`, `cle-usb.*`, `utilisateur.*`.
4. `compte.*`, `quarantaine.*`, `disque.*` : après décision, car elles touchent à la double validation.
