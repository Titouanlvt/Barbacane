# Mises à jour signées du serveur et retour arrière (v2.7.0)

Le serveur se met à jour **hors ligne**, par un paquet signé apporté sur un support ; une mise à jour
qui échoue, ou qu'une coupure de courant interrompt, est **annulée seule** ; l'administrateur peut aussi
**revenir** à la version précédente. Outil : `barbacane-maj-serveur` (crate `serveur/maj-serveur`), en
root sur la console du serveur. Choix de Claude à valider : [decisions.md](decisions.md) (22/12/2026, v2.7.0).

## 1. Clés

La clé de signature des mises à jour du **serveur** est **distincte** de celle des bornes (l'outil et la
construction de l'ISO refusent la même) : le vol de l'une n'ouvre pas l'autre parc. La clé secrète ne
quitte pas le poste hors ligne.

```
minisign -G -p maj-serveur.pub -s maj-serveur.key        # une fois, sur le poste hors ligne
```

La clé publique arrive sur le serveur par l'ISO (`build-iso-serveur.sh --cle-maj-serveur FICHIER` ; avec le menu
de l'Atelier : fichier `~/cles-barbacane/maj-serveur.pub`) ou par
`sudo barbacane-maj-serveur cle FICHIER.pub`, **une seule fois** : ensuite, seul un paquet signé avec
l'ancienne clé peut la remplacer (`--nouvelle-cle` à la préparation).

## 2. Préparer un paquet (poste hors ligne)

À partir de l'ISO d'installation de la nouvelle version : le paquet contient exactement ses fichiers.

```
serveur/maj/barbacane-maj-serveur-prepare --cle maj-serveur.key --iso barbacane-serveur.iso \
    --donnees-lisibles 2.6.0 --sortie DOSSIER
```

- Produit `barbacane-serveur-N.bms` (tar.zst) et `.bms.minisig` ; N = date, croissant.
- `--donnees-lisibles A.B.C` : plus ancienne version capable de lire les données écrites par celle-ci.
  **À vérifier à chaque version** (schéma du registre, des comptes, du journal). Défaut prudent : la
  version du paquet, un retour restaure alors les données du jour de la mise à jour.
- `--depuis A.B.C` : plus ancienne version de départ. `--avec-iso-bornes`, `--sans-paquets` : voir `--help`.

## 3. Mettre à jour (console du serveur, root)

Faire d'abord une sauvegarde (`barbacane-sauvegarde`, [serveur-iso.md](serveur-iso.md)), puis :

```
mount -o ro /dev/sdX1 /mnt
barbacane-maj-serveur verifier  /mnt/barbacane-serveur-N.bms     # ne change rien
barbacane-maj-serveur appliquer /mnt/barbacane-serveur-N.bms
barbacane-maj-serveur etat
```

| Étape | Ce qui se passe | En cas d'échec |
|---|---|---|
| Vérification | copie du paquet, signature de la copie, usage et version signés, manifeste, empreintes, emplacements admis, version strictement croissante, espace disque | refus, services jamais arrêtés |
| Sauvegarde | arrêt des services, archive du logiciel, de la configuration, du registre, du journal et du magasin de clés | services relancés, rien de modifié |
| Installation | paquets Debian (sans aucune source réseau), fichiers, configuration rendue avec les réglages du serveur | **retour automatique** |
| Contrôle | pare-feu, service des clés (TPM), passerelle et Console à l'écoute avec la bonne image, registre, journal d'audit intègre, paquets interdits | **retour automatique** |

Un redémarrage est demandé quand le noyau ou une bibliothèque a changé. Pendant l'opération, les bornes
gardent leurs rapports en file et les renvoient ensuite.

**Coupure de courant** : `barbacane-maj-serveur-reprise.service` annule l'opération au démarrage suivant.

## 4. Revenir à la version précédente

```
barbacane-maj-serveur revenir --confirmer
```

- Une seule version précédente est gardée. Les **données actuelles sont conservées** (bornes enrôlées,
  révocations, comptes, journal) si l'ancienne version sait les lire.
- Sinon l'outil refuse et l'explique ; `--restaurer-donnees` remet celles du jour de la mise à jour. **Une
  borne révoquée depuis redevient acceptée** : refaire les révocations aussitôt. Les données récentes
  sont gardées à part (`/var/lib/barbacane-serveur/maj-serveur/apres-N/`).
- Les paquets Debian **ne sont pas rétrogradés** (cela réintroduirait des failles corrigées). Les
  certificats déposés depuis la mise à jour ne sont pas touchés.

## 5. Première mise à jour d'un serveur 2.6.0

La 2.6.0 ne connaît pas encore les paquets signés. Vérifier l'empreinte SHA-256 de l'ISO 2.7.0 sur un
autre poste, puis, une seule fois :

```
mount -o ro /dev/sr0 /mnt
bash /mnt/barbacane/amorcer-maj.sh /chemin/maj-serveur.pub
```

puis §3 avec le paquet 2.7.0. Un serveur plus ancien passe d'abord par la 2.6.0.

## 6. Traces

Chaque mise à jour, échec, reprise ou retour est inscrit au journal d'audit : événement
`administration`, acteur `maj-serveur`, action `maj-serveur:RÉSULTAT:LOGICIEL:N`. L'événement existait
déjà : le journal reste lisible par la version précédente. Exception : revenu en **2.6.0**, l'outil
d'audit de cette version ne sait pas l'écrire (avertissement à l'écran, retour effectué).
`barbacane-serveur-etat` (console) affiche la version, le retour possible et toute opération interrompue.

## 7. Revue de sécurité

| Point | Mesure |
|---|---|
| Paquet modifié, ou support qui change entre contrôle et usage | la signature est vérifiée sur les octets copiés sur le disque du serveur ; rien n'est lu avant |
| Paquet de borne ou plancher présenté au serveur | clé distincte, usage dans le commentaire signé **et** dans le manifeste |
| Ancien paquet rejoué | version strictement croissante, logiciel jamais plus ancien ; seul root revient en arrière, vers la version gardée |
| Archive piégée (`..`, liens, setuid, bombe) | types et emplacements en liste blanche, tailles bornées, empreintes, fichiers non listés refusés |
| Coupure à n'importe quel moment | `en-cours.json` écrit avant la première modification, effacé en dernier ; retour rejouable |
| Sauvegardes d'avant mise à jour | dossier 0700, disque chiffré ; clés du TPM inutilisables hors de cette machine ; exclues de `barbacane-sauvegarde` |
| Deux opérations à la fois | verrou exclusif |

**Limites** : l'anti-retour repose sur un fichier du serveur (root peut le modifier, comme tout le reste) ;
aucune double validation (action locale de root) ; un paquet Debian à moitié installé n'est pas
rétrogradé, seul `dpkg --configure -a` est rejoué. Le lancement depuis la Console (§9) demande, lui, une double validation.

## 8. Preuves

`serveur/maj-serveur/tests/maj.rs` (échec forcé à chaque étape, mort du programme pendant l'installation
puis pendant le retour, paquets refusés, rotation de clé) ; `tests/serveur/qemu-maj.sh` (serveur 2.6.0
installé depuis son ISO, TPM logiciel) ; résultats dans les [notes de la v2.7.0](../notes-de-version/v2.7.0.md).

## 9. Depuis la Console (v2.10.0)

Page **Serveur → Mise à jour du serveur**, réservée aux administrateurs :

1. **Déposer** le paquet `.bms` et sa signature `.minisig`.
2. Le serveur le recopie hors de portée de la Console, **contrôle la signature et la version**, puis affiche la version proposée.
3. Un administrateur **demande** la mise à jour ; un second **valide** (ou le mot de passe est redemandé, en mode administrateur seul).
4. La Console et la Liaison bornes s'arrêtent quelques minutes. Se reconnecter ensuite : la page Serveur montre le résultat.

| Risque | Mesure |
|---|---|
| Console compromise qui dépose un faux paquet | seule la clé publique `maj-serveur.pub`, gardée par root, fait foi ; la Console ne peut pas la changer |
| Paquet changé entre le contrôle et l'installation | copie dans un dossier de root ; la demande porte l'empreinte SHA-256 du paquet contrôlé, revérifiée avant d'installer |
| Disque rempli par un dépôt | place libre contrôlée avant l'écriture, taille bornée, un seul dépôt à la fois |
| Échec ou coupure | retour automatique, comme au §3 |

Le **retour arrière** (§4) reste à la console du serveur : il peut rendre acceptée une borne révoquée depuis.
Préparation du paquet : menu de l'Atelier, **Mettre à jour**, puis **Le serveur** ; ou `maj-serveur.preparer` et `maj-serveur.copier`.
Le passage de la 2.9.0 à la 2.10.0 se fait encore à la console du serveur (§3) : la page n'existe qu'à partir de la 2.10.0.
