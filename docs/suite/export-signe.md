# Export signé et chaîné de la borne

Administration → **Journaux** → **Exporter le nouveau**. Écart G8 de l'[étude E3](etude-conformite-e3.md). Vaut pour toutes les bornes, dans
tous les profils, sans réglage.

## 1. Fonctionnement

- Chaque borne crée sa propre clé de signature (Ed25519) à son premier démarrage. Elle ne sort jamais de la borne.
- Chaque export porte un **numéro**, l'empreinte de tous ses fichiers et celle de l'export précédent. On voit donc un fichier modifié,
  ajouté ou retiré, et un export qui manque dans la suite.
- Un export non confirmé (clé retirée trop tôt) ne compte pas : le suivant reprend le même numéro.
- L'écran **Journaux** affiche le numéro du dernier export et **l'empreinte de la borne**, 32 caractères.

**À la mise en service, noter l'empreinte** de la borne avec son numéro d'inventaire. Sans elle, un export se vérifie, mais rien ne prouve de
quelle borne il vient.

## 2. Vérifier un export

Sur le poste de préparation : `systeme/atelier.sh`, **Vérifier un export**, ou :

```sh
sudo systeme/barbacane executer export.verifier --cle /dev/sdX --empreinte EMPREINTE --json
systeme/barbacane executer export.verifier --source DOSSIER --empreinte EMPREINTE --json
```

`--source` accepte un dossier qui contient tous les exports archivés : la suite entière est alors contrôlée. Code 0 : signature et contenu
intacts ; 1 : export à ne pas croire, avec la liste des fautes ; 2 : demande incorrecte ou aucun export. `exports_absents_ici` donne les
exports qui manquent dans la suite. Rien n'est écrit sur la clé.

Sans Barbacane, dans le dossier de l'export : `minisign -V -p borne.pub -m manifeste.sha256`, puis `sha256sum -c manifeste.sha256`.

## 3. Limites

- Une borne piratée jusqu'au compte root peut signer ce qu'elle veut. La signature protège l'export **après** sa sortie.
- La disparition des **derniers** exports ne se voit qu'en comparant avec le numéro affiché sur la borne.
- Réinstaller la borne crée une nouvelle clé et recommence à 1 : noter la nouvelle empreinte.
- Sans disque chiffré, la clé se lit sur le disque démonté ([chiffrement-bornes.md](chiffrement-bornes.md)).
- La date vient de l'horloge de la borne, pas d'un horodatage qualifié. Ed25519 par minisign n'est pas un produit qualifié par l'ANSSI.
- Les exports faits avant cette version ne sont pas signés : ils sont signalés « signature absente ».

## 4. Essais à faire sur le PVE et la borne 950

- **X1.** Mise à jour depuis la 2.12.0 : empreinte affichée, premier export numéro 1, vérifié depuis la clé par le menu.
- **X2.** Deuxième export après un transfert : numéro 2, suite complète avec les deux dossiers réunis.
- **X3.** Clé retirée pendant l'export : échec affiché, l'export suivant reprend le même numéro et se vérifie.
- **X4.** « Tout exporter » : vérifié aussi, numéro suivant.
- **X5.** Empreinte et numéro inchangés après un redémarrage et après une mise à jour.
- **X6.** Un octet changé sur la clé : `export.verifier` rend 1 et nomme le fichier.
- **X7.** Export volumineux (plusieurs milliers de rapports) : durée acceptable sur une clé lente.
