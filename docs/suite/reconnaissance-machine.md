# Reconnaître une borne réinstallée (prévu pour la v2.15.0)

Une borne connectée réinstallée refait une demande d'enrôlement. Le serveur reconnaît la machine à sa puce TPM et propose l'ancienne
borne. **Il ne décide jamais seul** : l'administrateur compare toujours l'empreinte affichée par la borne, puis valide. La borne garde alors
son nom, son identifiant et son historique ; son ancien certificat est révoqué.

La borne autonome n'est pas concernée : elle n'a pas de serveur.

## 1. Ce que voit l'administrateur

Console, Enrôlement, « Examiner » ; ou `barbacane executer borne.demandes` (champs `machine_prouvee` et `meme_machine`).

| Message | Sens | Que faire |
|---|---|---|
| Même machine que la borne X | la puce de X a signé la demande | X est déjà choisie : comparer l'empreinte, valider |
| Machine prouvée, aucune borne connue | puce jamais vue | nouvelle borne ; ou borne d'avant la 2.15.0, ou carte mère changée : la choisir soi-même |
| Machine non prouvée | aucune signature reçue | recharger une minute après la demande ; sinon, vérifier sur place |
| Machine d'une borne RÉVOQUÉE | borne volée, réformée ou suspecte qui revient | chercher pourquoi elle a été révoquée avant tout |
| Machine d'une borne d'un autre site | le jeton n'est pas du bon site | refuser, créer un jeton du site de la borne |
| Plusieurs bornes sur cette machine | une réinstallation a déjà été enrôlée comme nouvelle | choisir celle à garder, révoquer les autres |

**Un choix qui contredit la preuve est refusé** : enrôler comme nouvelle une machine connue, ou remplacer une borne par une machine qui
n'est pas la sienne ou qui ne prouve rien. Pour passer outre après vérification sur place (carte mère changée, par exemple) : case
« Machine vérifiée sur place », ou option `--machine-verifiee`. La confirmation est inscrite au journal d'audit
(`machine-verifiee-sur-place:<demande>`). Une borne révoquée ne se remplace jamais.

```
barbacane executer borne.demandes
barbacane executer borne.valider --demande ID --empreinte "abcd …" --remplace UUID
```

## 2. La preuve

- Le TPM recalcule toujours la même clé de signature P-256 (clé primaire de la hiérarchie d'approbation, modèle fixe). Elle ne sort pas de la
  puce et survit à l'effacement du disque et à celui du TPM (`TPM2_Clear`).
- Elle signe `barbacane-machine-v1 ` suivi du SHA-256 de la clé publique de la borne, neuve à chaque installation. Une preuve recopiée
  ne sert donc à rien sans la clé privée de cette borne.
- L'agent, seul exposé au réseau, n'a pas accès au TPM : il dépose l'empreinte à signer, le service root `barbacane-machine` (sans réseau) la
  relit strictement, signe et rend la réponse dans `/run/barbacane-machine`.
- Le serveur vérifie la signature et ne garde que l'**empreinte de la clé** (`machine`, dans `registre.json`). Aucun numéro de série ni
  adresse n'est lu ni envoyé : ils se falsifient, et ne sont pas nécessaires.

Une panne du TPM ou du service ne bloque ni l'enrôlement ni la borne : la Console affiche « Machine non prouvée ».

## 3. Bornes et serveurs d'avant la 2.15.0

- **Borne déjà enrôlée** : après sa mise à jour, elle envoie sa preuve sur sa liaison authentifiée. Il faut donc qu'elle se soit
  connectée une fois en 2.15.0 **avant** d'être réinstallée pour être reconnue.
- **Borne ancienne, serveur récent** : « Machine non prouvée », tout le reste fonctionne.
- **Borne récente, serveur ancien** : le serveur répond « introuvable », l'agent réessaie une fois par heure.
- **Retour arrière du serveur** : la 2.14.0 ne lit pas un registre qui contient `machine`. Garder `--donnees-lisibles` à sa valeur par défaut
  (la version du paquet) : le retour restaure alors les données du jour de la mise à jour.

## 4. Limites

- La preuve dit « même puce que la dernière fois », pas « vraie puce d'un fabricant connu » : le certificat du fabricant n'est pas vérifié.
- Une borne entièrement piratée peut faire signer par sa puce la clé d'une autre machine. Le jeton, l'empreinte et l'administrateur restent
  les barrières.
- Machine virtuelle copiée avec son TPM virtuel : les deux copies ont la même preuve.
- Changer la carte mère, ou remettre à neuf la puce dans certains micrologiciels, change la clé : choisir la borne soi-même et confirmer.
- La machine connue d'une borne ne change que par une réinstallation validée. Si la même identité se connecte depuis une autre puce, l'écart est
  inscrit au journal d'audit (`machine-differente:<borne>`), sans bloquer la borne.

## 5. Preuves

`borne/agent/tests/passerelle.rs` (`machine_*`, `preuve_de_machine_recopiee_refusee`), `serveur/web/tests/web.rs`
(`machine_reconnue_proposee_et_choix_contraire_confirme`), `serveur/protocole/src/machine.rs`, et `tests/suite/machine-tpm.sh` (vrai script, vrais TPM
logiciels). Reste à essayer sur le PVE : [essais-reconnaissance-machine.md](essais-reconnaissance-machine.md).
