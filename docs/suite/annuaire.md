# Annuaire et comptes locaux (v2.14.0)

Les utilisateurs des bornes viennent de deux sources qui marchent ensemble :

- des **comptes locaux**, créés, renommés et supprimés sur le serveur ;
- les comptes d'un **annuaire** (Active Directory ou LDAP), lus toutes les heures.

Un compte local peut être **relié** à la même personne dans l'annuaire. Annuaire coupé : tous les comptes connus continuent de marcher.
L'annuaire est facultatif. Avant la 2.14.0, il ne pouvait pas marcher sur un serveur installé : ni réglage, ni ouverture du pare-feu.

## 1. Règles

| Situation | Effet |
|---|---|
| Personne ajoutée dans l'annuaire | compte créé, sans PIN |
| Sortie du groupe, désactivée, expirée ou supprimée | compte retiré, PIN effacé, session fermée |
| Renommée | même compte, PIN et pseudonyme gardés (reconnue par `objectGUID` ou `entryUUID`) |
| Identifiant repris par une autre personne | nouveau compte : ni PIN ni pseudonyme hérités |
| Même identifiant qu'un compte local non relié | rien n'est importé ; alerte : relier ou renommer |
| Compte local | jamais touché par une synchronisation |
| Compte local relié | PIN gardé ; retiré avec la personne de l'annuaire |
| Départ de plus de 10 comptes **et** de plus de la moitié | refusé tant qu'un administrateur ne confirme pas |
| Liste vide, groupe inconnu, erreur en cours de lecture | refusé, rien ne change |
| Annuaire injoignable | comptes et PIN gardés ; alerte aussitôt, puis « départs non pris en compte » après 24 h |

Un compte importé se retire dans l'annuaire. Il ne se supprime sur le serveur que si l'annuaire est arrêté.

## 2. Protections

- **LDAPS seulement**, TLS 1.3. TLS 1.2 (ECDHE et AES-GCM) est une option, inscrite au journal.
- **L'autorité de l'annuaire est la seule acceptée**, et le nom du serveur est vérifié. Aucun magasin du système.
- **Lecture seule** : liaison, recherche, déconnexion. Barbacane lit l'identifiant, l'identifiant stable et, dans Active Directory, l'état et
  l'expiration du compte. Si le compte de service ne peut pas lire cet état, la synchronisation est refusée.
- **Aucun mot de passe d'utilisateur** n'est lu, importé ni saisi sur une borne : chacun garde un PIN propre à Barbacane.
- **Mot de passe du compte de service** chiffré par le service des clés (TPM). Il n'est jamais réaffiché, et ne repart jamais vers un autre
  serveur, une autre autorité ou un autre compte : il faut alors le saisir de nouveau.
- **Réglage en double validation** dans la Console. Le second administrateur voit le serveur, l'autorité et le compte demandés.
- **Pare-feu** : une seule cible ouverte, en TCP, sur le réseau d'administration, après validation. Arrêt de l'annuaire : refermé.
- Le journal ne porte que des pseudonymes. Une panne longue y laisse une ligne, pas une par heure.

## 3. Préparer l'annuaire

1. **Certificat** : le contrôleur de domaine répond en LDAPS (port 636), avec un certificat qui porte son nom complet.
2. **Autorité** : exporter en PEM le certificat de l'autorité qui l'a signé.
3. **Compte de service** : un compte ordinaire, sans droit d'administration, réservé à Barbacane.
4. **Groupe** : y mettre les utilisateurs des bornes. Les groupes contenus comptent aussi (Active Directory). Un groupe principal, comme
   « Utilisateurs du domaine », ne marche pas : Active Directory n'y inscrit pas ses membres.
5. **Réseau** : le contrôleur est joignable depuis le réseau d'administration, sans passerelle.

## 4. Régler

**Dans la Console** : **Utilisateurs** → **Réglage et état de l'annuaire**. Remplir, puis **Demander le changement** ; un second
administrateur valide. **Essayer sans rien changer** dit ce qui serait ajouté ou retiré, puis **Synchroniser maintenant**.

**Par commande**, avant l'ouverture de la Console (ensuite, la double validation est obligatoire) :

```
sudo barbacane executer annuaire.configurer --type active-directory --nom dc1.exemple.fr --adresse 10.0.0.5 \
  --autorite usb:ac.pem --compte "CN=svc-barbacane,OU=Services,DC=exemple,DC=fr" --fichier-secret usb:secret.txt \
  --base "DC=exemple,DC=fr" --groupe "CN=Barbacane,OU=Groupes,DC=exemple,DC=fr"
sudo barbacane executer annuaire.essayer
sudo barbacane executer annuaire.synchroniser
sudo barbacane executer annuaire.etat
```

Effacer ensuite `secret.txt` de la clé USB. Le mot de passe ne s'écrit jamais dans la commande.

Comptes : `utilisateur.creer`, `renommer`, `supprimer`, `lier`, `delier` ([commandes](commandes.md)), ou la page **Utilisateurs**.

## 5. Messages

| Message | À faire |
|---|---|
| annuaire injoignable | adresse, port, réseau d'administration ; `nft list set inet barbacane annuaire` montre la cible ouverte |
| pas signé par l'AC donnée | donner l'autorité qui a signé le certificat LDAPS |
| pas encore valable, ou expiré | vérifier la date et l'heure du serveur, puis le certificat de l'annuaire |
| ne porte pas ce nom de serveur | saisir le nom écrit dans le certificat |
| ne parle pas TLS 1.3 | mettre l'annuaire à jour, ou accepter TLS 1.2 (Réglages avancés) |
| compte de service ou mot de passe refusé | vérifier le compte ; mot de passe changé : le saisir de nouveau |
| ne peut pas lire l'état des comptes | donner au compte de service la lecture de `userAccountControl` |
| mot de passe illisible | serveur restauré sur une autre machine : le saisir de nouveau |
| PIN « à refaire » (page Utilisateurs, `utilisateur.lister`) | serveur réinstallé puis restauré : les anciens PIN sont refusés, en donner un neuf à chacun |
| départs en nombre refusés | vérifier le groupe, puis cocher « Confirmer les départs en nombre » |

## 6. Limites

- Un seul serveur d'annuaire, en IPv4. 10 000 comptes au plus.
- Un départ est pris en compte à la synchronisation suivante, une heure au plus. Plus vite : **Synchroniser maintenant**.
- Pas de suspension d'un compte local ni d'import en masse.
- Un administrateur ne voit que des pseudonymes ; l'auditeur voit les identifiants en clair.
- Le réglage n'est pas dans le fichier de configuration du serveur (`configuration.toml`).

## 7. Fichiers

`<registre>/annuaire/` (0700, compte de la Console) : `actif.json` (réglage), `pare-feu` (cible), `ac-<sha256>.pem`, `secret-<id>.json`
(chiffré), `etat.json` (dernière tentative). Unités : `barbacane-annuaire.timer` (toutes les heures) et
`barbacane-annuaire-pare-feu.path`. Code : `serveur/web/src/annuaire.rs`, `serveur/passerelle/src/utilisateurs.rs`.

## 8. Preuves

| Exigence | Preuve |
|---|---|
| Vrai contrôleur Active Directory Samba, 1 300 comptes : toutes les règles du §1, pannes et refus | `tests/serveur/annuaire-samba.sh` |
| Autorité épinglée, mot de passe jamais en clair, TLS 1.2 seulement en option | `serveur/web/tests/annuaire.rs` |
| Double validation, comptes locaux dans la Console | `serveur/web/tests/journal.rs`, `web.rs` |
| Mot de passe ouvert par la Console seule | `tests/iso/serveur-config.sh` |
| Pare-feu de l'image installée | `tests/serveur/qemu-serveur.sh`, [preuves](../preuves/2026-12-26-v2.14.0/qemu-serveur.txt) |

Pas essayé : Windows Server.
