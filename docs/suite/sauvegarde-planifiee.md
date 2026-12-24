# Sauvegarde planifiée du serveur (v2.10.0, écart C5)

La sauvegarde elle-même ne change pas : chiffrée pour une clé gardée au coffre, signée par le TPM du serveur
([serveur-iso.md](serveur-iso.md), manuel §10.8). La 2.10.0 ajoute les **supports préparés**, le **plan** et l'**alerte**.

## 1. Partage des rôles

| À la console du serveur (root) | Dans la Console web (administrateur) |
|---|---|
| déposer le certificat de la clé de sauvegarde | voir les supports, la dernière et la prochaine sauvegarde |
| préparer (effacer), reprendre ou retirer un support | changer ou arrêter le plan (demande, puis validation) |
| vérifier, restaurer | sauvegarder maintenant (une fois par heure au plus) |

La Console ne peut ni choisir un disque, ni le formater, ni lire une sauvegarde.

## 2. Supports

Un support est un disque USB au format ext4, étiquette `BARBACANE-SAUV`, reconnu par l'**identifiant de son volume** et inscrit par root
dans `/var/lib/barbacane-serveur/sauvegardes.json`. Un autre disque, même portant la bonne étiquette, est ignoré. Les disques internes et le
disque du système sont refusés. Le volume est monté le temps de la sauvegarde, puis démonté : il peut être débranché ensuite.

Pour garder une copie hors site, préparer **deux supports** et les échanger. Seuls les supports branchés reçoivent la sauvegarde.

## 3. Plan

Chaque jour ou un jour de la semaine, à une heure donnée ; 14 sauvegardes gardées par support, réglable de 1 à 365. Une échéance manquée
(serveur éteint) est rattrapée au démarrage. La purge liée à la durée de conservation s'applique toujours, même si elle laisse moins de sauvegardes.

## 4. De la Console à root

La Console tourne dans un conteneur sans droit. Elle écrit un petit fichier dans `registre/serveur/` ; systemd le remarque et lance
`barbacane service …` en root, qui le **relit strictement** (format fermé, valeurs bornées) et rejette tout le reste.
Le résultat revient dans `registre/serveur/etat.json`. Une Console compromise peut donc au pire changer le plan ou demander
une sauvegarde par heure : ni commande, ni chemin, ni option ne passent par ce canal.

## 5. Alertes

Tableau de bord, page Serveur et `serveur.etat` signalent : aucune clé de sauvegarde, aucun support, aucun plan, dernier essai en échec,
aucune réussite depuis plus longtemps que la fréquence choisie.

## 6. Limites

- Pas de sauvegarde par le réseau : le serveur n'a pas de route vers l'extérieur.
- Une sauvegarde réussie ne prouve pas qu'on saura la restaurer : essai de restauration **une fois par an** au moins.

Preuves : `tests/serveur/qemu-commande.sh` (support USB, plan, demande de la Console, restauration refusée sans la clé).
