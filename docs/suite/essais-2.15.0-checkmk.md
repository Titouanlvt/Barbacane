# Essais de la supervision Checkmk (2.15.0)

Règles et réglage : [checkmk.md](checkmk.md).

## Faits hors du PVE (26/12/2026)

- `tests/serveur/checkmk.sh` contre **Checkmk 2.4.0p44 (Raw)** et **2.5.0p24 (Community)** en conteneur, avec la vraie Console et un service des clés
  d'essai : 21 contrôles bons sur chacun (découverte des onze services, états, mesures, accents ; service arrêté, disque plein, relevé et état
  périmés, Console arrêtée puis revenue ; certificat volé, absent, d'administrateur, autres pages, 60 lectures refusées d'un coup ; arrêt).
- Essais automatiques : double validation, saisies refusées, certificat volé, changement et arrêt, contenu de la page sans nom
  (`serveur/web/tests/comptes.rs`, `checkmk_lecture_seule_a_une_adresse`).
- Captures de la page : grand et petit écran, jour et nuit, valeurs longues, message d'erreur.

**Non essayé** : serveur installé (TPM, conteneur de la Console, unité `barbacane-sante` sous systemd), vraie règle créée à la souris dans Checkmk.

## À jouer sur le PVE

Checkmk dans une VM jetable (900 à 999) sur le pont d'administration de Barbacane, avec l'image de l'essai ; rien sur l'hôte.

- **K1. Serveur neuf, par commande** : avant l'ouverture de la Console, `checkmk.configurer --simuler`, puis sans `--simuler`, `checkmk.etat`, `checkmk.essayer`.
  Attendu : `actif.json` présent, `systemctl list-timers barbacane-sante.timer` actif, `sante.json` renouvelé chaque minute.
- **K2. Unité du relevé** : `systemctl start barbacane-sante.service` finit à 0 ; `systemd-analyze security barbacane-sante.service` ; `systemctl` y
  répond bien (services « actifs ») malgré le bac à sable ; aucune ligne par minute dans `journalctl -u barbacane-sante`.
- **K3. Adresse vue par la Console** : Checkmk lit, donc l'adresse source traverse le réseau du conteneur (pasta) sans être changée. Depuis une autre
  machine du réseau d'administration, avec le même certificat et la même clé : 403, une ligne `checkmk-refuse` au journal avec la bonne adresse.
- **K4. Par la Console**, à deux administrateurs : ouvrir, lire, changer le certificat, arrêter. L'ancien certificat est refusé aussitôt.
- **K5. Pannes vues dans Checkmk** : `systemctl stop chrony` ; remplir `/var` à 85 puis 95 % (fichier d'essai) ; arrêter la Liaison bornes ; arrêter la
  Console ; arrêter `barbacane-sante.timer` plus de 5 minutes ; module Export Syslog retiré : « Barbacane Services » reste OK.
- **K6. Bornes** : demande d'enrôlement en attente (« nouvel équipement »), borne 950 éteinte (« muette »).
- **K7. Réseau inchangé** : `nft list ruleset`, `ss -ltnup`, `ip route` identiques avant et après l'activation.
- **K8. Mise à jour 2.14.0 vers 2.15.0**, puis **retour arrière** avec une demande `configurer_checkmk` en attente et la lecture ouverte : l'ancienne
  Console démarre, `sante.json` n'est plus écrit, le certificat de Checkmk n'ouvre rien. Nouvelle mise à jour : la lecture reprend.
- **K9. Droits** : `registre/checkmk` en 700, à `barbacane-svc` ; illisible par `barbacane-bornes`.
- **K10. Durée** : une nuit de lectures chaque minute ; ni alerte passagère, ni croissance du journal d'audit.
