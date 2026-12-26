# Essais de la 2.15.0 sur le PVE

Liste unique de la version assemblée. Quatre parties : ensemble (A), adresses des bornes (D), borne réinstallée (R), Checkmk (K). Un essai déjà
bon sur la branche d'un lot n'est à refaire que s'il figure en A.

Machines : un serveur, deux bornes en ligne, un Checkmk dans une VM jetable. VM 900 à 999, ponts internes Barbacane sans autre machine, rien sur
l'hôte ni sur un pont partagé. Chaque borne garde son **propre TPM virtuel** d'une installation à l'autre (ne pas recréer `tpmstate0`).

Déjà bon hors PVE : `tests/serveur/dhcp.sh`, `tests/serveur/checkmk.sh` (vrais Checkmk 2.4 et 2.5), `tests/suite/machine-tpm.sh`,
`tests/suite/secours-depot.sh`, tests des crates.

## A. Version assemblée

- **A1. Non-régression** : CI locale avec ISO, `ROLES=1 tests/suite/agent-bout-en-bout.sh`, `tests/iso/en-ligne.sh`, les trois bancs ci-dessus.
- **A2. Serveur neuf complet** : `tests/serveur/qemu-serveur.sh`.
- **A3. Mise à jour 2.14.0 vers 2.15.0, puis retour arrière** (`MAJ_ISO`, `AVANT=2.14.0`, `APRES=2.15.0`) : regrouper D2, R14 et K8 en un passage, avec
  une demande `configurer_reseau` et une demande `configurer_checkmk` en attente. L'ancienne Console démarre, ses données sont celles d'avant.
- **A4. Tout ensemble** : adresses données par le serveur, Checkmk qui lit, borne A réinstallée. Elle retrouve la même adresse, est proposée comme la même
  borne, et « Barbacane Enrôlements » passe en attention puis revient à OK.
- **A5. Clé de secours du disque** (défaut de sécurité corrigé) : sur une borne en ligne chiffrée, `systemctl start barbacane-secours.path` et une
  demande du serveur créent la clé ; `secours.json` est à `barbacane-agent`, en 0600 ; « clé de secours créée » au journal ; récupération et rescellement
  comme avant (`tests/iso/qemu-chiffrement.sh`). Borne au disque non chiffré : toujours signalée.
- **A9. La clé du serveur ouvre toujours le disque** (borne en ligne chiffrée ; « ouvre » : clé remise par la Console, puis `cryptsetup open
  --test-passphrase DISQUE`) :
  1. Borne enrôlée en 2.14.0, dont la clé au serveur est périmée exprès (`systemd-cryptenroll --unlock-tpm2-device=auto --recovery-key
     --wipe-slot=recovery DISQUE`), puis mise à jour en 2.15.0 par le paquet signé : nouvelle date dans « Disques des bornes » sans rien faire, la clé
     ouvre, une seule ligne `recovery` dans `systemd-cryptenroll DISQUE`, « anciennes clés effacées » au journal, `barbacane-secours.path` actif.
     Préparer ce paquet comme le dit le manuel, §8 (case « Nouvelle version de Barbacane ») : la page Bornes de la Console dit 2.15.0.
  2. Sceller de nouveau au TPM, puis couper le courant de la borne dès « clé de secours créée » au journal : au redémarrage, la clé du serveur ouvre
     (l'ancienne ou la nouvelle) ; quelques minutes plus tard, une seule clé reste et elle ouvre.
  3. Remettre au serveur une sauvegarde d'avant ce rescellement : dans l'heure, la dernière clé est revenue et ouvre.
  4. Réinstaller la borne en remplacement (avec R2) : « Inconnu », puis la nouvelle clé, qui ouvre.
- **A10. Mise à jour par la case seule**. Un seul paquet, préparé par le menu de cette tête avec « Nouvelle version de Barbacane » et rien d'autre
  à la main, puis redémarrage :
  1. borne connectée 2.14.0 : `barbacane` et `barbacane-agent` en 2.15.0 (`dpkg -l 'barbacane*'`), la page Bornes de la Console dit 2.15.0 ;
  2. borne autonome 2.14.0 : `barbacane` en 2.15.0, `barbacane-agent` toujours absent, aucun service réseau ajouté ;
  3. même paquet préparé sur un poste sans Internet, avec le kit : il contient aussi `barbacane-agent` ;
  4. si une borne 2.11.0 est disponible : refus « format de paquet 2 non pris en charge », versions et base antivirale inchangées, puis 2.12.0 et
     2.15.0 l'une après l'autre. Déjà essayé hors PVE avec le vrai `barbacane-admind` 2.11.0, sans installer de paquet Debian.
- **A6. Toute borne, noyau usbsas repris** : transfert, blanchiment, gravure et mise à jour signée, sur la 950 et avec les deux vraies clés. Landlock interdit
  maintenant de vider un fichier ouvert en lecture seule : chercher un « Permission denied » dans `journalctl -u usbsas-server`, y compris avec une
  archive, une clé démarrable et une clé retirée en cours d'écriture. En passant, refaire trois captures du manuel qui datent de la 2.10.0
  (`docs/captures/borne/manuel/`) : mise à jour refusée, clé démarrable, effacement en cours.
- **A8. Administrateur seul** : double validation désactivée page Serveur. Régler le réseau des bornes, rendre les adresses au SI, ouvrir puis fermer Checkmk :
  mot de passe redemandé à chaque fois, faux mot de passe refusé, aucun texte ne parle d'un second administrateur. Déclarer un équipement et valider une
  borne réinstallée avec « Machine vérifiée sur place » : comme à deux, sans mot de passe de plus.
- **A7. Affichage** : pages Serveur, Réseau des bornes, Supervision par Checkmk, Enrôlement et tableau de bord, en 1280 × 768 et 1920 × 1080, clair et sombre.

## D. Adresses des bornes

Attendu : [reseau-bornes.md](reseau-bornes.md).

- **D1. Serveur neuf** : `tests/serveur/qemu-serveur.sh`. Chaînes DHCP vides, `reseau.etat` dit « si », rien sur le port UDP 67.
- **D2. Mise à jour 2.14.0 vers 2.15.0**, puis retour arrière (`MAJ_ISO`) : toujours le mode SI ; `barbacane-reseau.path` actif après la mise à jour ; pare-feu
  et services de la 2.14.0 corrects après le retour.
- **D3. Mise en service dans la Console** : demande par un administrateur, validation par un second, une borne connectée (ISO 2.15.0, `--reseau dhcp`)
  déclarée à l'avance. Elle reçoit son adresse, s'enrôle, envoie son battement et un rapport.
- **D4. Nouvel équipement** : une seconde machine non déclarée démarre. Aucune adresse, alerte dans la Console sous deux minutes, ligne au journal et dans
  l'export Syslog. Autorisée, elle reçoit une adresse.
- **D5. Second serveur DHCP** (dnsmasq dans une VM d'essai, sur le même pont) : avant la mise en service, refus avec son adresse ; après, alerte sous
  dix minutes, et la borne en service garde son adresse.
- **D6. Pannes** : redémarrage du serveur, coupure franche de la VM, câble des bornes débranché au démarrage puis rebranché. La borne retrouve
  le serveur sans intervention.
- **D7. Transfert en cours** : autoriser cinq équipements pendant qu'une borne télécharge une mise à jour. Le téléchargement va au bout.
- **D8. Borne réinstallée** avec la même ISO : même adresse, tout de suite.
- **D9. Durée** : une borne allumée plus de deux heures, donc plusieurs renouvellements de bail, sans perte de contact.
- **D10. Retour au SI** : service arrêté ; la borne retrouve une adresse du DHCP d'essai.
- **D11. Sauvegarde et restauration** : la liste et le mode reviennent sur un serveur réinstallé.
- **D12. Affichage** : page Réseau des bornes en 1280 × 768 et 1920 × 1080, clair et sombre.

## R. Borne réinstallée

Attendu : [reconnaissance-machine.md](reconnaissance-machine.md).

**Marche normale**

- **R1.** Borne A installée depuis l'ISO 2.15.0, jeton : dans la minute, « Machine prouvée, aucune borne connue ». `systemctl status barbacane-machine`
  sans refus du durcissement (TPM ouvert, réponse en `root:barbacane-agent` 0640). Valider.
- **R2.** Réinstaller A (disque effacé, même TPM) : A est proposée et déjà choisie. Valider : même nom, même identifiant, rapports de passage toujours
  là, ancien certificat révoqué. Nouvelle clé de secours du disque déposée.
- **R3.** Comme R2 par la commande : `borne.demandes` donne `meme_machine`, `borne.valider --remplace` passe sans confirmation.
- **R4.** Redémarrer A deux fois : une seule signature par démarrage, aucune ligne d'erreur dans le journal de l'agent.

**Attaques et erreurs**

- **R5.** Borne B (autre TPM) avec un jeton du même site, l'administrateur choisit A : refusé, A reste connectée. Même chose sans TPM utilisable
  (`systemctl mask barbacane-machine.path` avant le jeton) : refusé, « rien ne prouve ».
- **R6.** Machine de A enrôlée comme « nouvelle borne » : refusé ; accepté après confirmation, puis « Plusieurs bornes » à la demande suivante.
- **R7.** A révoquée (volée), puis réinstallée : avis rouge, rien de proposé, refus sans confirmation.
- **R8.** Clone de A avec son TPM virtuel, démarré pendant que A tourne : noter ce qu'affiche la Console (limite connue).
- **R9.** Disque de A démarré dans une VM au TPM différent, avec la clé de secours : la borne fonctionne, `machine-differente` au journal d'audit.
- **R10.** Jeton d'un autre site sur la machine de A : avis « du site… », remplacement impossible.
- **R11.** Couper le réseau entre la demande et la preuve, puis le rétablir ; couper le courant pendant la validation : reprise sans doublon.

**Versions mélangées**

- **R12.** Borne 2.14.0 enrôlée, mise à jour en 2.15.0 : `machine` apparaît dans `parc/registre.json` au premier démarrage. La réinstaller : reconnue.
- **R13.** Borne 2.15.0 avec un serveur 2.14.0 : enrôlement normal, un seul message par heure. Mettre le serveur à jour : preuve reçue dans l'heure.
- **R14.** Serveur mis à jour de 2.14.0 à 2.15.0, borne enrôlée, puis retour arrière : la 2.14.0 démarre avec ses données d'avant.
- **R15.** Vraie puce TPM (Intel PTT ou puce soudée), dès qu'une vraie borne existe : R1, R2, puis effacer le TPM dans le micrologiciel et refaire R2.

## K. Supervision par Checkmk

Suivre le manuel, §10.14, mot à mot : c'est aussi l'essai du guide. Protections attendues : [checkmk.md](checkmk.md).

- **K1. Serveur neuf, par commande** : avant l'ouverture de la Console, `checkmk.configurer --simuler`, puis sans `--simuler`, `checkmk.etat`, `checkmk.essayer`.
  Attendu : `actif.json` présent, `systemctl list-timers barbacane-sante.timer` actif, `sante.json` renouvelé chaque minute.
- **K2. Unité du relevé** : `systemctl start barbacane-sante.service` finit à 0 ; `systemd-analyze security barbacane-sante.service` ; `systemctl` y
  répond bien (services « actifs ») malgré le bac à sable ; aucune ligne par minute dans `journalctl -u barbacane-sante`.
- **K3. Adresse vue par la Console** : Checkmk lit, donc l'adresse source traverse le réseau du conteneur (pasta) sans être changée. Depuis une autre
  machine du réseau d'administration, avec le même certificat et la même clé : 403, une ligne `checkmk-refuse` au journal avec la bonne adresse.
- **K4. Par la Console**, à deux administrateurs : ouvrir, lire, changer le certificat, arrêter. L'ancien certificat est refusé aussitôt.
- **K5. Pannes vues dans Checkmk** : `systemctl stop chrony` ; remplir `/var` à 85 puis 95 % (fichier d'essai) ; arrêter la Liaison bornes ; arrêter la
  Console ; arrêter `barbacane-sante.timer` plus de 5 minutes ; module Export Syslog retiré : « Barbacane Services » reste OK.
- **K6. Bornes** : demande d'enrôlement en attente (« nouvel équipement »), borne 950 éteinte (« muette »). Adresses données par le serveur : une machine
  non déclarée démarre, « Barbacane Enrôlements » passe en attention sous trois minutes, sans adresse MAC ; autorisée, il revient à OK.
- **K7. Réseau inchangé** : `nft list ruleset`, `ss -ltnup`, `ip route` identiques avant et après l'activation.
- **K8. Mise à jour 2.14.0 vers 2.15.0**, puis **retour arrière** avec une demande `configurer_checkmk` en attente et la lecture ouverte : l'ancienne
  Console démarre, `sante.json` n'est plus écrit, le certificat de Checkmk n'ouvre rien. Nouvelle mise à jour : la lecture reprend.
- **K9. Droits** : `registre/checkmk` en 700, à `barbacane-svc` ; illisible par `barbacane-bornes`.
- **K10. Durée** : une nuit de lectures chaque minute ; ni alerte passagère, ni croissance du journal d'audit.
