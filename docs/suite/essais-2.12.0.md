# Essais de la 2.12.0 sur le PVE (une seule campagne)

Campagne faite le 25/12/2026 sur le labo Proxmox : résultats et limites dans les [notes de version](../notes-de-version/v2.12.0.md#preuves).
Restent à essayer : une vraie machine de borne (vrai clavier AZERTY compris), un vrai deuxième antivirus, une vraie clé démarrable (A6), et la
comparaison des durées avec la 2.10.1 (B2, B8, C9).

## A. Traçabilité et profils

- **A1. Mise à jour depuis la 2.11.0** : services actifs, `max_reports = 0`, anciens rapports conservés, premier export complet.
- **A2. ISO de TEST** : installation, menu complet, écrans Journaux, Date et heure, Profil (scénario `captures` de `preuve.sh`).
- **A3. Export réel** : scénario `export` ; second export ne contenant que le nouveau ; « Tout exporter » ; clé retirée en cours d'export
  (rien n'est marqué exporté).
- **A4. Durée** : passer à 5 ans ; `journalctl --header` et `conservation-barbacane.conf` ; refus si le disque est trop petit. Relever la
  taille du journal par jour, pour confirmer « 2 Go par an ».
- **A5. Heure** : avancer d'un jour, redémarrer (horloge matérielle), revenir en arrière, exporter ; les deux réglages figurent au journal.
- **A6. Traces, avec les deux vraies clés** : copie, refus, blanchiment, clé démarrable, clé retirée pendant la copie. Vérifier `operations`
  dans chaque rapport.
- **A7. Mise à jour Debian depuis l'ISO** : paquet fait sur `bu` avec l'ISO installée ; appliquer, redémarrer, `dpkg --audit` ; un paquet
  retiré volontairement ne doit pas revenir. Une borne 2.11.0 doit refuser ce paquet proprement.
- **A8. Profil « Préparation IGI 1300 »** : 5 ans, clés enrôlées et antivirus neuf imposés, refus de les retirer ; `comparaison.md` exporté.
- **A9. Borne connectée** : ni « Date et heure » ni « Profil de sécurité » au menu ; export et PIN nominatifs inchangés.
- **A10. Lien piégé** : en root sur la borne, poser dans le dossier des rapports un lien `.json` vers un fichier témoin ; l'export l'ignore.
- **A11. Inscription impossible** : après une analyse, vider en root le rapport tout juste créé (`: > rapport.json`), puis copier. Le transfert
  aboutit et le bandeau « Opération non inscrite au rapport » s'affiche jusqu'au redémarrage.

## B. Deuxième antivirus, fichiers autorisés, antivirus neuf

- **B1.** Mise à jour de la dernière version publiée (2.11.0) vers cette version : analyse normale, « Deuxième antivirus : aucun » dans l'état de la borne.
- **B2.** `tests/proxmox/preuve.sh` complet, sans deuxième moteur : aucune régression, durées comparées à la 2.10.1.
- **B3.** Paquet signé avec `--fichiers-autorises` : fichier reconnu, seul puis dans un zip ; un octet changé, il est analysé ; liste
   vide, il l'est de nouveau. Rapport lu sur la clé de sortie.
- **B4.** Faux moteur livré en `.deb` par mise à jour signée : lancement sous le vrai service systemd (filtres seccomp, compte dédié),
   avancement à l'écran, menace trouvée dans une archive.
- **B5.** Même faux moteur, en panne puis bloqué : rien n'est copié, message clair à l'écran.
- **B6.** ISO Debian de 756 Mo (environ 77 000 fichiers) avec le faux moteur : durée et place ajoutées.
- **B7.** Les deux clés SanDisk, en direct sur la 950, pour les essais B2 et B3.
- **B8.** Réglage `antivirus_neuf`, avec la vraie base :
   - activé, trois transferts de suite : relever « antivirus prêt en N s » (`journalctl -u barbacane-admind`) et la durée perçue
     entre le retour à l'accueil et la fin de « Préparation de la borne » ; le PID de `clamd` change à chaque fois ;
   - clé branchée pendant la préparation : prise en compte seulement à la fin ;
   - `clamav-daemon` empêché de démarrer (`systemctl mask --runtime`) : borne hors service, puis retour seul après `unmask` ;
   - désactivé : durées de la 2.10.1, PID de `clamd` inchangé.

## C. Disque chiffré des bornes hors ligne

Banc : `tests/iso/qemu-hors-ligne-chiffre.sh` (root, KVM, swtpm ; 6 Go de mémoire par VM ; `REPRISE=1` évite de réinstaller après un échec). Dans l'ordre :
- **C1.** `tests/ci-locale.sh --iso` : l'ISO, `hors-ligne.sh` et `qemu.sh` (poste sans TPM : disque en clair, écran affiché) ;
- **C2.** `qemu-hors-ligne-chiffre.sh ISO DOSSIER`, puis avec `SANS_TPM=1` dans un autre dossier. Les deux jusqu'au bout,
   étape 3 comprise (autre TPM, saisie de la clé, nouveau scellement) : ni l'une ni l'autre n'a encore été terminée ;
- **C3.** borne **en ligne**, dont les fichiers d'installation sont désormais communs : `tests/iso/en-ligne.sh`, puis
   `tests/iso/qemu-chiffrement.sh` avec `SANS_TPM=1` (le refus doit rester) ;
- **C4.** mise à jour d'une borne en ligne 2.11.0 : initramfs refait avec `90barbacane-clavier` (`lsinitrd | grep barbacane-cle`), `tries=0` dans `/etc/crypttab` ; `barbacane-disque` change de paquet (`barbacane-agent` → `barbacane`) ;
   la mise à jour signée doit passer et la page Serveur garder l'état du disque ;
- **C5.** mise à jour d'une borne hors ligne 2.11.0 (950) : « NON chiffré » affiché, rien d'autre ne change ;
- **C6.** borne chiffrée : mise à jour signée contenant un **nouveau noyau** : l'initramfs est refait par dracut et le TPM
   ouvre encore le disque au redémarrage ;
- **C7.** VM avec TPM et **démarrage sécurisé** (OVMF « secboot ») : installation, démarrage sans saisie ; démarrage sécurisé
   désactivé ensuite : la clé de secours est demandée ;
- **C8.** disque détaché de la VM, VM démarrée sans lui, disque remis : ouverture par le TPM sans saisie ; attaché à une
   autre VM : clé demandée ;
- **C9.** parcours complet avec les deux clés USB du labo sur la borne chiffrée, et durée d'une analyse comparée au disque
   en clair ; captures des écrans « Disque » et « Clé de secours » pour le manuel ;
- **C10.** NVMe virtuel de 2 To avec TPM (`DISQUE_NVME` n'existe que dans `qemu.sh`) : racine et espace de travail suivent ;
- **C11.** clé de secours tapée au **clavier USB**, sans clavier PS/2 ni console série, hors ligne puis en ligne ; une fois la borne
   démarrée, le clavier ne répond plus (`lsmod | grep hid` vide). Clé avec puis sans tirets, une faute puis la bonne clé. Sur un vrai poste,
   vrai clavier AZERTY ;
- **C12.** à cette invite, plusieurs clés fausses puis attente : aucun shell de secours ne doit s'ouvrir (compte root verrouillé).
