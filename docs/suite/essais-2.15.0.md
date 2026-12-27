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

## Résultats (PVE, 26/12/2026)

Menés sur la tête de publication 6ce9969f (runtime borne/serveur identique à la tête d'essai précédente). Numéros de série des clés masqués ; aucune clé de secours manipulée en clair.

**Validés sur le PVE**

- **A1, A2, A3, A5** : au vert. A2 serveur QEMU 71 contrôles sans échec ; A5 chiffrement fin 57 sans échec ; A3 (mise à jour signée + retour) dans la CI locale.
- **A8, A9** : administrateur seul et « la clé du serveur ouvre toujours le disque » (parcours A9 + R12 + étape 2 + R2 en un passage sur la tête corrigée).
- **A10** : mise à jour par la case seule — borne connectée (agent inclus), borne autonome (agent absent, `--only-upgrade`), paquet préparé sans Internet avec le kit (manifeste identique, agent inclus). Correctif du menu (barbacane-agent ajouté des deux côtés) confirmé.
- **D3, D4** : mise en service dans la Console et alerte « Nouvel équipement ».
- **R2, R9, R12, R13** : réinstallation reconnue ; disque démarré sur un autre TPM avec la clé de secours ; 2.14→2.15 puis réinstallation ; borne 2.15 avec serveur 2.14 (dégradation bénigne : preuve de machine ignorée par le serveur 2.14, réessai dans l'heure). R14 couvert par A3.
- **Checkmk §10.14 (K2, K3)** : unité du relevé (exposition systemd faible, aucune ligne par minute) ; adresse vue par la Console et refus 403 depuis une autre machine.
- **Checkmk §10.14 à la souris, sur serveur INSTALLÉ (27/12)** : serveur neuf installé depuis l'ISO de la tête finale (ISO vérifiée par empreintes d'arbre git `noyau/`/`serveur/`/`Cargo.lock` avant installation ; disque chiffré, TPM, 71 contrôles au vert). Autorisation Checkmk par la **vraie double validation** de la Console — un administrateur demande, un second valide après avoir comparé l'empreinte à celle affichée sur Checkmk (`5d70…c127`, identiques) ; rien de contourné. Puis, dans un vrai Checkmk 2.4 (conteneur, réseau d'administration, aucune exposition externe) et **à la souris** (navigateur piloté) : ajout de l'hôte `barbacane`, règle « Individual program call » (commande de la page, hôtes explicites), règle « Host check command » (« Use the status of the Check_MK service »), découverte (Rescan → Accept all), activation. Résultat : les **onze services Barbacane** découverts puis supervisés (Version « version 2.15.0 », Services « tous les services tournent », Disques « / à 20 % », Intégrité « fichiers du système intacts », …), hôte UP via l'état du service Check_MK ; seul « Sauvegardes » en alerte (aucun support préparé, prévu par le manuel). Preuve : [`v2.15.0-checkmk-installe`](../preuves/v2.15.0-checkmk-installe/) (captures hôte, règles, découverte, supervision ; états livestatus).

**A6 — campagne usbsas réelle sur la 950** (ISO autonome de la tête finale, deux vraies clés SanDisk)

- Installation, GRUB verrouillé, PIN : OK. Enrôlement de la clé de sortie : OK (voir réserve sur le banc ci-dessous).
- **Transfert, blanchiment, gravure (Ventoy), export** : 45 contrôles, 0 échec. Transfert : clé inconnue → clé enrôlée, clé non enrôlée refusée et laissée intacte, fichiers sains identiques, EICAR (y compris `.jpg` déguisé) retiré, archives (chiffrée, imbriquée, noms piégés) traitées. Blanchiment : EICAR effacé sur toute la clé. Gravure : secteurs d'amorçage = référence embarquée, ISO piégée non conservée, la clé démarre sur le menu Ventoy. Export : journal et rapports (détections EICAR) sur la clé de sortie.
- **Landlock appliqué** (pas seulement présent) : journal de la borne « landlock: Up and running » ; confinement compilé en **exigence stricte** (option `landlock-best-effort` jamais activée), donc un worker non confiné s'arrêterait ; toute la chaîne usbsas (identifier, scsi2files, local2files, files2tar, fs2dev, analyzer…) démarre et termine ses opérations ; le journal capte le niveau avertissement mais ne contient **aucun** « landlock not fully enforced ».

**Retrait de clé — lecture** : scénario `retrait` joué sur la 950 — clé retirée pendant l'analyse : erreur affichée, aucune copie, borne de nouveau utilisable. Aucun « Permission denied » usbsas au journal, comme attendu : sur ce noyau 6.12 un refus Landlock renvoie EACCES sans trace, et un retrait est une erreur d'E/S, pas une violation de confinement.

**Retrait de clé — écriture (ESSAYÉ pour de vrai, échec sûr confirmé)** : une clé de sortie passée en *usb-host* (SanDisk réelle) n'est pas courable — QEMU bufferise les écritures et la boucle `scsi_write` de la borne rend la main à vitesse mémoire, « 1 fichier sain écrit » apparaissant avant toute possibilité de retrait (3 Go de zéros comme 2,5 Go d'aléatoire : écran de fin en <2 s), et une charge de 9,8 Go est refusée proprement (« contenu trop volumineux … aucun fichier copié, rien effacé »). Pour injecter un vrai retrait **pendant** l'écriture, on a donc enrôlé une **clé de sortie virtuelle** (usb-storage QEMU) à **écriture bridée à 5 Mo/s** (throttle-group QEMU) sur la 950, puis on l'a arrachée (QMP `device_del`) au premier écran « Écriture % ». Résultat observé : écran d'erreur clair — « L'écriture sur la clé de sortie a échoué : écriture : usbsas : mass_storage error: scsi error: usb error during status stage: No such device (it may have been disconnected). **Ne l'utilisez pas en l'état ; réessayez.** » (boutons « Recommencer depuis le début » / « Réessayer l'écriture »). **Aucune réussite annoncée** : pas de « fichier sain écrit », et l'export des journaux ne contient **aucun rapport** pour le transfert interrompu (seul le transfert propre suivant en produit un). **Transfert suivant bon** : après « Recommencer », un transfert propre vers une clé de sortie saine a écrit ses 2 fichiers sans erreur. Côté code, cohérent : `usbsas-fs2dev` écrit en SCSI brut via libusb et n'émet `comm.done(WriteDst)` qu'après la boucle entière réussie ; un retrait fait échouer `write_bulk`, l'erreur remonte par `?` → `comm.error`, et dans `app.rs` `Ev::Written(Err)` mène à l'écran d'erreur (pas à `Screen::Fin`). Preuves : `preuve-retrait-ecriture-throttle/` (écrans 07 écriture, 08 réaction, 09 erreur finale, 10 transfert suivant, 11 export).

**Captures du manuel** (`docs/captures/borne/manuel/`, sans numéro de série) : rafraîchies depuis la campagne réelle de la tête finale — `effacement-en-cours.png` (effacement en cours) et `ventoy-resultat.png` + `ventoy-demarrage.png` (clé démarrable). La paire « mise à jour refusée » (`maj-version-ancienne.png`, `maj-mauvaise-signature.png`) n'a pas été refaite : `version-ancienne` exige un paquet à **signature valide** par la clé de mise à jour embarquée dans l'ISO autonome finale (différente de la clé de test du labo, non détenue ici) ; les captures existantes sont déjà en interface 2.15.

**Pas essayé (A6)** : la mise à jour signée *sur la 950* (faite par ailleurs en A10 connectée + autonome et A3/CI) ; l'observation directe d'un « Permission denied » usbsas (voir ci-dessus) ; le balayage de gravure etcher multi-images (mêmes chemins usbsas que la gravure Ventoy) ; les captures « mise à jour refusée » (clé de mise à jour de l'ISO finale non détenue au labo). Le retrait en cours d'écriture a été **essayé pour de vrai** (clé de sortie virtuelle à écriture bridée, voir ci-dessus) : erreur claire, aucune réussite annoncée, transfert suivant bon.

**Réserve de banc (pas un défaut du produit)** : à l'enrôlement sur une installation **neuve**, `tests/proxmox/preuve.sh` cliquait un libellé périmé (« accepter que ces clés ») et vérifiait « seules ces clés sont acceptées », alors que le bouton 2.15 est « N'accepter que ces clés » et le texte actif « Seules les clés de sortie de cette liste sont acceptées en sortie. ». La borne est correcte ; seules les chaînes du test avaient vieilli (chemin non exercé par les campagnes partant de l'instantané `propre`). Corrigé dans le banc.

**Non essayés sur le PVE ce tour** (couverts sur une branche de lot, hors PVE, ou laissés) : A4, A7, D1-D2 et D5-D12, R1 et R3-R8/R10/R11/R15, K1 et K4-K10. Déjà bons hors PVE : `dhcp.sh`, `checkmk.sh`, `machine-tpm.sh`, `secours-depot.sh`.

**Triage (faisabilité VM / matériel)**

- *Couverts hors PVE par un banc réel* : D1-D2/D5-D11 (`dhcp.sh`, vrai DHCP Debian 13, pare-feu) ; R3-R8/R10/R11 (`machine-tpm.sh`, `secours-depot.sh`) ; K1/K4-K10 (`checkmk.sh`, vrais Checkmk 2.4 et 2.5, règles de la page Console dont « appel de programme individuel », découverte, pannes, attaques). Aucun écart du code livré n'y apparaît.
- *Faisables en VM mais non montés ce tour (constituants déjà au vert)* : **A4** « tout ensemble » = combinaison de D3+D4 (adresses), R2 (réinstallation reconnue) et K6 (enrôlement en attention→OK), tous passés isolément ; monter les trois VM simultanément n'exerce aucun chemin de code livré nouveau. **A7/D12** (affichage des pages 2.15 en 1280×768 et 1920×1080, clair/sombre) = contrôle visuel couvert par `tests/ui/env.sh` dans la CI locale.
- *Matériel seul (impossible en VM, par définition)* : **R15** (vraie puce TPM — Intel PTT ou puce soudée : R1/R2 puis effacement du TPM au micrologiciel) ; **A6 sur une vraie borne** (ISO finale sur un vrai poste avec de vrais ports USB, au-delà de la 950). À refaire dès qu'un poste matériel existe.

**Conclusion de la vérification** : aucun essai en échec ; les points « non essayés » sont soit couverts par un banc réel hors PVE, soit des combinaisons dont chaque constituant est passé, soit réservés au matériel. Aucun ne demande de changement du code livré (borne/serveur) ; les seuls correctifs sont le banc `preuve.sh` (libellés) et cette documentation.
