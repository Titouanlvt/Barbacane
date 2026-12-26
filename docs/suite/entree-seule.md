# Borne réservée à l'entrée (« entrée seule »)

Borne autonome seulement. Administration → **Clés et ports** → **Entrée seule et ports**. Écarts G6 et G7 de l'[étude E3](etude-conformite-e3.md).

> Ce réglage réduit ce que la borne sait faire. Il ne vaut ni agrément ni homologation.

## 1. Ce que fait le réglage

| | Borne ordinaire | Réservée à l'entrée |
|---|---|---|
| Clé à analyser | toute clé | **enrôlée en entrée** seulement |
| Clé de sortie | toute clé, ou enrôlées seulement | **enrôlée en sortie** seulement |
| Ports | tout port, ou ports désignés | port d'entrée et port de sortie **désignés** |
| « Blanchir », gravure, clé démarrable | proposés | retirés |
| CD, DVD, BD | lus et gravés | service du lecteur arrêté, aucun disque lu |

Une clé n'a qu'un rôle : pour en changer, la retirer puis l'enrôler de nouveau. Tant qu'un port ou une clé manque, **aucun transfert n'est
possible** et l'écran dit ce qui manque.

Le profil « Préparation IGI 1300 » impose le réglage. Une borne déjà dans ce profil avant cette version n'est **pas** changée par la mise à
jour : l'écart s'affiche, et appliquer de nouveau le profil active le réglage.

## 2. Qui refuse quoi

- **Ports : usbsas.** `barbacane-admind` écrit `[usb_port_accesses]` à la fin de `/etc/usbsas/config.toml` et relance usbsas. Le port d'entrée
  n'est pas dans `ports_dst` : usbsas n'y écrit pas, n'y efface rien et n'y réécrit aucune image, même si l'écran était détourné (écart 17 du noyau). Un port USB 3 est vu sur deux bus : le jumeau est relevé
  par le lien `peer` de sysfs. Une section écrite à la main n'est jamais modifiée.
- **Redémarrage : ports retrouvés, ou tous fermés.** Le numéro de bus USB change d'un démarrage à l'autre. `ports.json` garde donc l'adresse
  du contrôleur, la vitesse (USB 2 ou 3) et le chemin des ports ; `barbacane-admind --ports` recalcule la section avant chaque démarrage
  d'usbsas. Contrôleur introuvable après une minute, fichier perdu ou abîmé : aucun port accepté, et l'accueil affiche « Borne hors service ».
  Un `ports.json` d'un essai antérieur (numéros de bus) compte comme abîmé : libérer les ports, puis les désigner de nouveau.
- **Disques : systemd.** `barbacane-optique` ne démarre pas tant que `/var/lib/barbacane/admin/entree-seule` existe.
- **Rôle des clés, « Blanchir », clé démarrable : l'écran.** Un programme malveillant qui aurait pris la main sur l'écran pourrait passer
  outre, dans la limite des ports. Un numéro de série se copie : l'enrôlement évite les erreurs, il n'authentifie pas.

## 3. Conséquences pratiques

- Des ports désignés sur une borne ordinaire retirent aussi « Blanchir » : la clé du port d'entrée y est seulement lue.
- La clé de mise à jour se branche sur le port **d'entrée**, la clé d'export sur le port de **sortie**.
- « Libérer les ports » rend tous les ports à tous les usages ; la borne réservée à l'entrée n'accepte alors plus aucun transfert.
- Une clé branchée sur un port non désigné est signalée à l'accueil et à l'étape de la clé de sortie : usbsas, lui, ne la voit pas. Certains
  lecteurs optiques USB s'annoncent comme une clé, et la borne ne peut pas les distinguer sans les lire : le message parle donc d'un
  « appareil de stockage ».
- Changer la carte mère ou déplacer une carte USB oblige à désigner les ports de nouveau.
- Toute borne attend désormais d'avoir lu ses réglages avant d'accepter une clé au démarrage.

Pas fait : la sortie sur disque gravable une seule fois, évoquée par l'étude E3.

## 4. Essais à faire sur le PVE et la borne 950

- **E1.** Clé USB 2 puis clé USB 3 sur le même port physique : même rôle reconnu (deux entrées dans `ports.json`), puis de nouveau après
  trois redémarrages, dont un à froid.
- **E2.** Port d'entrée désigné : usbsas refuse d'y écrire, d'effacer (`Wipe`) et de réécrire une image (`RewriteImage`) (essai direct, sans passer par l'écran) ; clé de sortie branchée là refusée.
- **E3.** Clé d'entrée non enrôlée, clé de sortie présentée en entrée, clé d'entrée présentée en sortie : refusées, contenu intact.
- **E4.** Transfert complet clé d'entrée enrôlée → clé de sortie enrôlée, avec les deux clés du labo.
- **E5.** Lecteur optique branché : service arrêté, disque ignoré ; toujours arrêté après un redémarrage et une mise à jour signée ;
  « Non » le relance.
- **E6.** Souris et écran tactile inchangés après la désignation des ports, y compris après un redémarrage.
- **E7.** Mise à jour depuis le port d'entrée et export vers le port de sortie, ports désignés, avant puis après un redémarrage.
- **E8.** Mise à jour depuis la 2.12.0, profil IGI déjà choisi : rien ne change, l'écart s'affiche, le profil réappliqué active le réglage.
- **E9.** `preuve.sh` : libellés « Clés et ports », « Enrôler en sortie » et « N'accepter que ces clés » lus par l'OCR ; captures du manuel à refaire.
- **E10.** VM à deux contrôleurs USB (un port désigné sur chacun), ordre des contrôleurs inversé au redémarrage : les numéros de bus changent,
  la section de `config.toml` aussi, les rôles restent les mêmes.
- **E11.** Contrôleur du port de sortie retiré : « Borne hors service » à l'accueil en moins de trois minutes, aucune clé acceptée ; contrôleur
  remis et borne redémarrée : retour à la normale. Sinon « Libérer les ports », puis nouvelle désignation.
- **E12.** Clé de sortie sur un troisième port : message à l'écran en quelques secondes, disparu au retrait. Souris et lecteur optique USB
  annoncé comme tel (`08:02:50`) : pas de message. Lecteur annoncé comme une clé (`08:06:50`) : « appareil de stockage », jamais « une clé ».
- **E13.** `antivirus_neuf` actif et clamd empêché de démarrer (service masqué) : après un passage, « Borne hors service » dès l'accueil, sans
  toucher « Analyser » ; service rétabli : retour à la normale en deux minutes environ, clé déjà branchée prise en compte.
- **E14.** Borne sans règle YARA : rapport et « État de la borne » ne citent que ClamAV. Mise à jour signée avec une règle : YARA apparaît, avec
  le nombre de règles.
