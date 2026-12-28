# Essais de la 2.17.0 sur le PVE

Machines : une borne autonome neuve, une borne autonome 2.16.0 à mettre à jour, une borne en ligne 2.16.0. VM 900 à 999, rien sur l'hôte. Attendu :
[utilisateurs-borne-autonome.md](utilisateurs-borne-autonome.md). **Avant tout : `apt install libpcsclite-dev` sur `bu`** (Docker aussi, pour U2).

- **U1. Non-régression** : CI locale avec ISO, `tests/iso/hors-ligne.sh`, `tests/iso/qemu.sh`. Transfert, blanchiment et gravure sans l'option : mêmes
  écrans, mêmes rapports, aucun champ `utilisateur`.
- **U2. Banc du badge** : `cargo build -p barbacane-admind -p barbacane-badge && tests/suite/badge.sh`.
- **U3. Borne neuve** : `pcscd.socket`, `pcscd.service` et `barbacane-badge.service` **inactifs**, paquet `barbacane-badge` installé ; `modprobe -n -v pn533_usb` donne `/bin/false` ; le menu
  tient en 1280 × 768.
- **U4. Mise à jour 2.16.0 vers 2.17.0 par clé signée** (essai principal), borne au profil Standard puis au profil IGI 1300 : mise à jour acceptée,
  **aucun paquet ajouté** (ni `pcscd` ni `polkitd`), redémarrage, transfert **sans** identification comme avant. Page « Utilisateurs » : « Composants
  absents », le badge refuse de se cocher, l'identifiant et le PIN fonctionnent. Au profil IGI, la comparaison montre l'écart. Avec et sans `--debian`.
- **U4 bis. Badge sur cette borne** : seconde mise à jour avec `--version-barbacane --badge` : le rapport dit « composants ajoutés, option décochée »,
  seuls `barbacane-badge` et les paquets de `systeme/badge/paquets.txt` arrivent, services inactifs ; cocher le badge fonctionne. La même mise à jour,
  appliquée directement à une borne 2.16.0, la passe en 2.17.0 sans le badge et sans erreur. À refaire depuis un poste sans Internet.
- **U4 ter. Borne restée en échec** : la borne qui a refusé l'ancienne 2.17.0 fait encore un transfert en 2.16.0, puis accepte la nouvelle.
- **U5. Utilisateur** : créer deux utilisateurs, cocher l'option. Premier transfert : PIN à changer, puis copie. Nom exact dans le rapport, au journal et
  dans l'export signé, vérifié par l'outil ; **aucun PIN** nulle part. Ni la clé de sortie ni son rapport ne portent le nom.
- **U6. Refus** : aucun transfert sans identification ; PIN faux 5 fois (identifiant bloqué, l'autre utilisateur passe), 10 fois en tout (tous bloqués,
  l'administration s'ouvre), blocages gardés après un redémarrage.
- **U7. Passage abandonné** : clé retirée après l'identification ; administration ouverte puis quittée ; 10 minutes sans action ; `barbacane-kiosk` tué.
  À chaque fois, l'utilisateur suivant doit s'identifier.
- **U8. Pannes** : `barbacane-admind` arrêté pendant une analyse, disque des rapports plein : transfert **refusé** avec l'option, message clair, rien écrit
  sur la clé ; sans l'option, comportement de la 2.16.0.
- **U9. Profil IGI 1300** choisi sur une borne neuve : identification active, aucun transfert avant de créer un utilisateur (message clair), option
  impossible à décocher.
- **U10. Lecteur USB simulé** : QEMU `-device usb-ccid` et `ccid-card-emulated`, badge coché. Attendu : `pcscd` voit le lecteur (`journalctl -u pcscd`), **Barbacane
  l'ignore** (autre marque) et l'écran dit « Lecteur de badge non détecté » ; brancher et débrancher dix fois à chaud, aussi pendant un transfert : la borne
  reste utilisable. Puis, sur cette VM d'essai seulement, `--lecteur "QEMU"` dans l'unité `barbacane-badge` : lecteur vu, débranché, revu.
- **U11. Droits** : depuis le compte `barbacane-kiosk`, dans sa session active, `pkcheck` refuse `org.freedesktop.login1.power-off` et
  `org.debian.pcsc-lite.access_pcsc` ; `systemd-analyze security pcscd barbacane-badge` noté.
- **U12. Borne en ligne** : mise à jour, identification du serveur inchangée, page « Utilisateurs » absente, ni `barbacane-badge` ni `pcscd`, y compris avec
  une mise à jour préparée avec `--badge` et envoyée par le serveur.
- **U13. Retour arrière** : mise à jour coupée ou refusée : retour en 2.16.0, transferts possibles.
- **U14. Affichage** : menu, Utilisateurs (vide, 1 et 30 utilisateurs, noms longs, message d'erreur), identifiant, PIN ; 1280 × 768 et 1920 × 1080, jour et
  nuit ; écran tactile.

Pas possible en machine virtuelle : **un vrai ACR122U ou ACR1252U et de vrais badges** ([essai final](lecteurs-badge.md)).
