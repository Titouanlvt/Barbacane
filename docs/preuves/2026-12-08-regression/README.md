# Non-régression complète du 08/12/2026 (branche `menage`, sur la v2.5.1)

Demande de l'utilisateur : « git nettoyé et à jour + doc et test complet que tout fonctionne
toujours ». Branche `menage` créée depuis `main` = v2.5.1 (`1c76adb`).

## Ce que contient la branche

| Commit | Contenu |
|---|---|
| `2150ecc` | dependabot #12 : actix-web 4.20.0 → 4.21.0 (actix-http 3.21.3 → 3.22.3) |
| `02982f7` | dependabot #13 : cc 1.12.0 → 1.13.0 |
| `be82995` | captures de la Console régénérées (`tests/web/captures.sh`), page « Disques des bornes » ajoutée à l'exemple |
| `6a8c2b9` | documentation à jour (CLAUDE.md, AVANCEMENT, README, index de la suite, manuel, notes de version, charte…) |
| `1715ae9` | manuel PDF régénéré (`docs/pdf/generer.sh`) |
| `393cd12` | banc de cérémonie : 7 clés nées dans le TPM depuis la v2.5.0 (défaut du banc, voir plus bas) |
| `db3f4b5` | campagne Proxmox : repli du bouton « Effacer cette clé » en thème Nuit (défaut du banc, voir plus bas) |
| `a9e94da` | **borne** : refus d'analyse lisibles (sans « copié.. », valeurs comparées distinctes), 2 tests (défaut trouvé par la campagne) |
| `dd50fdd` | campagne Proxmox : refus attendu de la clé Rufus de Windows déclaré (`CONTENU/NOM.refus`) |
| `aea547c` | captures de la borne (`docs/captures/borne`) reprises de la campagne |

Les bancs QEMU, la migration et la campagne complète de la 950 ont tourné sur `1715ae9`. Ensuite,
le seul changement de code livré est `a9e94da` (deux messages d'erreur de la borne,
`borne/client/src/app.rs` et `borne/parcours/src/lib.rs`, aucun autre chemin) : il est couvert par
la CI `--iso` (FIN 0 sur `dd50fdd`, puis sur la tête finale) et par une contre-épreuve sur la 950
avec le correctif de la tête (`aea547c`). Le reste ne touche que des scripts de test et la
documentation.

## Résultats

| # | Banc | Révision | Résultat | Preuve |
|---|---|---|---|---|
| a | CI locale `--iso` (fmt, clippy, tests cargo, audit, shellcheck, maj, sauvegarde, TPM ; ISO hors ligne construite, `hors-ligne.sh`, installation QEMU) | `1715ae9` | **FIN 0** (746 tests, 0 échec ; 5 exemples de doc amont marqués `ignore`, inchangés) | [ci-locale-1715ae9/](ci-locale-1715ae9/) |
| a | idem après le correctif de la borne | `dd50fdd` | **FIN 0** (748 tests, 0 échec) | [ci-locale-dd50fdd/](ci-locale-dd50fdd/) |
| b | Borne en ligne chiffrée (QEMU + swtpm, `tests/iso/qemu-chiffrement.sh`), 3 passages, le 1er avec installation SANS TPM refusée | `1715ae9` | **3/3** : 31, 30, 30 OK, 0 échec | [borne-qemu-1.txt](borne-qemu-1.txt), [-2](borne-qemu-2.txt), [-3](borne-qemu-3.txt) |
| c | Serveur (ISO de banc, QEMU, `tests/serveur/qemu-serveur.sh` + comptes + journal/Syslog) | `1715ae9` | **122 OK, 0 échec**, dont la reprise Syslog : n° 1 à 80 contigus, n° 71 (dernier lot confirmé) renvoyé marqué `reprise="1"` | [qemu-serveur.txt](qemu-serveur.txt), [syslog-reprise.txt](syslog-reprise.txt) |
| d | TPM du serveur (`tests/serveur/tpm.sh`, dans la CI) | `1715ae9`, `dd50fdd` | **34 OK, 0 échec** (deux fois) | ci-locale-1715ae9/cargo.log (journal brut non conservé dans le dépôt) |
| d | Cérémonie de la racine (`tests/serveur/ceremonie-qemu.sh`, VM sans réseau, live Debian 13.8 vérifié) | `393cd12` | 1er passage 18 OK + 1 ÉCHEC (défaut du banc) ; après correction **19 OK, 0 échec** | [ceremonie-qemu.txt](ceremonie-qemu.txt), [premier passage](ceremonie-qemu-premier-passage.txt) |
| e | Migration 2.5.0 → tête par mise à jour signée de TEST (borne en ligne chiffrée, `tests/iso/migration-v251.sh`) | ISO 2.5.0 `3a1d2bd` → `.bcu` de `1715ae9` | **14 OK, 0 échec** | [migration.txt](migration.txt), [iso-en-ligne.txt](iso-en-ligne.txt) |
| f | Campagne complète sur la 950, passe 1 (retour à l'instantané « propre » avant chaque scénario) : installation de l'ISO de TEST hors ligne, grub, pin, enrôlement, captures Jour et Nuit, transfert, blanchiment, volumineux (5,6 Go), maj, correctif, contenus réels (bureau, Etcher, Rufus FAT32, Rufus NTFS), Ventoy, veille, grandes ISO (Windows 11 officielle, Debian 13 analysée, exFAT/NTFS/FAT32), clavier, vide, pleine, illisible, retrait, verrouillage | ISO et correctif `1715ae9`, scripts `db3f4b5` | **108 OK, 1 ÉCHEC** (`reel-rufus-ntfs` : refus voulu depuis la v2.1.0, scénario périmé et message défectueux, voir 5) | [950/passe1-resultats.txt](950/passe1-resultats.txt) |
| f | Passe 2 enchaînée (sans retour) : transfert, maj (valide, autre clé, version ancienne), Etcher (image officielle réécrite, la clé démarre), export, journal | idem | **30 OK, 0 échec** | [950/passe2-enchainee-resultats.txt](950/passe2-enchainee-resultats.txt) |
| f | Contre-épreuve : correctif de la tête puis clé Rufus NTFS (refus attendu, message corrigé) | `aea547c` | **7 OK, 0 échec** | [950-rufus/](950-rufus/), [écran](950-rufus/02-refus.png) |
| g | Borne v1 hors ligne : ISO construite et testée (CI `--iso`), ISO de TEST hors ligne construite (`hors-ligne.sh` : aucun paquet réseau) puis installée sur la 950 (f, scénario installation) | `1715ae9`, `dd50fdd` | **OK** | ci-locale-1715ae9/iso.log (journal brut non conservé dans le dépôt), [iso-test-hors-ligne.txt](iso-test-hors-ligne.txt) |

La 950 est éteinte à la fin (`qm status 950` : stopped, dernière ligne de 950-rufus/lanceur.log (journal brut non conservé dans le dépôt)).

Lanceurs (dossier `lab/` du poste, copiés ici) : [lanceurs/](lanceurs/).

## Échecs rencontrés : cause racine et correction

1. **Cérémonie, contrôle « clés du serveur simulé »** (1er passage, 18 OK + 1 ÉCHEC) : le banc
   comptait exactement 6 clés `NeeDansLeTpm` ; depuis la v2.5.0, `barbacane-cles initialiser`
   crée aussi la clé d'échange des clés de secours des bornes (`secours`, `serveur/cles/src/magasin.rs`),
   née dans le TPM : 7 clés (sortie d'initialisation dans le premier passage). Le banc n'avait pas
   été relancé depuis la v2.4.0. **Défaut du banc**, corrigé (`393cd12`) : contrôle nommé des 6 clés
   de signature et de `secours` ; second passage 19 OK.
2. **950, scénario `captures-nuit`** (1er lancement, arrêt de la passe 1) : en thème Nuit l'OCR ne lit
   pas le bouton rouge « Effacer cette clé » ; le repli par coordonnées (19/11, y = 638) précède la
   ligne « Format de la clé » de la v2.1.0, le bouton est maintenant entre y = 651 et 717
   ([capture](950-premier-passage/08-cle-destination.png)) : le clic tombait dans le vide, attente
   d'1 h puis arrêt (`set -e`). **Défaut du banc**, corrigé (`db3f4b5`, y = 684) ; les deux autres
   replis vérifiés sur les captures (« Blanchir la clé », « Valider ») sont justes.
3. **950, passe 2, scénario `maj`** (1er lancement) : paquets « version ancienne » et « mauvaise
   signature » absents : `barbacane-update-prepare` refuse un paquet vide (« paquet vide : rien à
   mettre à jour ») et mon lanceur ne leur donnait ni liste ni paquet. **Défaut du lanceur**, corrigé
   (liste d'images dans les trois paquets).
4. **950, fin du lanceur** : `qm shutdown 950` refusé (« can't lock file … got timeout »). Journal
   système : après `qm rollback` avec mémoire, `qmeventd` nettoie l'ancien QEMU en gardant le verrou
   jusqu'à 30 s (« trying to acquire lock… aborting cleanup… after 30 seconds ») ; l'arrêt immédiat
   attendait 10 s. **Course du banc prouvée**, lanceur corrigé (attente de 40 s puis arrêt réessayé).

5. **950, `reel-rufus-ntfs`** (passe 1) : « image disque trop volumineuse pour une analyse
   complète : 4.4 Go d'images (plafond 4,6 … » d'après l'OCR. Analyse :
   - **valeurs** : l'écran ([capture](950/reel-rufus-ntfs-refus.png)) affiche « 4,4 Go d'images
     (plafond 4,0 Go » : mêmes unités (Go = 10⁹ octets, `go()`), même virgule, 4,4 > 4,0 conforme au
     test `inv.images > PLAFOND_IMAGES` ; « 4.4 », « 4,6 », « 4,8 », « 4,9 » sont des lectures OCR
     du même écran (zéro barré de la police, [OCR](950/reel-rufus-ntfs-ocr.txt)) ;
   - **pas une régression de la 2.5.1** : le plafond de 4 Go d'images analysées intégralement (WIM
     compris) date de la v2.1.0 (`a44651c`, notes v2.1.0, manuel « Grandes images ISO non
     déclarées ») ; la clé Rufus NTFS du lab (`sources/install.wim` + `boot.wim` = 4,4 Go) ne
     passait que le 18/11 (v1.0, campagne finale), le scénario `reel` n'avait plus été joué depuis ;
   - **comportement attendu** pour une clé Rufus de Windows en NTFS : refus clair avant toute
     copie (analyse estimée à 3 h 25 et environ 70 Go d'espace de travail) ; une installation de
     Windows passe par l'ISO officielle déclarée dans la liste signée (scénario grandes-iso : 14 OK) ;
   - **deux défauts réels d'affichage**, corrigés avec tests (`a9e94da`) : « Rien n'a été copié..
     Aucun fichier n'a été copié » (point double, phrase redite : le client ajoutait sa fin au
     message du parcours ; test `refus_sans_point_double_ni_phrase_redite`), et des valeurs
     comparées qui pouvaient s'afficher égales après l'arrondi (4,04 Go « plafond 4,0 Go » ; test
     `refus_du_plafond_lisible`, plus de décimales ou « plus de … ») ;
   - **scénario** mis à jour (`dd50fdd`) : refus attendu déclaré par `rufus-ntfs.refus` dans les
     données du lab ; contre-épreuve sur la 950 avec le correctif de la tête : 7 OK.

Traces du premier lancement : [950-premier-passage/](950-premier-passage/).

## Écarts restants (non bloquants)

- **ISO hors ligne, test QEMU** (erreurs (journal brut non conservé dans le dépôt)) :
  « Failed to activate swap dev-disk-by-diskseq-1-part3.swap - Swap Partition ». Unité créée par
  `systemd-gpt-auto-generator` pour la partition GPT de type swap ; depuis la v2.5.0 (S-08) cette
  partition est effacée puis ouverte par dm-crypt avec une clé éphémère (`barbacane-swap`) : elle
  ne porte plus de signature swap en clair, l'activation automatique échoue sans effet. Déjà présent
  dans la preuve v2.5.1 (`2026-12-08-v2.5.1/ci-iso-hors-ligne-28e054f.txt`). Pour un journal propre :
  masquer l'unité générée ou désactiver l'auto-montage GPT de la swap (choix à faire, version
  suivante). Les deux autres lignes (autovt masqué, freshclam sans réseau) sont voulues.
- **Liens des copies amont du noyau** : `noyau/doc/configuration.md`, `noyau/ntfs/README.md`,
  `noyau/usbsas-hid/README.md` renvoient à des fichiers amont non copiés (`kiosk.md`, `pki.md`,
  images…). Laissés tels quels : ces fichiers sont des copies non modifiées de l'amont (rejeu des
  commits du CEA) ; tous les autres liens relatifs des `.md` du dépôt sont valides (vérifiés par
  script le 08/12).
- PR dependabot #12 et #13 : à fermer après la fusion de `menage`.
- **Clé d'installation Windows (Rufus) refusée** : comportement voulu depuis la v2.1.0 ; si
  l'utilisateur veut laisser passer `install.wim` sans analyse complète, il faudrait étendre la liste
  signée aux fichiers d'une clé (choix à valider, `docs/suite/decisions.md`, 08/12).

## Revue de sécurité du diff

- `Cargo.lock` : seuls actix-web, actix-http (+ arête `impl-more`, déjà présent) et cc changent
  (`cargo metadata --locked` accepté, `cargo audit` sans nouvel avis). actix-web/actix-http ne sont
  tirés que par `noyau/usbsas-analyzer-server`, serveur d'analyse des tests du noyau, **ni livré
  sur la borne ni sur le serveur** ; actix-http 3.22.1–3.22.2 apportent des durcissements
  (GHSA-p4cp-vhp5-73wj : délai sur h2c ; refus des `Host` absents ou invalides, des fragments, des
  `Content-Type` multiples). cc ne sert qu'à la compilation.
- `serveur/web/examples/captures.rs` : exemple de documentation, données d'EXEMPLE uniquement (aucune
  clé réelle, chaînes hexadécimales fictives), hors des binaires livrés.
- `borne/client`, `borne/parcours` (`a9e94da`) : mise en forme de messages d'erreur seulement ; le
  refus reste décidé par la même comparaison `inv.images > PLAFOND_IMAGES` (inchangée), aucun
  nouveau chemin ni entrée.
- Scripts de test (`ceremonie-qemu.sh`, `preuve.sh`, `campagne-rapide.sh`) : contrôles plus stricts,
  coordonnées, refus attendu déclaré ; aucun effet sur le produit.
- Documentation : aucune information sensible ajoutée.
