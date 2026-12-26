# Deuxième antivirus et liste blanche (v2.12.0)

État au 25/12/2026 : essayé en machine virtuelle, avec un programme d'essai pour le raccord. **ClamAV est le seul antivirus fourni ; le moteur YARA est présent, sans règle.** Le raccord
d'un deuxième antivirus est facultatif ; aucun vrai produit n'est livré ni essayé.

## 1. Pourquoi

Le [profil ANSSI des sas et stations blanches](https://messervices.cyber.gouv.fr/documents-guides/anssi-profil_de_fonctionnalites_et_de_securite-sas_et_station_blanche_reseaux_non_classifies-v1.0.pdf)
(FS5) demande de « supporter plusieurs moteurs d'antivirus différents » et permet d'en laisser le choix au client. ClamAV est le seul
antivirus libre maintenu que nous ayons trouvé : tout autre moteur suppose une licence. Décision de
l'utilisateur du 25/12/2026 : aucun moteur payant dans Barbacane. Le raccord sert à l'organisme qui en possède déjà un.
YARA est un moteur de règles, pas un antivirus. Le deuxième moteur reste **facultatif** : l'ajouter peut imposer une nouvelle
homologation.

## 2. Deuxième antivirus

`borne/analyzer/src/second.rs`. Il passe après ClamAV et YARA, sur ce qu'ils ont jugé sain, contenu des archives compris.

- **Contrat** : un programme Linux qui analyse le dossier donné en dernier argument et répond par son code de sortie.
- **Vitesse** : mille fichiers par lancement. Un lot qui n'est pas entièrement sain est coupé en deux jusqu'au fichier en cause.
- **Refus par défaut** : code inconnu, délai dépassé ou moteur interrompu, le fichier est refusé. Avant chaque transfert, le moteur
  doit reconnaître le fichier d'essai EICAR ; sinon tout le transfert est refusé (licence expirée, service arrêté, base absente).
- **Archive qu'il ne sait pas ouvrir** (mot de passe) : Barbacane l'a ouverte, son avis sur chaque fichier contenu suffit.
- **Cloisonnement** : lancé dans bubblewrap, système en lecture seule, `/tmp` vide, noms de fichiers remplacés par des numéros.
  Le réseau reste limité à la machine elle-même par systemd. Le service du moteur, s'il en a un, tourne hors de ce bac à sable.
- **Limite** : le texte des liens symboliques sains d'un zip ou d'un 7z (moins de 4 Ko) n'est lu que par ClamAV et YARA.

### Installer un moteur

Il arrive dans une mise à jour signée (`barbacane-update-prepare --debs DOSSIER`), avec un petit paquet Debian qui pose
`/etc/barbacane/second-moteur.toml`. Exemple pour ESET Server Security, d'après sa
[documentation](https://help.eset.com/essl/13.2/en-US/on_demand_scan_via_terminal.html), **non essayé** :

```toml
nom = "ESET"
commande = ["/opt/eset/efs/bin/odscan", "--scan"]
codes_sains = [0]
codes_menace = [1, 50]
# version = ["programme", "option"]    première ligne affichée dans les rapports (facultatif)
# delai = 14400                        secondes, pour tout un transfert
```

Fichier absent : pas de deuxième moteur. Fichier incorrect : l'analyseur ne démarre pas, rien n'est copié.

### À vérifier pour le moteur choisi

1. Debian 13, démarrage sécurisé, sans Internet ni télémétrie, licence hors ligne.
2. Signatures mises à jour hors ligne, sans retour à une version antérieure, livrées dans nos paquets signés.
3. Lancement par le compte `barbacane-analyzer`, sans droit supplémentaire (`NoNewPrivileges`), système en lecture seule.
4. Protection en temps réel exclue de `/var/lib/barbacane/travail`, sinon elle supprime les fichiers pendant l'analyse.
5. Aucun nettoyage : le moteur signale, il ne modifie pas.
6. Mémoire et durée sur la borne visée.

## 3. Liste blanche de fichiers

`listes/fichiers-autorises.sha256`, dans une mise à jour signée. Mêmes règles que les images officielles (empreinte SHA-256 exacte),
mais pour tout fichier, même dans une archive ; usbsas ne la lit pas.

- Un fichier reconnu n'est lu par **aucun** moteur ; le rapport le classe à part, « reconnu, non analysé ».
- La liste livrée **remplace** la précédente ; une liste vide retire toutes les autorisations.
- **Écart avec la décision du 21/11/2026**, qui prévoyait une liste « gérée sur le serveur et diffusée aux bornes » : elle est ici
  préparée et signée sur le poste de préparation. Le serveur diffuse le paquet, mais un serveur piraté ne peut pas faire accepter un
  virus à toutes les bornes, et les bornes hors ligne en profitent aussi. Confirmé par l'utilisateur le 25/12/2026. Une page de la Console qui
  propose des fichiers à signer peut venir après la 2.11.0.

## 4. Règles YARA supplémentaires

PG-076 demande aussi « plusieurs sources de signatures ». La borne est livrée sans règle YARA et ne cite YARA, à l'écran et
dans le rapport, que si des règles valides sont chargées. Le poste de préparation peut y ajouter le paquet « Core » de
[YARA Forge](https://yarahq.github.io), gratuit (`borne/update/barbacane-yara-forge`) : menu **Mettre à jour**, ou
`maj-borne.preparer --yara-forge`. Ni le dépôt ni l'ISO ne contiennent ces règles.

Filtre, sur le paquet du 20/12/2026 (4 151 règles gardées sur 5 088) :

- **Licences** : 417 règles sans licence reconnue sont écartées. La liste des licences admises est fermée ; auteurs et licences restent dans le fichier.
- **Règles trop larges** : 252 règles « indicateur » de ditekSHen et « outil » sont écartées. Une seule règle suffit à refuser un fichier, et
  celles-ci refusaient des documents RTF et des installateurs sains.
- **Règles peu sûres** : 201 règles notées moins de 75 par YARA Forge sont écartées (75 est sa note par défaut ; en dessous, l'auteur parle
  d'indice suspect). L'une d'elles refusait `Clipchamp.Widgets.exe`, livré avec Windows 11. On y perd surtout des règles pour journaux de
  serveurs et pilotes, mais aussi quelques-unes utiles sur une clé : archives RAR piégées (CVE-2025-8088), Excel et OneNote piégés.
- **Règles du bac à sable CAPE** : 62 règles qui portent `cape_options` sont écartées. Elles posent des points d'arrêt dans la mémoire d'un
  programme déjà suspect. L'une d'elles refusait `handle.exe` de Sysinternals.
- **Règles écartées par leur nom** : 5. Trois reconnaissent du code de bibliothèque présent dans des programmes sains (`libstdc++`, livrée
  avec KeePassXC ; scipy ; programmes écrits en Go), deux des protecteurs que des éditeurs honnêtes utilisent aussi (Themida, Obfuscar).
- Un paquet tronqué, au format inattendu ou de moins de 3 000 règles gardées est refusé.

Mesures en conteneur, sur un cœur : 2 secondes de chargement, 160 Mo de mémoire, 500 Mo au pic. Core entier a refusé à tort 8 fichiers sains sur
279 961, le filtre aucun ; mais le filtre a été réglé sur ces fichiers. Ensuite, sur 76 364 autres fichiers sains (260 paquets Windows et
les documents de 32 sources Debian, 7,2 Go), le paquet filtré n'en a refusé aucun. Sur Windows 11, il a refusé un fichier sain,
d'où le tri par note. Le paquet ainsi trié a refusé 2 fichiers de 48 installateurs (62 656 fichiers), puis 36 fichiers sur 22 157 programmes
et bibliothèques Windows (24 Go : conda-forge, paquets MinGW et Wine de Debian, PyPI), dont 34 bibliothèques scipy par une seule règle.
Les règles en cause sont écartées ; le paquet du 18/10/2026 donnait les mêmes alertes.

Critères comparés pour ces quatre règles, sur les 4 218 gardées jusque-là :

| Critère | Règles perdues | Des 4 règles en cause, écartées | Retenu |
|---|---|---|---|
| Les 4 noms seulement | 4 | 4 | non : rien contre les règles voisines |
| Règles automatiques de Malpedia | 1 621 (38 %) | 2 | non : 2 sur 1 621 se trompent, et 1 427 n'ont aucune séquence en commun avec les 22 157 programmes |
| Une seule séquence d'octets suffit | 164 (4 %) | 1 | non : on perdrait xz piégé, 3CX, Cobalt Strike |
| Séquences trop courtes (règles de Malpedia) | aucun seuil utile | 0 | non : les deux règles en cause ont des séquences plus longues que la médiane |
| Bac à sable CAPE, et 5 noms | 67 (1,6 %) | 4 | **oui** |

**Limites** : le gain de détection n'est pas mesuré. Le filtre a été réglé sur ces fichiers : un autre programme sain peut encore être refusé.
S'il l'est, l'autoriser par son empreinte (§3). Si les règles de Malpedia se trompent encore, les écarter toutes (et baisser `MINIMUM`).
Le téléchargement est protégé par HTTPS, sans signature vérifiée ; la signature de la mise à
jour protège ensuite les règles jusqu'à la borne. Une règle que le moteur refuse est ignorée, les autres restent actives.

## 5. Environnement réinitialisé entre deux analyses

PG-076 le demande. État réel, d'après le code :

| Élément | Entre deux transferts |
|---|---|
| 7-Zip, programme du deuxième moteur | neuf à chaque lancement, dans un bac à sable |
| Fichiers reçus et extraits | effacés : le volume chiffré est recréé avec une clé neuve |
| `barbacane-analyzer` (YARA y tourne), usbsas, service des disques | redémarrés avec ce volume |
| `clamd` | **reste chargé** par défaut ; neuf avec le réglage `antivirus_neuf` |
| Service éventuel du deuxième moteur | non redémarré : à traiter avec le produit choisi |

**Par défaut, l'exigence n'est donc pas remplie pour `clamd`** : un fichier qui le piégerait garderait la main jusqu'au
redémarrage de la borne.

Le réglage **`antivirus_neuf`** (Administration → Limites d'analyse → « Antivirus neuf à chaque passage ») le redémarre
au retour à l'accueil. Il est imposé par le profil « Préparation IGI 1300 » de la borne autonome, et **désactivé par défaut** ailleurs tant que la durée n'est pas mesurée sur la 950 (essai B8).

- Commande du service d'administration : `{"op":"set_antivirus_neuf","enabled":true,"token":"…"}`, PIN exigé ; état lu dans
  `status`, champ `antivirus_neuf`. Un profil active le réglage par `Ctx::set_antivirus_neuf(true)`.
- Pendant le rechargement, l'écran affiche « Préparation de la borne » et n'accepte aucune clé. Une clé branchée trop tôt est
  prise en compte dès que l'antivirus répond.
- Si l'antivirus ne redémarre pas, ou ne répond pas en 5 minutes, la borne est hors service et réessaie seule.
- La durée est écrite dans le journal système de la borne : `antivirus prêt en N s`.

## 6. Essais

[Liste de la 2.12.0](essais-2.12.0.md), partie B ; résultats dans les [notes de version](../notes-de-version/v2.12.0.md#preuves).
