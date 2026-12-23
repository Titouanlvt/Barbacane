# Étude de conformité E2 — NIS 2, ISO/IEC 27001 et usage par une IA

Version 0.1 du 23/12/2026, étude **documentaire** (aucun code modifié), sur `main` au commit `3738052`
(v2.7.0). Elle complète [E1](etude-conformite-e1.md) (ANSSI, RGPD, II 901, IGI 1300), dont elle reprend les
conventions : **FAIT**, **PARTIEL**, **ABSENT**, **ORGANISME** (ne relève pas du logiciel). Elle ne décide rien :
les versions du §6 sont des propositions.

**Barbacane n'est ni certifié, ni homologué, ni qualifié, ni « conforme » à l'un de ces textes.** Il peut aider un
organisme à remplir certaines de ses obligations ; c'est l'organisme qui est contrôlé, certifié ou homologué.

## 1. À retenir

| Texte | Qui est visé | Ce que Barbacane peut apporter | Ce qu'il ne donne pas |
|---|---|---|---|
| **NIS 2** (loi française adoptée, §2) | les entités essentielles et importantes | analyse des supports amovibles, traces, administration tracée | la gouvernance, la déclaration des incidents, la conformité |
| **ISO/IEC 27001:2022** | le système de management (SMSI) d'un organisme | des moyens et des preuves pour une partie de l'annexe A | la certification : elle porte sur un SMSI, pas sur un logiciel |
| **II 901** (Diffusion Restreinte) | les SI qui traitent du DR | voir E1 §4 et le §4 ci-dessous | l'homologation ; les produits agréés |
| **IGI 1300** (Secret, Très Secret) | les SI classifiés | au mieux la borne autonome hors ligne, sur décision de l'autorité (E1 §5) | tout agrément ; la suite en ligne n'est pas prévue à ce niveau |

Cinq écarts nouveaux ou précisés, vérifiés dans le code ou les textes :

1. **Commandes d'administration du serveur non nominatives** dans le journal d'audit (§4, C1).
2. **Signatures antivirales périmées : aucune alerte sur le serveur** (§4, C2).
3. **Conservation réglable à moins de 12 mois**, alors que l'II 901 en demande douze (§4, C3).
4. **Un seul moteur antivirus**, alors que le profil ANSSI des stations blanches en demande plusieurs (§4, C4).
5. **Aucune règle ni aucun compte prévus pour une IA** (§5).

## 2. NIS 2 : état du droit français au 23/12/2026

- La directive (UE) 2022/2555 est transposée par la loi « relative à la résilience des infrastructures critiques et au
  renforcement de la cybersécurité ». Vote de l'Assemblée le 14/12/2026, **adoption définitive par le Sénat le
  15/12/2026** [S1, S2].
- **Promulgation : aucune trace trouvée au 23/12/2026.** La presse l'attend au plus tard le 30/12, sauf saisine du Conseil
  constitutionnel [S1, S3]. Numéro de loi et date d'effet : à compléter après la parution au Journal officiel.
- Une trentaine de décrets restent à paraître, dont celui qui fixe les objectifs de sécurité ; montée en charge
  annoncée jusqu'à fin 2028 [S1, S2].
- Le **ReCyF** v2.5 de l'ANSSI (17/03/2026) donne 20 objectifs : 1 à 15 pour toutes les entités, 16 à 20 pour les seules
  entités essentielles. C'est un **document de travail** : il peut changer avec les décrets [S4].
- Incident important (art. 17 du texte adopté) : notification à l'ANSSI sous **24 h**, complément sous **72 h**, rapport final
  **un mois** après le complément [S5].
- ISO 27001 ne vaut pas conformité à NIS 2 : la loi prévoit une équivalence de normes, à préciser par décret (art. 15) [S5].

### Correspondance avec le ReCyF v2.5

EI : entité importante ; EE : entité essentielle.

| Objectif ou mesure | Apport de Barbacane | État | Reste à faire |
|---|---|---|---|
| **9.7** (EI, EE) analyser les données externes à la réception ; un sas pour clés USB est cité en exemple | borne : ClamAV et YARA, archives ouvertes, seuls les fichiers sains sont copiés | **FAIT** | imposer le passage par la borne : ORGANISME (3.0.0 pour les postes) |
| **9.5** (EI, EE) seuls les supports nécessaires sont connectés | clés enrôlées, politique par site | PARTIEL : le n° de série se copie (S-05) ; les postes ne sont pas contrôlés | 3.0.0 |
| **5.B.2** (EI, EE) bases antivirales à jour | mises à jour signées ; alerte sur la borne au-delà de 7 jours | PARTIEL | alerte sur le serveur (C2) |
| **5.B.3, 5.B.4, 5.B.8** (EI, EE) veille, correctifs, sources authentiques | `.bcu` et `.bms` signés, retour arrière, [plan de MCS](plan-mcs.md) | PARTIEL : délais du plan à valider | nomenclature des composants, adresse de signalement (C6) |
| **10.A, 10.C** (EI, EE) comptes individuels, moindre droit, revue annuelle | comptes nominatifs, 4 rôles, dernier accès | PARTIEL | commandes du serveur (C1) ; revue : ORGANISME |
| **11.A** (EI, EE) comptes réservés à l'administration | Console séparée, certificat et mot de passe, double validation, PIN nominatifs | PARTIEL | C1 ; borne hors ligne : PIN partagé |
| **12.3** (EI, EE), **12.6, 12.7** (EE) qualifier les incidents, garder les preuves | journal chaîné et signé, export Syslog, purge tracée | **FAIT** pour les traces | extrait par incident (C7) ; procédure : ORGANISME |
| **13.1 à 13.3** (EI, EE) sauvegarde, essai annuel, copie protégée | sauvegarde chiffrée et signée, restauration testée | PARTIEL : lancée à la main | planification (C5) ; copie hors site et essai annuel : ORGANISME |
| **18** (EE) configuration durcie | ISO durcies, pare-feu en liste blanche | PARTIEL | faillock, AIDE, services de la Console (C8) |
| **19** (EE) administration depuis des ressources dédiées | interface d'administration distincte | PARTIEL | poste dédié : ORGANISME |
| **20.4, 20.5** (EE) collecte, conservation de 3 mois au moins | export Syslog, 180 jours au minimum | **FAIT** | supervision sous 24 h ouvrées (20.1) : ORGANISME |
| **1 à 4, 6 à 8, 14 à 17** | inventaire des bornes, journaux et documents utiles comme preuves | — | ORGANISME |

### Et le projet lui-même ?

NIS 2 vise l'organisme qui utilise Barbacane, qui devra maîtriser ses fournisseurs (objectif 3) : il demandera
une durée de support, un canal de signalement des failles et la liste des composants.
Texte voisin, visant cette fois les **produits** : le **Cyber Resilience Act**, règlement (UE) 2024/2847. Un logiciel libre non monétisé
y échappe en pratique. Un fabricant qui met un produit sur le marché doit, depuis le 11/09/2026, signaler sous 24 h
les failles activement exploitées ; le reste s'applique au 11/12/2027 [S6]. **À réexaminer avant toute vente.**

## 3. ISO/IEC 27001:2022

La norme (payante) n'a pas été lue : numéros et titres viennent d'une source secondaire [S7]. Les chapitres 4 à 10
(contexte, direction, risques, audit interne, amélioration) relèvent entièrement de l'**ORGANISME**. L'annexe A compte 93 mesures ;
seules celles où Barbacane apporte quelque chose, ou présente un écart, figurent ici.

| Mesure de l'annexe A | Apport | État | Reste à faire |
|---|---|---|---|
| **7.10** supports de stockage | décontamination, blanchiment, enrôlement, trace de chaque passage | **FAIT** | inventaire et mise au rebut des clés : ORGANISME |
| **8.7** logiciels malveillants | ClamAV, YARA, analyse isolée | **FAIT**, un seul moteur antivirus | C2, C4 |
| **5.3** séparation des tâches | 4 rôles, double validation, remises séparées | **FAIT** dans la Console | rôles séparés par machine : 2.11.0 |
| **5.15 à 5.18, 8.2, 8.5** accès, identités, privilèges, authentification | comptes nominatifs, certificat et mot de passe, révocation en une minute environ sur les bornes connectées | PARTIEL | C1 ; facteur matériel (C9) |
| **8.15, 8.16, 8.17** journaux, surveillance, horloges | journal chaîné, export Syslog, contrôle de l'écart d'horloge | PARTIEL | C1, C2 ; surveillance : ORGANISME |
| **5.28, 5.33** preuves, enregistrements | chaîne signée, segments scellés | **FAIT** | C7 |
| **5.34, 8.10, 8.11** vie privée, suppression, masquage | pas de nom de fichier, pseudonymes, purge, espace de travail effacé | **FAIT** | registre et information : ORGANISME (E1 §3) |
| **8.13** sauvegarde | chiffrée, signée, restauration testée | PARTIEL | C5 |
| **8.24** cryptographie | TLS 1.3, TPM, racine hors ligne | **FAIT** ; produits non qualifiés | TPM matériel à éprouver |
| **8.8, 8.19, 8.32** vulnérabilités, installation, changements | `cargo audit`, paquets signés, retour arrière | PARTIEL | C6 |
| **5.21** chaîne d'approvisionnement | dépendances verrouillées, écarts du noyau USB documentés | PARTIEL | C6 |
| **8.9, 8.20 à 8.22** configuration, réseaux | ISO sans question, nftables, deux interfaces | **FAIT** | C8 |
| **8.25 à 8.29** développement sécurisé | revue de sécurité, tests, fuzzing, bancs QEMU et borne réelle | PARTIEL | relecture humaine du code critique (§5.4) |
| **5.24 à 5.27** incidents | alertes et journal | PARTIEL | procédure : ORGANISME ; modèle : C7 |

Pour un audit, l'organisme peut s'appuyer sur la matrice des rôles
([comptes-administrateurs.md](comptes-administrateurs.md)), l'export du journal, les preuves de restauration et le plan de MCS.

## 4. Écarts communs et compléments à E1

| N° | Constat | Texte | Gravité pour la conformité |
|---|---|---|---|
| **C1** | `sudo barbacane-registre` s'exécute sous le compte de service : `acteur_local()` (`serveur/passerelle/src/admin.rs`) inscrit donc le même `admin:uid-…` quelle que soit la personne. Le nom n'est que dans `/var/log/sudo.log` et `auditd`, hors du journal chaîné et de l'export Syslog. | II 901, EXP-GEST-ADMIN : actions d'administration imputables individuellement [S8] ; ReCyF 10.A, 11.A ; ISO 8.15 | **élevée** |
| **C2** | Chaque borne transmet l'âge de ses signatures (`age_signatures_s`), mais le serveur ne s'en sert pas : ni affichage, ni alerte. Seule la borne prévient, à l'écran. | ReCyF 5.B.2 ; ISO 8.7 | **moyenne**, correction simple |
| **C3** | La Console accepte de 180 à 730 jours. L'II 901 (EXP-CONS-JOUR) demande **douze mois glissants**, sauf contrainte légale [S8]. La valeur par défaut (365) convient. | II 901 | **moyenne** : ne pas descendre sous 365 jours pour un SI DR |
| **C4** | Le profil ANSSI des sas et stations blanches (PG-076) demande plusieurs moteurs antivirus (FS5) et le chiffrement complet du disque (FS6) [S9]. Barbacane a ClamAV et des règles YARA ; le disque de la borne **hors ligne** est en clair. | recommandation ; exigée pour présenter un produit à la **qualification** | à décider ; bloquant seulement si une qualification est visée |
| **C5** | Sauvegarde du serveur lancée à la main. | ReCyF 13 ; ISO 8.13 | moyenne |
| **C6** | Ni nomenclature des composants (SBOM), ni `SECURITY.md`, ni durée de support annoncée. | ReCyF 3 et 5.B ; ISO 5.21, 8.8 ; CRA en cas de vente | moyenne |
| **C7** | Pas d'extrait « incident » (une période, une borne, un support) ni de modèle de déclaration 24 h / 72 h / 1 mois. | loi NIS 2, art. 17 ; ISO 5.24 à 5.28 | faible |
| **C8** | faillock, AIDE et durcissement systemd de la Console absents (déjà notés dans `AVANCEMENT.md`). | ReCyF 18 ; ISO 8.9 | moyenne |
| **C9** | Certificat d'administrateur en fichier `.p12`, sans support matériel. L'II 901 (EXP-ID-AUTH) demande une authentification forte, carte à puce à privilégier [S8]. | II 901 ; ISO 8.5 | moyenne à élevée pour le DR |

Rappel du champ : la **Diffusion Restreinte relève de l'II 901**, pas de l'IGI 1300.

## 5. Usage de la suite par une IA

Demande du 23/12/2026 : toute la suite doit être utilisable par une personne et par une IA. C'est possible **si l'IA prépare
et si une personne décide** de ce qui engage la sécurité.

### 5.1 Ce que disent les textes

- ANSSI, *Recommandations de sécurité pour un système d'IA générative* (PA-102, 29/04/2024) [S10] : **proscrire l'usage automatisé
  de l'IA pour des actions critiques sur le SI** (R9) ; limiter ses actions sur des entrées non maîtrisées (R27) ; tout
  journaliser (R29) ; contrôler le code généré (R30) et le limiter dans les modules critiques (R31) ; **ne pas confier de
  données sensibles à une IA générative sur Internet**, les données DR et classifiées étant citées (R34) ; revoir ses droits régulièrement (R35).
- CERT-FR, CERTFR-2026-ACT-016 (13/04/2026) [S11] : agents autonomes réservés à des environnements de test isolés, sans donnée sensible ;
  validation humaine des commandes système et des actions à effet de bord ; les consignes écrites à l'IA ne suffisent pas, car elles se contournent.
- Ce sont des recommandations. Pour un SI DR ou classifié, l'autorité d'homologation décide, IA comprise dans le périmètre.

### 5.2 Où une IA peut intervenir

| Environnement | IA en ligne (Claude, par exemple) | IA locale, sans Internet |
|---|---|---|
| Développement et labo, données fictives | oui | oui |
| Poste de création des ISO, **sans** la clé de signature | oui | oui |
| Serveur en service, SI non sensible | seulement si l'organisme l'accepte (RGPD, sous-traitance) ; contraire au principe « serveur sans Internet » | oui, avec les règles du §5.3 |
| SI **Diffusion Restreinte** | **non** | seulement si elle est incluse dans l'homologation |
| SI **classifié** | **non** | non prévu par Barbacane ; décision de l'autorité |
| Poste de signature, cérémonie de la racine | **non** | **non** |

« Données » comprend les journaux, rapports de passage, sauvegardes, captures d'écran et configurations réseau, pas seulement les fichiers analysés.

### 5.3 Exigences pour un compte d'IA

| N° | Exigence | Aujourd'hui |
|---|---|---|
| **IA-1** | Compte propre, reconnaissable comme automatique (`ia-…`), avec une personne responsable. Jamais le compte ni le PIN d'une personne. | un compte ordinaire peut être créé ; rien ne le distingue |
| **IA-2** | Moindre droit : **lecture seule** par défaut, sans donnée personnelle. Ni `sudo`, ni compte `barbadmin` : root contourne la double validation. | le rôle « lecture seule » existe |
| **IA-3** | L'IA peut **demander** une action sensible, jamais la **valider**. Deux comptes d'IA ne font pas une double validation. | non garanti : un compte d'IA administrateur pourrait valider |
| **IA-4** | Chaque action au journal chaîné, avec le compte d'IA et la personne qui a approuvé. | Console : oui ; commandes : non (C1) |
| **IA-5** | Accès à durée limitée, révocable d'un geste, revu au moins une fois par an. | révocation : oui ; durée : celle du certificat (1 an) |
| **IA-6** | Commandes sans question, à résultat structuré (JSON) et code de retour stable, avec un mode « simulation ». Mêmes contrôles que la Console, **aucune option pour les sauter**. | PARTIEL : commandes à arguments, sortie en texte |
| **IA-7** | Noms de fichiers, étiquettes de clés et contenus sont hostiles : ils peuvent contenir des consignes destinées à l'IA. Ils sont présentés comme des données et ne déclenchent jamais une action. | le serveur ne reçoit aucun nom de fichier (D2) |
| **IA-8** | La suite fonctionne entièrement sans IA. | FAIT |

### 5.4 Qui fait quoi

| L'IA peut faire seule | L'IA prépare, une personne valide | Réservé à une personne |
|---|---|---|
| lire l'état des bornes et les alertes ; vérifier la chaîne d'audit ; vérifier une signature ; construire une ISO de test ; rédiger un rapport | enrôler ou révoquer une borne ; créer un compte ; changer une politique de site ou une durée ; déposer et diffuser une mise à jour **déjà signée** | **signer** une mise à jour et saisir la phrase de passe ; cérémonie de la racine ; validation des actions sensibles ; clé de secours d'un disque ; export de quarantaine ; déclaration d'incident ; acceptation des risques et **homologation** |

Le code de Barbacane est lui-même écrit avec une IA (R30, R31). Le dossier d'homologation doit le dire, et une personne
compétente doit relire les modules critiques avant une mise en service : analyseur, PKI et service des clés, vérification des
mises à jour, contrôle des accès. De même, le rôle d'autorité d'homologation que Claude tient « au mieux » dans
[dossier-homologation.md](dossier-homologation.md) n'a **aucune valeur** et doit revenir à une personne.

## 6. Versions proposées

La 2.8.0 garde son périmètre (charte v2 et 3D). L'ordre des versions suivantes ne change pas.

| Version | Ajout proposé |
|---|---|
| **2.9.0** création des ISO et installeur | C1, préalable à tout usage par une IA ; C2 ; C6 ; commandes sans question et sortie JSON (IA-6), phrase de passe toujours saisie par une personne |
| **2.10.0** premier démarrage, sauvegardes, réglages | C5 ; C3 (minimum de 365 jours pour un profil DR) ; modèle de déclaration d'incident (C7) |
| **2.11.0** installation modulaire, rôles séparés | compte d'IA distinct, qui demande sans pouvoir valider (IA-1 à IA-5) ; C8 ; C9 |
| **2.13.0** liste blanche | C4 : second moteur, ou justification écrite |
| **2.15.0** dépôt vers le SI | analyse d'interconnexion II 901 **avant** la conception (E1, P7) |
| **2.16.0** ergonomie et statistiques | extrait « incident » du journal (C7) |
| À décider | chiffrement du disque de la borne hors ligne (C4) |

D'ici la 2.11.0, une IA n'a sur un serveur en service qu'un compte « lecture seule », hors DR.

## 7. Sources et limites

Consultées le 23/12/2026. Les documents longs ont été lus par extraction automatique, parfois incomplète : **relire le texte officiel avant de le
citer dans un dossier**. Non lus : la norme ISO elle-même, le §5.7 (supports amovibles) du guide DR de l'ANSSI, le détail de l'IGI 1300.

- S1 : [IT for Business, loi Résilience](https://www.itforbusiness.fr/loi-resilience-nis-2-adopte-ce-qui-sapplique-111195)
- S2 : [Presse Agence, adoption définitive](https://presseagence.fr/paris-cybersecurite-le-parlement-adopte-definitivement-la-loi-resilience-et-la-directive-nis-2/)
- S3 : [Solutions Numériques, 16/12/2026](https://www.solutions-numeriques.com/nis2-la-loi-resilience-definitivement-adoptee-15-000-organisations-concernees/)
- S4 : [ANSSI, ReCyF v2.5](https://messervices.cyber.gouv.fr/documents-ressources/20260317_NIS_V2_ReCyF_v2.5.pdf)
- S5 : [Assemblée nationale, texte adopté n° 406 (version provisoire)](https://www.assemblee-nationale.fr/dyn/17/textes/l17t0406_texte-adopte-provisoire.pdf)
- S6 : [LinuxFr, Cyber Resilience Act et logiciel libre](https://linuxfr.org/news/cyber-resilience-act-premiere-echeance-au-11-septembre-et-bilan-pour-le-logiciel-libre)
- S7 : [Advisera, mesures de l'annexe A](https://advisera.com/iso27001/annex-a-controls/)
- S8 : [II 901 du 28/01/2015](https://armement.defense.gouv.fr/sites/default/files/2022-03/7.%20IGI%20901%20du%2028%2001%2015%20pour%20les%20SI%20sensibles_0.pdf)
- S9 : [ANSSI, PG-076, sas et station blanche](https://messervices.cyber.gouv.fr/documents-guides/anssi-profil_de_fonctionnalites_et_de_securite-sas_et_station_blanche_reseaux_non_classifies-v1.0.pdf)
- S10 : [ANSSI, PA-102, IA générative](https://messervices.cyber.gouv.fr/documents-guides/Recommandations_de_s%C3%A9curit%C3%A9_pour_un_syst%C3%A8me_d_IA_g%C3%A9n%C3%A9rative.pdf)
- S11 : [CERT-FR, CERTFR-2026-ACT-016](https://cert.cyber.gouv.fr/actualite/CERTFR-2026-ACT-016)
