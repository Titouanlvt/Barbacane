# Étude de conformité E3 — IGI 1300 et borne autonome hors ligne

Version 0.1 du 25/12/2026, étude **documentaire** (aucun code modifié), sur `main` au commit `b9fe5c1` (v2.10.1).
Elle complète [E1](etude-conformite-e1.md) §5 et porte sur la **borne autonome hors ligne seule** : ni le serveur, ni les
bornes connectées. Elle ne décide rien : les versions du §7 sont des propositions.

**Barbacane n'est ni agréé, ni homologué, ni certifié pour des informations classifiées, et rien ici ne permet de l'écrire.**
L'homologation porte sur un système d'information et se prononce chez l'organisme. Le niveau visé d'abord reste la Diffusion
Restreinte (II 901). Cette étude prépare un éventuel dossier et dit ce qui manque.

## 1. À retenir

1. **La voie n'est pas fermée, mais elle est dérogatoire.** Faire passer des données par support amovible entre un système
   classifié et un système qui ne l'est pas est « par principe interdit » (§6.8.2). Une dérogation demande un besoin
   opérationnel, une analyse de risques et des dispositifs **agréés** par l'ANSSI. Sans dispositif agréé, il faut des mesures
   palliatives, après compte rendu à l'autorité qualifiée (AQSSI) et au haut fonctionnaire de défense et de sécurité.
2. **La borne ferait partie du système classifié.** Les points de connexion lui appartiennent et sont dédiés à cet usage
   (§6.8.2). Une même borne ne peut donc pas servir aussi à un réseau ordinaire.
3. **Aucune fonction ne se corrige en « ajoutant un agrément » au logiciel** : l'agrément est une décision de l'ANSSI sur un
   produit évalué. Une CSPN serait un premier pas réaliste, sans valoir agrément.
4. **Huit écarts relèvent du logiciel** (§4). Les plus importants : la traçabilité (qui, quelle clé, quand), la durée des
   journaux, et la préparation des mises à jour à partir d'un export de la borne.
5. **Rien ne remet en cause la 2.12.0.** Le deuxième antivirus et le chiffrement restent utiles, avec les limites du §5.

## 2. Textes lus

| Texte | Lecture | Portée ici |
|---|---|---|
| IGI n° 1300 du 09/08/2021 (S1) | chapitre 6, §7.1.2.4 à 7.1.2.7, §7.3.2.2, §7.5.1 et 7.5.2, annexe 30 : **lus dans le PDF officiel** | obligatoire pour Secret et Très Secret |
| Arrêté du 09/08/2021 qui l'approuve (S2) | page Légifrance : en vigueur au 10/11/2026, aucune modification affichée | statut du texte |
| Arrêté du 20/08/2024, normes de destruction (S3) | **résumé** d'une copie hors Légifrance | fin de vie des supports |
| ANSSI PG-076, sas et station blanche (S4) | **résumé** des fonctions FS4, FS5, FS7, FS9, FS11, FS13, FS14 | recommandé, réseaux **non classifiés** seulement |
| ANSSI PA-101, interconnexions multiniveaux (S5) | **résumé** partiel | recommandé ; situe le sas comme interconnexion indirecte |
| Cible CSPN de la station Hogo S3Pos (S6) | **résumé** | exemple de démarche d'évaluation |

Un « résumé » vient d'un outil de lecture, pas d'une relecture mot à mot : à relire avant toute citation dans un dossier.
**Non lus** : l'instruction ministérielle n° 900 du 27/08/2025 (ministère des Armées, en vigueur depuis le 01/11/2025), qui peut
ajouter des règles ; l'II 300 (signaux compromettants) ; l'II 910 (articles contrôlés) ; la partie « agréments » du catalogue de
l'ANSSI. On ne sait donc pas s'il existe aujourd'hui une station blanche agréée. Il faut le demander à l'ANSSI.

**Corrections à E1 §5** : l'ANSSI n'est membre **de droit** de la commission que si le SGDSN est l'autorité d'homologation ; dans
les autres cas elle « peut participer » (§6.1.3). L'agrément vise les dispositifs qui sont un « moyen essentiel de protection
contre les accès non autorisés », avec une exception motivée s'il n'en existe pas (§6.5.2), et non chaque composant.

## 3. Trois usages, trois réponses

| Usage | Lecture de l'IGI 1300 | Avis |
|---|---|---|
| **A. Importer** : clé non classifiée → borne → système classifié | Dérogation du §6.8.2. La borne fait partie du système classifié. | Le seul usage à étudier. Borne **dédiée à l'entrée**, qui ne voit jamais de clé classifiée. |
| **B. À l'intérieur** : clés du système, même niveau | §6.8.1 : seules les clés gérées par l'autorité d'emploi sont admises ; leur innocuité est vérifiée (§6.8). | Envisageable, avec une borne au niveau du système et des clés enrôlées. |
| **C. Exporter** : système classifié → extérieur | Même interdiction de principe, avec contrôle de la sortie d'information. | **À exclure.** Un antivirus ne dit pas si un fichier est classifié : la borne ne contrôle pas une fuite. |

Règle commune : une clé qui a pu contenir du classifié l'est au même niveau et ne se branche « en aucun cas » sur un système
non classifié ou de niveau inférieur (§6.8). Conséquences pour l'usage A :

- la clé source doit rester **en lecture seule**. « Blanchir » écrit sur la clé d'entrée : cette fonction est à désactiver ;
- la clé de sortie entre dans le système classifié. Elle ne revient ni sur la borne d'entrée, ni à l'extérieur. Un disque
  gravable **une seule fois** s'y prête mieux ; la borne le refuse aujourd'hui (réinscriptibles seulement) ;
- les journaux et rapports exportés suivent la même règle : ils ne vont pas sur le poste connecté à Internet.

Ce découpage est notre lecture du texte. Seule l'autorité d'homologation peut la confirmer.

## 4. Ce que le logiciel peut apporter

### 4.1 Écarts

| N° | Exigence | État constaté dans le code | Écart |
|---|---|---|---|
| **G1** | Événements archivés au moins **3 ans** (Secret) ou **5 ans** (Très Secret), avec recherche automatisée (§6.6.4.2) | journal système : 1 an et 1 Go au plus (`systeme/journald/barbacane.conf`) ; 5 000 rapports (`max_reports`), soit moins de 5 par jour sur 3 ans ; l'export ne prend que les **90 derniers jours** du journal (`borne/admind/src/main.rs`) | durées trop courtes, et trou dans l'archive si l'export a lieu moins d'une fois par trimestre |
| **G2** | Traçabilité et imputabilité de chaque transfert ; exportation horodatée et attribuée à un utilisateur (§6.8.2) | hors ligne, aucun utilisateur identifié ; le rapport local (`report::detailed`) contient fichiers, empreintes et verdicts, mais **ni la clé source, ni la clé de sortie, ni l'opération faite** | le plus gros écart fonctionnel |
| **G3** | Compte administrateur **individuel** ; compte partagé seulement par dérogation (§6.6.1, §6.6.3.1) | hors ligne : un PIN partagé ; les PIN nominatifs n'existent que sur les bornes en ligne (v2.6.0) | PIN nominatifs hors ligne à créer |
| **G4** | Source de temps unique, ou impossibilité justifiée et compensée (§6.6.4.1) | NTP masqué, normal sans réseau ; aucun écran ni ordre de réglage de l'heure trouvé | réglage par l'administrateur, tracé avec l'ancienne et la nouvelle heure |
| **G5** | Un support classifié ne se connecte jamais à un système non classifié (§6.8) | la préparation des mises à jour Debian lit `dpkg-status`, exporté par la borne sur une clé, sur un poste **connecté à Internet** (`docs/administration.md` §2.2) | calculer le paquet depuis la liste de l'ISO et des mises à jour déjà livrées, sans rien ressortir |
| **G6** | Contrôle d'autorisation et points de connexion dédiés (§6.8.2) ; clés gérées seules admises (§6.8.1) | clés enrôlées **en sortie** seulement, facultatif, par numéro de série copiable (S-05) ; ports par rôle facultatifs | rendre les deux obligatoires dans une configuration dédiée ; enrôlement en entrée pour l'usage B |
| **G7** | Seules les fonctions indispensables sont installées ou actives (§6.6.2) | « Blanchir », gravure et clés démarrables toujours présentes | pouvoir les désactiver, choix visible dans l'état exporté |
| **G8** | Journaux protégés en intégrité et en disponibilité (§6.6.4.3) | journal lisible par root, export non signé ; le journal chaîné n'existe que sur le serveur | chaîner et signer l'export de la borne |

### 4.2 Points déjà favorables

| Exigence | État |
|---|---|
| Innocuité vérifiée avant usage (§6.8) | ClamAV (YARA si l'organisme fournit des règles), archives comprises, refus en cas de doute ; un seul moteur antivirus aujourd'hui |
| Pas d'accès à distance (§6.7.2), flux bloqués (§6.6.7) | aucun réseau : pare-feu fermé hors boucle locale, services réseau masqués |
| Rupture protocolaire (§6.8.2) | lecture de la clé en espace utilisateur, puis fichiers réécrits sur un système de fichiers neuf. C'est un **argument à faire valoir**, pas une équivalence reconnue |
| Configuration durcie (§6.5) | services confinés, `usb_storage` interdit, GRUB verrouillé, aucun clavier |
| Origine et intégrité des mises à jour (§6.6.5) | paquets signés hors ligne, empreintes, pas de retour en arrière |
| Pas de secret dans les journaux (§6.6.4.3) | à vérifier par une relecture dédiée ; non contrôlé ici |

Très Secret demande davantage : identification de l'émetteur et des destinataires (§6.8.2), trace de chaque accès (§6.6.3.1).
**Conseil : limiter toute réflexion au niveau Secret.**

## 5. Conséquences pour la 2.12.0

**Chiffrement des bornes hors ligne.** Utile, avec quatre limites à écrire dans sa documentation :

- LUKS2 n'est pas agréé à notre connaissance : c'est une défense en profondeur. Pour la confidentialité d'un poste éteint,
  l'annexe 30 cite un chiffrement par logiciel **agréé Diffusion Restreinte**, ou une **mémoire de masse extractible** rangée
  dans un meuble de sécurité. Sans produit agréé, le **disque extractible** est la voie la plus simple : à prévoir dès le choix
  du matériel, et à essayer avec le TPM ;
- jeter la clé ne déclasse pas le disque. Il reste classifié même réaffecté (§7.5.2) et, sans effacement par des moyens agréés,
  il est détruit physiquement (S3). Ne jamais afficher « disque réutilisable » ;
- la clé de secours se conserve hors de la borne, protégée au niveau des données. Elle ne figure ni dans un journal, ni dans un export ;
- la clé perdue emporte les journaux : rappeler l'export régulier.

**Deuxième antivirus.** L'IGI ne fixe pas de nombre de moteurs. Le profil PG-076 en demande plusieurs, avec plusieurs sources de
signatures, une mise à jour hors connexion vérifiée, une analyse cloisonnée et un environnement réinitialisé entre deux analyses.
Ce dernier point est à vérifier pour `clamd`, qui reste chargé en permanence. Le moteur doit rester **optionnel** : une nouvelle
fonction ou application demande une nouvelle décision d'homologation (§6.1.6).

## 6. Ce qui ne dépend pas du logiciel

### 6.1 Agrément et évaluation

| Sujet | Ce qu'il faut |
|---|---|
| Point de connexion (§6.8.2) | dispositif agréé, ou dérogation motivée avec mesures palliatives |
| Chiffrement (annexe 30, §7.3.2.2) | produit agréé, ou disque extractible au coffre ; pour le transport d'une clé, produit agréé ou règles du §7.3.2.1 |
| Évaluation du produit | une **CSPN** de la borne serait la première étape. Un concurrent, Hogo S3Pos, l'a suivie ; sa cible exclut l'efficacité de la détection antivirale. Une CSPN demande un périmètre gelé, un commanditaire et un budget |
| Développement | en cas de contrat classifié, sous-traitants habilités et éléments de configuration éventuellement classifiés (§6.3). Un dépôt public reste possible pour le produit, **jamais** pour la configuration d'un site |

### 6.2 Organisme

| Sujet | Référence |
|---|---|
| Autorité d'homologation : l'AQSSI ou la personne qu'elle désigne, hors cas réservés au SGDSN | §6.1.2 |
| Dossier, commission, décision valable 3 ans au plus (Secret) ou 2 ans (Très Secret) | §6.1.3 à 6.1.5 |
| Besoin opérationnel, analyse de risques, audit avant homologation et à chaque renouvellement | §6.8.2, §6.9 |
| Lieu protégé, scellés du boîtier, règles sur les signaux compromettants | §6.4, annexe 30 |
| Personnes habilitées ; revue des droits au moins une fois par an | §6.6.3.1 |
| Marquage du niveau sur la borne et sur les clés | §7.1.2.6, §7.1.2.7 |
| Destruction des disques et clés en fin de vie | §7.5, S3 |

Le projet peut fournir des **pièces du dossier** : architecture, cartographie, procédures, preuves d'essais, nomenclature des
composants, plan de maintien, risques résiduels. L'essentiel existe déjà pour le DR ([dossier](dossier-homologation.md)) ; il
faudrait une version propre à la borne autonome.

## 7. Versions proposées

> **Révision du 25/12/2026** : à la demande de l'utilisateur, la borne autonome reçoit un profil « Préparation IGI 1300 », réuni
> avec le contenu de la 2.12.1 dans la **2.12.0** ; G3, G6, G7 et G8 passent juste après. Ce tableau garde la proposition d'origine ; l'ordre retenu est dans `AVANCEMENT.md`, l'état
> de chaque point dans [profils-borne.md](profils-borne.md).

| Version | Contenu | Pourquoi là |
|---|---|---|
| **2.12.1**, borne, correction | **G1** : durée réglable (1, 3 ou 5 ans), place vérifiée, alerte avant toute suppression, export de tout ce qui n'a pas encore été exporté. **G4** : réglage tracé de l'heure. **G2**, première partie : clé source, clé de sortie et opération dans le rapport local. **G5** : mise à jour préparée sans export de la borne | petites corrections, utiles aussi au DR et à NIS 2 ; aucun nouveau matériel |
| **Après la 2.13.0** (utilisateurs hybrides) | **G2**, suite : utilisateur identifié hors ligne. **G3** : PIN administrateurs nominatifs hors ligne. **G8** : export chaîné et signé | s'appuie sur le travail de la 2.13.0 |
| **Ensuite** | **G6** et **G7** : configuration « entrée seule » (ports et clés imposés, « Blanchir » retiré), sortie sur disque gravable une fois | utile à tout site sensible ; **ne pas la nommer « IGI 1300 »** |
| **Hors version** | dossier type de la borne autonome, choix d'un matériel à disque extractible, question à l'ANSSI, étude de coût d'une CSPN | dépend d'un organisme pilote |

## 8. Ce qui doit rester vrai d'ici là

- La borne autonome fonctionne **sans serveur ni réseau**, mises à jour et clé de secours comprises.
- Chaque ajout (moteur, module) est **optionnel** et visible dans l'état exporté.
- Aucun service en ligne, aucune télémétrie, aucune IA dans le produit.
- Aucun préréglage, écran ou document ne nomme l'IGI 1300 comme un niveau atteint.

## 9. Sources (consultées le 25/12/2026)

- S1 : [IGI n° 1300, PDF du SGDSN](https://www.sgdsn.gouv.fr/files/files/Nos_missions/igi-1300-20210809.pdf), sha256 `fcea34cd9dff0d6cfb88ea62a5118f0545f87bec13047d2dae9148c1fb54147f`
- S2 : [arrêté du 09/08/2021](https://www.legifrance.gouv.fr/loda/id/JORFTEXT000043927068) (copie du 10/11/2026)
- S3 : [arrêté du 20/08/2024, normes de destruction](https://securibase.com/securibase/print/34290) (copie non officielle)
- S4 : [ANSSI-PG-076, sas et station blanche, réseaux non classifiés](https://messervices.cyber.gouv.fr/documents-guides/anssi-profil_de_fonctionnalites_et_de_securite-sas_et_station_blanche_reseaux_non_classifies-v1.0.pdf)
- S5 : [ANSSI-PA-101, interconnexions multiniveaux](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-archi_interco_mn-v1-0.pdf)
- S6 : [cible CSPN 2026/08, Hogo S3Pos](https://messervices.cyber.gouv.fr/visas/ANSSI-CSPN-2026-08-cible.pdf)
- S7 : [arrêté du 27/08/2025, IM n° 900](https://securibase.com/securibase/public/fiche/35849/40554) (arrêté seul, sans l'instruction)
