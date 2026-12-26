# Analyse d'impact relative à la protection des données (AIPD) — trame

Barbacane suite, v0.1 du 19/11/2026, révisée le 22/11/2026 (v2.2.0 : comptes de la Console) et le 23/11/2026 (v2.3.0 : journal structuré, export Syslog, durées configurables, purge). Trame à compléter par le responsable de traitement de
l'organisme qui déploie (nom, DPO, instances consultées). Méthode : celle de la CNIL (PIA).
Décisions prises par défaut : `decisions.md`.

## 1. Description du traitement

| Rubrique | Contenu |
|---|---|
| Finalité | Traçabilité de la décontamination des supports amovibles (qui a présenté quel support, quand, sur quelle borne, avec quel verdict) pour l'investigation des incidents de sécurité. |
| Base légale | Mission d'intérêt public / intérêt légitime de l'organisme à la sécurité de son SI (art. 6.1.e ou 6.1.f RGPD), selon la nature de l'organisme. |
| Personnes concernées | Agents et prestataires utilisant les bornes ; titulaires des comptes de la Console (administrateurs, opérateurs, auditeurs, lecture seule). |
| Données | Identifiant de l'agent (mode Identification ou Authentification), créé sur le serveur ou importé de l'annuaire (LDAPS en lecture seule : identifiant, identifiant stable, état et expiration du compte, v2.14.0) ; pseudonyme dérivé (HMAC-SHA256 à clé du serveur, scellée dans le TPM depuis la v2.4.0), seul nom porté par le journal d'audit ; PIN Barbacane **dérivé** (Argon2id poivré, jamais en clair) ; compteur d'échecs et état de verrouillage ; horodatage ; borne et site ; verdict ; nombre, empreintes SHA-256, extensions et tailles des fichiers (**pas les noms**) ; identifiant du support (fabricant, modèle, n° de série). **Comptes de la Console** (v2.2.0, `comptes-administrateurs.md` §1) : identifiant nominatif, rôle, état, empreinte, numéro de série et échéance du certificat, hachage Argon2id du mot de passe, dates de création, de dernier accès et de changement du mot de passe, compte créateur ; journal d'audit nominatif de leurs actions (connexions, consultations, demandes et validations). La clé privée et le mot de passe du `.p12` ne sont conservés nulle part. **PIN de borne** (v2.6.0, `pin-administrateurs.md`) : empreinte Argon2id poivrée (jamais le PIN), date de définition, copiée sur les bornes en ligne (32 au plus, 7 jours) ; actions faites sur une borne (connexions réussies ou refusées, opérations) inscrites au journal d'audit avec l'identifiant du compte, l'uuid de la borne et l'heure de la borne. |
| Données exclues | Noms de fichiers (D2) ; mots de passe d'annuaire (jamais saisis sur une borne). Contenu des fichiers : seulement si la quarantaine est activée (désactivée par défaut, D3) — l'AIPD doit alors être revue (contenu potentiellement personnel et DR). |
| Destinataires | Administrateurs de site (leur périmètre), auditeurs (lecture seule, identifiants en clair), équipe sécurité lors d'un incident. **Collecteur Syslog de l'organisme** (v2.3.0, si un administrateur l'active par double validation) : copie du journal au format structuré (`journal-structure.md`) — pseudonymes des agents, identifiants des comptes de la Console, jamais de nom de fichier ni de PIN ; sur le **réseau local** seulement (pare-feu : la seule cible validée), TLS 1.3 recommandé (en clair : signalé et journalisé). Le collecteur devient un destinataire du traitement : sa durée de conservation et ses accès relèvent de l'organisme (à reporter au registre). Aucun transfert hors UE ; aucun sous-traitant (serveur sur site, sans Internet). |
| Durée de conservation (comptes de la Console) | Compte : jusqu'à sa suppression (son certificat est alors révoqué) ; « dernier accès » remplacé à chaque connexion ; **actions des comptes (journal des administrateurs) : durée du journal d'audit**, réglée ci-dessous (défaut 1 an) ; journal système (journald, `sudo`) : 1 an. |
| Durée de conservation | **Réglée par l'administrateur dans la Console, par double validation** (v2.3.0, `journal-conservation.md`) : défaut **365 jours**, de **180 à 730 jours** (au-delà de 365 jours, justification à consigner ici par le responsable de traitement) ; une réduction prend effet après un préavis de 7 jours. Même durée pour les rapports de passage, le journal d'audit (segments quotidiens scellés, purgés en gardant la chaîne restante vérifiable), les correspondances identifiant ↔ pseudonyme et les sauvegardes. **Purge effective et tracée**, chaque nuit et au démarrage (tâche `barbacane-conservation`) ; sauvegardes purgées sur le support monté (à monter au moins une fois par mois ; une restauration est suivie d'une purge immédiate). Départ de l'agent (absent de l'annuaire à la synchronisation) : PIN dérivé effacé **aussitôt**, compte inutilisable ; correspondance identifiant ↔ pseudonyme conservée la même durée que les journaux, puis purgée. Quarantaine : 30 jours. Copie chez le collecteur Syslog : durée fixée par l'organisme. *Révision du 20/11/2026 : remplace « comptes supprimés 1 mois après le départ ». Révision du 23/11/2026 : la purge est implémentée (elle ne l'était pas avant la v2.3.0, écart E1 n° 1).* |
| Durée de conservation (borne autonome, v2.12.0) | Réglée sur la borne : **1, 3 ou 5 ans** (défaut 1 an) pour le journal et les rapports, qui portent le numéro de série des clés source et de sortie. Au-delà de 1 an, justification à consigner ici. La suppression n'a lieu qu'après un export confirmé : exporter au moins chaque trimestre. |
| Mode « Aucun » | Aucune donnée personnelle (journal anonyme) : hors champ de l'AIPD. |

## 2. Nécessité et proportionnalité

- Minimisation : pas de nom de fichier, pas de contenu ; identifiant pseudonymisé hors rôle auditeur
  (journal d'audit : pseudonyme seulement ; administrateur : pseudonymes, sauf le compte qu'il saisit) ;
  de l'annuaire, seuls l'identifiant, l'identifiant stable et l'état du compte sont lus (l'état n'est pas conservé) ; mode Aucun : rien n'est conservé même si une
  borne envoie un identifiant.
- Consultations journalisées (v2.3.0) : liste et **détail** des passages (rapport consulté),
  fiche d'un utilisateur (par son pseudonyme), journal, page Conservation et export, **export du
  journal structuré** ; ces traces sont elles-mêmes exportées au collecteur Syslog.
- Le mode est choisi par l'administrateur par site : Identification seulement là où la traçabilité
  nominative est justifiée.
- Information des personnes : affichage sur la borne (« Vos actions sur cette borne sont
  enregistrées… ») et note d'information interne ; consultation des instances représentatives du
  personnel avant mise en service (contrôle de l'activité des agents).
- Droits : accès et rectification auprès du responsable de traitement ; export des entrées d'un
  identifiant depuis l'interface web (rôle auditeur) ; pas de droit d'opposition au-delà de ce que
  permet la finalité de sécurité (à préciser par le DPO).

## 3. Risques

| Risque | Origine | Gravité / vraisemblance (avant) | Mesures | Résiduel |
|---|---|---|---|---|
| Accès illégitime aux journaux | administrateur, attaquant sur le serveur | importante / significative | rôles séparés, 2 facteurs, poste d'administration dédié, audit chaîné exporté, disque chiffré | limitée / limitée |
| Détournement de finalité (surveillance des agents) | hiérarchie | importante / limitée | finalité écrite, accès restreint aux auditeurs, consultations journalisées, information des IRP | limitée / négligeable |
| Fuite des PIN | serveur compromis | importante / limitée | Argon2id (64 Mio) poivré par une clé du serveur **scellée dans le TPM** (v2.4.0 : calcul fait par le service des clés seul, débit limité ; la base volée ne permet aucune attaque hors ligne, la passerelle compromise n'obtient pas le poivre), aucun PIN sur la borne, PIN initial à changer au premier usage, verrouillage après 5 échecs | négligeable / négligeable |
| Fuite des PIN de borne (administrateurs, v2.6.0) | borne en ligne volée et disque lu | importante / limitée | empreintes Argon2id (64 Mio) salées et poivrées (poivre des bornes dérivé du TPM du serveur) ; disque des bornes chiffré (2.5.0) ; 32 entrées au plus, 7 jours ; PIN changés après la perte d'une borne (procédure) ; le PIN seul ne donne accès qu'au mode administrateur d'une borne, devant elle, et chaque action est journalisée à son nom | limitée / négligeable |
| Fuite du compte de service de l'annuaire | serveur compromis | limitée / limitée | compte en lecture seule, droits minimaux, mot de passe chiffré par une clé du TPM (v2.14.0), LDAPS avec CA épinglée, réglage en double validation | négligeable / limitée |
| Verrouillage malveillant de comptes (déni de service) | personne présente à une borne | limitée / limitée | blocage de la borne après 5 refus en 1 h (délai croissant), alertes d'audit, déverrouillage immédiat par l'administrateur | négligeable / limitée |
| Usurpation d'un compte de la Console | administrateur malveillant, vol du `.p12` | importante / limitée | deux facteurs (certificat + mot de passe), double validation des créations et élévations, changement imposé du mot de passe provisoire, `.p12` téléchargeable une fois, journal nominatif des deux administrateurs | limitée / négligeable |
| Conservation excessive | défaut de purge, durée trop longue | limitée / significative | purge automatique quotidienne testée (passages, journal par segments, correspondances, sauvegardes du support monté), plafond de 730 jours, changement par double validation et journalisé | négligeable / limitée |
| Purge abusive (effacement de traces) | administrateurs complices, attaquant | importante / limitée | minimum de 180 jours, préavis de 7 jours pour toute réduction, double validation, purge tracée avant suppression, copie au collecteur Syslog | limitée / négligeable |
| Fuite par l'export Syslog | réseau d'administration, collecteur | importante / limitée | réseau local seulement (pare-feu : la cible validée), TLS 1.3 avec vérification du collecteur et mTLS possible, pseudonymes seulement, en clair signalé en permanence et journalisé ; collecteur sous la responsabilité de l'organisme | limitée / limitée |
| Révélation d'informations sensibles par les noms de fichiers | transmission en clair | importante / significative | noms jamais transmis (D2) | négligeable |
| Exposition de fichiers en quarantaine | serveur, analyste | importante / limitée | quarantaine désactivée par défaut, chiffrée pour une clé hors serveur, activation par double validation, jamais avec un site en mode Aucun (D13, v2.2.0) | limitée / négligeable |

**v2.5.0 (chiffrement des bornes)** : aucune donnée personnelle nouvelle. La clé de secours d'une
borne n'en est pas une ; sa remise inscrit au journal d'audit l'identifiant des deux
administrateurs (demandeur, validateur), traité comme les autres actions d'administration
(conservation réglée en 2.3.0). Le chiffrement du disque des bornes en ligne et la swap à clé
éphémère de toutes les bornes **réduisent** le risque d'accès aux noms de fichiers des rapports
locaux et aux contenus lus (vol ou réforme d'une borne).

**Prévu v2.15.0 (reconnaissance d'une machine)** : le serveur garde l'empreinte d'une clé publique du TPM de chaque borne. C'est un
identifiant de matériel, pas de personne ; ni numéro de série ni adresse n'est lu ([reconnaissance-machine.md](reconnaissance-machine.md)).

## 4. Validation

| Rôle | Nom | Avis | Date |
|---|---|---|---|
| Responsable de traitement | | | |
| DPO | | | |
| RSSI | | | |
| Instances représentatives | | | |
