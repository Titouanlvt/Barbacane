# Profils de sécurité de la borne autonome (v2.12.0)

Administration → **Profil de sécurité**. Un profil **aligne des réglages** et montre ce qui reste à faire.

> Un profil ne vaut ni agrément, ni homologation, et **n'autorise pas à traiter des informations classifiées**. Cette décision appartient à
> l'autorité d'homologation de l'organisme.

La borne connectée n'a pas cet écran : ses réglages viennent du serveur ([preregles.md](preregles.md)).

## 1. Ce que change un profil

| | Standard | NIS 2 et ISO 27001 | Diffusion Restreinte | Préparation IGI 1300 |
|---|---|---|---|---|
| Journaux et rapports | 1 an au moins | 1 an au moins | 1 an au moins | **5 ans**, non réductible |
| Clés de sortie | au choix | au choix | au choix | **enrôlées seulement**, dès qu'une clé est enrôlée |
| Borne réservée à l'entrée ([détail](entree-seule.md)) | au choix | au choix | au choix | **toujours** ; aucun transfert avant d'avoir désigné les ports et enrôlé une clé de chaque rôle |
| Un compte par administrateur ([détail](comptes-borne-autonome.md)) | au choix | au choix | au choix | **obligatoire** : le PIN partagé ne sert qu'à créer le premier |
| Identifiant et PIN avant chaque transfert ([détail](utilisateurs-borne-autonome.md)) | au choix | au choix | au choix | **toujours**, dès que le profil est choisi |
| Antivirus remis à neuf entre deux passages (ANSSI PG-076) | au choix | au choix | au choix | **toujours** ; la borne prend plus de temps entre deux clés |
| Comparaison | points généraux | points généraux | points généraux | en plus, références de l'IGI 1300 et points propres à ce texte |

Un profil ne raccourcit jamais une durée et ne retire jamais une protection. Repasser à « Standard » lève les obligations sans changer les
réglages. Le changement est inscrit au journal.

## 2. Comparaison, profil « Préparation IGI 1300 »

Elle s'affiche à l'écran et part avec chaque export (`comparaison.md`, daté). Références : [étude E3](etude-conformite-e3.md).

**Couvert par la borne, si elle est réglée**

| Point | Condition |
|---|---|
| Journaux et rapports gardés 5 ans | exports réguliers, 90 jours au plus conseillés |
| Journaux exportés signés et chaînés | automatique ; empreinte de la borne notée à la mise en service, exports vérifiés ([détail](export-signe.md)) |
| Trace de chaque transfert | automatique : clés, opération, dates, résultat |
| Utilisateur identifié à chaque transfert | imposé par le profil ; utilisateurs créés sur la borne |
| Borne dédiée à l'entrée, fonctions indispensables seulement | imposé par le profil ; ports désignés, clés d'entrée et de sortie enrôlées |
| Compte administrateur individuel | imposé par le profil : un compte par personne, deux au moins |
| Clés de sortie enrôlées | au moins une clé enrôlée ; un numéro de série se copie |
| Signatures antivirales de moins de 7 jours | mise à jour chaque semaine |
| Mises à jour signées, sans rien ressortir de la borne | préparées depuis l'ISO |
| Aucun réseau | automatique |
| Disque chiffré et scellé au TPM | poste avec TPM 2.0 et démarrage UEFI, clé de secours créée ; défense en profondeur, non agréée |
| Antivirus remis à neuf entre deux passages | imposé par le profil |
| Plusieurs moteurs antivirus | un deuxième antivirus installé, au choix de l'organisme ([raccord](moteurs-et-liste-blanche.md)) |

**À la charge de l'organisme** : point de connexion agréé ou dérogation (un échange par clé entre classifié et non classifié est interdit par
principe), analyse de risques et homologation, produit de chiffrement agréé ou disque extractible rangé au coffre, locaux et scellés,
habilitation et formation des personnes, contrôle de l'heure, marquage et destruction des supports.

## 3. Par programme

La borne n'a volontairement aucun accès distant ni ligne de commande : le profil et la durée se choisissent à l'écran, après
l'installation. L'état se lit dans `etat.json` de l'export (`profil`, `journaux`, `heure`).
