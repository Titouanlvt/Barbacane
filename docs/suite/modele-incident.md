# Modèle de déclaration d'incident (écart C7)

À compléter par l'organisme. Délais de l'article 17 du texte NIS 2 adopté, à compter du moment où l'on a connaissance d'un incident
**important** ([étude E2](etude-conformite-e2.md)) : **24 h**, **72 h**, puis rapport final sous **un mois**. En Diffusion Restreinte, prévenir aussi
l'autorité d'homologation et la chaîne de sécurité de l'organisme. Si des données personnelles sont touchées, la CNIL se notifie à part
(RGPD, article 33 : 72 h). Vérifier l'adresse et la forme demandées par l'ANSSI au moment de l'incident.

## Avant de déclarer : garder les preuves

1. Ne pas réinstaller ni éteindre le serveur ou la borne sans l'accord de la personne chargée de l'incident.
2. Noter l'heure du serveur et l'heure réelle.
3. Console, **Journal** : « Vérifier la chaîne », puis exporter le journal conservé. Par commande : `sudo barbacane executer journal.verifier`.
4. **Passages** : relever la borne, l'heure, les empreintes SHA-256 et les verdicts. Un nom de fichier ne figure que sur la borne.
5. Lancer une sauvegarde (page Serveur) et mettre le support de côté.
6. Si une borne est en cause : la révoquer (`borne.revoquer`) ; elle garde ses rapports.

## 1. Alerte, sous 24 h

| Rubrique | Réponse |
|---|---|
| Organisme, contact joignable jour et nuit | |
| Date et heure de la découverte ; de l'incident, si connue | |
| Ce qui est constaté, en deux phrases | |
| Acte malveillant suspecté ? | oui / non / inconnu |
| Effet possible dans un autre État ou chez un tiers ? | oui / non / inconnu |
| Services touchés | |

## 2. Notification, sous 72 h

| Rubrique | Réponse |
|---|---|
| Mise à jour de l'alerte | |
| Première évaluation : gravité, conséquences, nombre de personnes et de postes | |
| Bornes, sites, supports et comptes concernés | |
| Indices : empreintes SHA-256, nom donné par l'antivirus, numéros de série des supports | |
| Version du serveur et des bornes, date de la base antivirale | |
| Journal vérifié : intact ou non, période exportée | |
| Mesures déjà prises | |

## 3. Rapport final, sous un mois

| Rubrique | Réponse |
|---|---|
| Description détaillée, gravité et conséquences | |
| Cause probable ou menace | |
| Chronologie (heure, fait, source de l'information) | |
| Mesures prises et en cours | |
| Conséquences hors de l'organisme | |
| Ce qui change pour que cela ne se reproduise pas ; responsable, échéance | |

Si l'incident dure encore au bout d'un mois : rapport d'avancement, puis rapport final un mois après la fin du traitement.

L'extrait automatique du journal pour un incident (période, borne, support) est prévu, sans version fixée.
