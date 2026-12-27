# Préréglages et comparaison avec les textes (v2.10.0)

Page **Serveur → Réglages et textes** de la Console, ou actions `prereglage.apercu`, `prereglage.appliquer`, `prereglage.comparer`.
Un préréglage **aligne des réglages** sur un texte. Il ne rend pas « conforme » : c'est l'organisme qui est contrôlé, certifié ou homologué.

## 1. Ce que change un préréglage

| | Standard | NIS 2 et ISO 27001 | Diffusion Restreinte (II 901) |
|---|---|---|---|
| Journaux et rapports | durée inchangée (180 jours au moins) | portée à 365 jours si elle est plus courte | portée à 365 jours, **plus réductible en dessous** |
| Sauvegarde | chaque jour à 02:30, 14 gardées, si aucun plan n'est actif | idem | idem |
| Comparaison affichée | recommandations | ReCyF, ISO 27001 | II 901, guides ANSSI |

L'aperçu montre les changements avant d'agir. Un préréglage ne raccourcit jamais une durée et ne remplace pas un plan existant.
Il ne touche **pas** ce qui peut bloquer une borne en service (identification obligatoire, clés USB non enrôlées refusées) : ces points
sont montrés comme écarts, avec un lien vers la page où décider, site par site.

Dans la Console, l'application demande un second administrateur (ou le mot de passe, en mode administrateur seul). À la console du
serveur, `prereglage.appliquer` n'est admis qu'avant l'ouverture de la Console.

## 2. Comparaison

Chaque point reçoit un constat : **respecté**, **écart**, ou **à la charge de l'organisme** (locaux, personnes, homologation, produits agréés).
Les limites connues de Barbacane sont affichées comme écarts : un seul moteur antivirus, disque des bornes hors ligne non chiffré,
certificat d'administrateur en fichier. Les références viennent des études [E1](etude-conformite-e1.md) et [E2](etude-conformite-e2.md).

« Adresses des bornes » (v2.15.0) : respecté si le SI les donne ; écart en Diffusion Restreinte si le serveur les donne, à justifier au dossier
([reseau-bornes.md](reseau-bornes.md) §6).

« Installation des bornes par clé USB seulement » (v2.16.0) : écart dès que l'installation par le réseau est permise, avec son risque
([installation-reseau.md](installation-reseau.md) §8).

Le bouton **Exporter l'état daté** (ou `prereglage.comparer --dossier`) produit un document Markdown : date, version, auteur, constats.
Il se joint au [dossier d'homologation](dossier-homologation.md) ou à un audit.

## 3. IGI 1300

Aucun préréglage du serveur : la suite en ligne n'est pas prévue pour ce niveau. La **borne autonome hors ligne** a son propre profil
« Préparation IGI 1300 » (v2.12.0) : [profils-borne.md](profils-borne.md), d'après l'[étude E3](etude-conformite-e3.md).
