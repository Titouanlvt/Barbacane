# Sécurité

## Signaler une vulnérabilité

Ne pas ouvrir de ticket public. Utiliser le signalement privé de GitHub : onglet **Security**, puis **Report a vulnerability**.
Indiquer la version, l'élément touché (borne, serveur, poste de préparation), les étapes et l'effet constaté.
Ne joindre ni donnée sensible, ni clé, ni journal réel.

Report vulnerabilities privately with GitHub's **Security › Report a vulnerability**. Please do not open a public issue.

## Versions suivies

Seule la **dernière version publiée** reçoit des correctifs. Barbacane est un projet libre sans engagement de durée ni de délai :
une organisation qui l'exploite doit prévoir son propre maintien en condition (`docs/suite/plan-mcs.md`).

## Composants

`systeme/sbom.py` produit la nomenclature des composants Rust au format CycloneDX. Les paquets Debian sont ceux des listes
`systeme/iso/` et `serveur/iso/paquets-serveur.txt`, aux versions de l'ISO construite.
