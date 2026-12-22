# Plan de maintien en condition de sécurité (MCS) — PROJET, à valider

Demandé par l'étude E1 (P6). **Les délais ci-dessous sont une proposition de Claude** : ils engagent
l'exploitant et le mainteneur, l'utilisateur doit les valider. Barbacane n'ayant aucun lien avec
Internet, la veille et la préparation se font sur un poste extérieur, puis hors ligne.

| Composant | Veille | Correction livrée par |
|---|---|---|
| Debian 13 (serveur, bornes) | debian-security-announce ; fin de vie de la 13 à suivre sur debian.org | `.bms` (serveur), `.bcu` (bornes) |
| Dépendances Rust | `cargo audit` à chaque CI locale, et au moins une fois par semaine | nouvelle version |
| usbsas (CEA) | versions et correctifs amont | nouvelle version, écarts dans `docs/noyau/ecarts.md` |
| ClamAV, base de signatures | annonces ClamAV ; base à renouveler régulièrement | `.bcu` |
| Micrologiciels, TPM, shim | avis du constructeur | intervention sur site (re-scellement du disque) |

| Gravité | Exemple | Délai proposé |
|---|---|---|
| Critique | exécution de code par une clé USB ou par le réseau des bornes, clé de signature compromise | paquet en 72 h |
| Élevée | déni de service durable, contournement d'une analyse | 14 jours |
| Modérée ou faible | faille non atteignable dans Barbacane | version suivante |

- **Avant chaque livraison** : CI locale verte, bancs QEMU, mise à jour depuis la version précédente et
  retour arrière prouvés.
- **Déploiement** : serveur d'abord, puis une borne pilote, puis les autres.
- **Clé de signature compromise** : serveur, paquet `--nouvelle-cle` signé avec l'ancienne, à appliquer
  sur place aussitôt ; bornes, réinstallation depuis une ISO portant la nouvelle clé.
- **Versions maintenues** : la dernière publiée ; la précédente ne sert que de retour arrière.
- **Chaque année** : revue de l'homologation, essai de restauration d'une sauvegarde, relecture de ce plan.

Reste à faire : sauvegarde **planifiée** du serveur (E1), aujourd'hui lancée à la main.
