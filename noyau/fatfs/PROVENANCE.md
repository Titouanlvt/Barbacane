# Provenance

Copie de `losynix/rust-fatfs` (fork de `rafalh/rust-fatfs` 0.4.0, non publiée sur crates.io,
licence MIT), branche `fixes`, révision `488b0f384e8fa61797eae9a32d20e56864e9df67` : celle qu'usbsas
(CEA) épingle depuis `a04d1a4` par `[patch.crates-io]`. Contenu : la branche principale (16/10/2026)
et 7 commits de l'amont usbsas (20/12/2026) : dépassements d'entiers sur la taille des FAT, boucles
infinies de chaînes de clusters, dossier contenant lui-même, clusters hors du volume refusés.
Recopiée le 22/12/2026 pour que la construction ne dépende pas d'un dépôt git externe (dépôt
autonome). Aucune modification du code ; tests, ressources, scripts et exemples non copiés.
Mettre à jour = recopier une révision relue et noter ici sa référence.
