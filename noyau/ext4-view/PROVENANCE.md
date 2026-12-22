# Provenance

Copie de `losynix/ext4-view-rs` (fork de `nicholasbishop/ext4-view-rs` 1.0.0, licence MIT ou
Apache-2.0), branche `fixes`, révision `058a0b48e957a0e5a33fd1036f0468aee93024f5` : celle qu'usbsas
(CEA) épingle depuis `86852df` par `[patch.crates-io]`. Contenu : la branche principale
(13/12/2026) et 3 commits de l'amont usbsas (18/12/2026), trouvés par fuzzing : plus de panique sur
un index Htree incohérent, plus d'énorme préallocation, positionnement après la fin de fichier.
Recopiée le 22/12/2026 pour que la construction ne dépende pas d'un dépôt git externe (dépôt
autonome). Aucune modification du code ; tests, images de test, exemples et `xtask` non copiés.
Mettre à jour = recopier une révision relue et noter ici sa référence.
