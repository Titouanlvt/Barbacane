# Provenance

Copie de `losynix/ntfs` (fork de `ColinFinck/ntfs` 0.4.0, licence MIT ou Apache-2.0), branche
`dont-panic`, révision `eaf00fab6e27da697726749129e0fa3ee3d5dd1b` : celle qu'usbsas (CEA) épingle
depuis `705197d` (« ntfs: use patched crate ») par `[patch.crates-io]`. Correctifs par rapport à la
0.4.0 de crates.io : index B-tree de profondeur bornée, tailles des Index Records et des entrées
vérifiées (dépassements d'entiers, lectures hors limites) — plus de panique sur un NTFS piégé.
Recopiée le 07/12/2026 (v2.5.1) pour que la construction ne dépende pas d'un dépôt git externe
(dépôt autonome). Aucune modification du code ; les images de test (`img/`) ne sont pas copiées.
Mettre à jour = recopier une révision relue et noter ici sa référence.
