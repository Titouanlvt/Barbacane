# Provenance

Copie de `losynix/rusb` (fork de `a1ien/rusb` 0.9.4, licence MIT), branche `libusb-1.0.30`,
révision `7fd7df3438841f95a2f3d6c9ea30a8bc505a4b01` : celle qu'usbsas (CEA) épingle depuis `77741b9`
par `[patch.crates-io]`. Contenu : la branche principale (29/12/2025) et 2 commits de l'amont usbsas
(21/12/2026) : libusb 1.0.30 et pointeur d'endpoints nul refusé (CVE-2026-23679 : descripteurs USB
tronqués, corrigée dans libusb 1.0.30 ; crates.io embarque une version antérieure).
`libusb1-sys/libusb` : copie de `libusb/libusb`, étiquette `v1.0.30`, commit
`87a55632db62c9bdc58cd31d3ccfa673f1bb017f` (LGPL-2.1, `COPYING`), dossier `libusb/` et
`msvc/config.h` seulement.
Recopiées le 22/12/2026 pour que la construction ne dépende pas d'un dépôt git externe (dépôt
autonome). Aucune modification du code ; tests et exemples non copiés.
Mettre à jour = recopier une révision relue et noter ici sa référence.
