# Provenance

Copie de `losynix/bootsector` (fork de `FauxFaux/bootsector` 0.2.0, licence MIT), branche `fixes`,
révision `e0af5342092e85a72adf91f25f152884ac251d9e` : celle qu'usbsas (CEA) épingle depuis
`ca94e13` (« use patched bootsector ») par `[patch.crates-io]`. Contenu : la branche principale de
FauxFaux/bootsector (passage à snafu, `no_std`, 2023, non publiée) et 4 commits de l'amont usbsas
(04/12/2026) : en-têtes GPT plus grands que le secteur et tailles de secteur trop petites refusés
(plus de panique par découpage hors limites sur une table GPT piégée), snafu 0.9.
Recopiée le 07/12/2026 (v2.5.1) pour que la construction ne dépende pas d'un dépôt git externe
(dépôt autonome). Aucune modification du code ; les tests et leurs images (`tests/`) ne sont pas
copiés. Mettre à jour = recopier une révision relue et noter ici sa référence.
