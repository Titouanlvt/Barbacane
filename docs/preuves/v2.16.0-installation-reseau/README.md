# Preuves 2.16.0 — installation des bornes par le réseau (PVE, 27/12/2026)

Campagne menée sur la tête de publication `fa0e4109`. Détail et triage (essayé / déduit /
impossible sans matériel) dans [essais-2.16.0.md](../../suite/essais-2.16.0.md), section
« Résultats ». Numéros de série masqués ; aucune clé de secours en clair.

- `ci-locale-iso.txt` — CI locale avec ISO sur `fa0e4109` (`FIN 0`) : fmt, cargo, shellcheck,
  audit, atelier, charte, garde-fou Proxmox, assemblage de l'ISO générique.
- `qemu-maj.txt` — banc `tests/serveur/qemu-serveur.sh` en mode mise à jour (I9), parcours de
  `AVANT=2.15.0` à `APRES=2.16.0` puis retours : **100 OK, 0 échec, RC=0**. Après la mise à jour,
  « installation par le réseau fermée, aucun poste autorisé, rien en écoute » (option décochée).
- `captures/` — les cinq nouvelles pages « Installation des bornes » rendues par le vrai code
  (exemple `captures`), thème Jour, 1280 × 768 : fenêtre vide, permise, ouverte, longue, refus (I12).
