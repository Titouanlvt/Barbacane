# Modules du serveur (v2.11.0)

Un serveur ne garde ouvert que ce qui lui sert. Trois modules se retirent et se remettent ; le reste est le cœur du serveur.

| Module | Retiré |
|---|---|
| `quarantaine` | page et routes fermées, activation refusée ; il faut l'avoir désactivée d'abord |
| `syslog` | export arrêté et refusé, réglage fermé ; il faut l'avoir désactivé d'abord |
| `iso-bornes` | page et téléchargements des ISO des bornes fermés |

- **Par défaut, tout est présent** : une mise à jour ne retire rien.
- Retirer un module n'efface aucune donnée et ne désinstalle aucun fichier. Le remettre le rend tel quel.
- Un module retiré est refusé par le serveur lui-même (page introuvable, 404), pas seulement caché du menu.

## Régler

- **Console**, page Serveur, carte « Modules » : un bouton par module, avec double validation (ou mot de passe redemandé en mode
  administrateur seul).
- **À la console du serveur**, tant que la Console n'a aucun compte : `sudo barbacane executer module.retirer --module quarantaine`,
  `module.ajouter`, `module.lister`. Ensuite, seule la Console décide.
- **Fichier de configuration** : `modules = ["quarantaine", "syslog", "iso-bornes"]` liste ceux à garder.

Marques : `registre/modules-retires/<nom>`, dossier fermé à la Liaison bornes. Chaque changement est au journal d'audit.

Test : `module_retire_puis_remis_a_deux_etapes` (`serveur/web/tests/comptes.rs`).
