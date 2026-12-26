# Essais de la reconnaissance d'une borne réinstallée (à jouer sur le PVE)

Règles : [reconnaissance-machine.md](reconnaissance-machine.md). Il faut une VM serveur et deux VM de borne en ligne, chacune avec son **propre TPM virtuel
gardé** entre les installations (ne pas recréer `tpmstate0`).

**Marche normale**

- **R1.** Borne A installée depuis l'ISO 2.15.0, jeton : dans la minute, « Machine prouvée, aucune borne connue ». `systemctl status barbacane-machine`
  sans refus du durcissement (TPM ouvert, réponse en `root:barbacane-agent` 0640). Valider.
- **R2.** Réinstaller A (disque effacé, même TPM) : A est proposée et déjà choisie. Valider : même nom, même identifiant, rapports de passage toujours
  là, ancien certificat révoqué. Nouvelle clé de secours du disque déposée.
- **R3.** Comme R2 par la commande : `borne.demandes` donne `meme_machine`, `borne.valider --remplace` passe sans confirmation.
- **R4.** Redémarrer A deux fois : une seule signature par démarrage, aucune ligne d'erreur dans le journal de l'agent.

**Attaques et erreurs**

- **R5.** Borne B (autre TPM) avec un jeton du même site, l'administrateur choisit A : refusé, A reste connectée. Même chose sans TPM utilisable
  (`systemctl mask barbacane-machine.path` avant le jeton) : refusé, « rien ne prouve ».
- **R6.** Machine de A enrôlée comme « nouvelle borne » : refusé ; accepté après confirmation, puis « Plusieurs bornes » à la demande suivante.
- **R7.** A révoquée (volée), puis réinstallée : avis rouge, rien de proposé, refus sans confirmation.
- **R8.** Clone de A avec son TPM virtuel, démarré pendant que A tourne : noter ce qu'affiche la Console (limite connue).
- **R9.** Disque de A démarré dans une VM au TPM différent, avec la clé de secours : la borne fonctionne, `machine-differente` au journal d'audit.
- **R10.** Jeton d'un autre site sur la machine de A : avis « du site… », remplacement impossible.
- **R11.** Couper le réseau entre la demande et la preuve, puis le rétablir ; couper le courant pendant la validation : reprise sans doublon.

**Versions mélangées**

- **R12.** Borne 2.14.0 enrôlée, mise à jour en 2.15.0 : `machine` apparaît dans `parc/registre.json` au premier démarrage. La réinstaller : reconnue.
- **R13.** Borne 2.15.0 avec un serveur 2.14.0 : enrôlement normal, un seul message par heure. Mettre le serveur à jour : preuve reçue dans l'heure.
- **R14.** Serveur mis à jour de 2.14.0 à 2.15.0, borne enrôlée, puis retour arrière : la 2.14.0 démarre avec ses données d'avant.
- **R15.** Vraie puce TPM (Intel PTT ou puce soudée), dès qu'une vraie borne existe : R1, R2, puis effacer le TPM dans le micrologiciel et refaire R2.

**Non-régression** : CI locale, `tests/suite/machine-tpm.sh`, `ROLES=1 tests/suite/agent-bout-en-bout.sh`, `tests/iso/en-ligne.sh` sur la nouvelle ISO.
