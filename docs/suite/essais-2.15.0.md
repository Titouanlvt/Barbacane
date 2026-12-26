# Essais de la 2.15.0 sur le PVE : adresses des bornes

À jouer sur un pont interne Barbacane sans autre machine, jamais sur l'hôte ni sur un pont partagé. Déjà bon hors PVE :
`tests/serveur/dhcp.sh`, en conteneurs. Fonctionnement attendu : [reseau-bornes.md](reseau-bornes.md).

- **D1. Serveur neuf** : `tests/serveur/qemu-serveur.sh`. Chaînes DHCP vides, `reseau.etat` dit « si », rien sur le port UDP 67.
- **D2. Mise à jour 2.14.0 vers 2.15.0**, puis retour arrière (`MAJ_ISO`) : toujours le mode SI ; `barbacane-reseau.path` actif après la mise à jour ; pare-feu
  et services de la 2.14.0 corrects après le retour.
- **D3. Mise en service dans la Console** : demande par un administrateur, validation par un second, une borne connectée (ISO 2.15.0, `--reseau dhcp`)
  déclarée à l'avance. Elle reçoit son adresse, s'enrôle, envoie son battement et un rapport.
- **D4. Nouvel équipement** : une seconde machine non déclarée démarre. Aucune adresse, alerte dans la Console sous deux minutes, ligne au journal et dans
  l'export Syslog. Autorisée, elle reçoit une adresse.
- **D5. Second serveur DHCP** (dnsmasq dans une VM d'essai, sur le même pont) : avant la mise en service, refus avec son adresse ; après, alerte sous
  dix minutes, et la borne en service garde son adresse.
- **D6. Pannes** : redémarrage du serveur, coupure franche de la VM, câble des bornes débranché au démarrage puis rebranché. La borne retrouve
  le serveur sans intervention.
- **D7. Transfert en cours** : autoriser cinq équipements pendant qu'une borne télécharge une mise à jour. Le téléchargement va au bout.
- **D8. Borne réinstallée** avec la même ISO : même adresse, tout de suite.
- **D9. Durée** : une borne allumée plus de deux heures, donc plusieurs renouvellements de bail, sans perte de contact.
- **D10. Retour au SI** : service arrêté ; la borne retrouve une adresse du DHCP d'essai.
- **D11. Sauvegarde et restauration** : la liste et le mode reviennent sur un serveur réinstallé.
- **D12. Affichage** : page Réseau des bornes en 1280 × 768 et 1920 × 1080, clair et sombre.
