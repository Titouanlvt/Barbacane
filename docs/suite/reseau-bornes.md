# Réseau des bornes : adresses par le SI ou par Barbacane (v2.15.0)

Deux modes, au choix de l'administrateur :

- **le SI** (par défaut) : votre serveur DHCP donne les adresses, ou chaque borne a la sienne dans son ISO ;
- **Barbacane** : le serveur donne une adresse IPv4 aux **seuls équipements déclarés**, sur le réseau des bornes seulement.

Tant que le mode Barbacane n'est pas choisi, aucun service DHCP ne tourne et le pare-feu reste fermé.

## 1. Quel mode choisir

| Situation | Conseil |
|---|---|
| Le SI gère déjà ce réseau | mode SI, avec une réservation par adresse MAC |
| Réseau réservé aux bornes, isolé, sans DHCP | mode Barbacane |
| Bornes et serveur séparés par un routeur | mode SI : le serveur ne répond pas aux relais DHCP |
| Diffusion Restreinte | mode SI ; sinon, service à justifier au dossier d'homologation (§6) |

**Le SI fournit** (mode SI) : une adresse par borne, le chemin vers le serveur s'il y a un routeur, et rien d'autre. La borne ignore le DNS,
l'heure et le nom de machine donnés par le DHCP. **Aucun DNS n'est nécessaire** : l'adresse du serveur est dans l'ISO de la borne.

## 2. Règles du mode Barbacane

| Situation | Effet |
|---|---|
| Équipement déclaré | toujours la même adresse, bail d'une heure renouvelé tout seul |
| Équipement inconnu | aucune réponse ; alerte « Nouvel équipement » dans la Console et au journal, donc dans l'export Syslog |
| Un autre serveur DHCP répond | mise en service refusée, avec son adresse |
| Un autre serveur DHCP apparaît ensuite | alerte sous dix minutes ; les bornes ne sont pas coupées |
| Réglage refusé | ce qui marchait continue ; pas de nouvel essai sans une nouvelle demande |
| Plage pleine | équipement refusé, avec un message ; agrandir la plage |
| Serveur redémarré, pare-feu rechargé | service remis en place, sous une minute |
| Retour au SI | service arrêté, pare-feu refermé, liste gardée |

Le serveur ne donne ni routeur, ni DNS, ni heure. 500 équipements au plus. IPv4 seulement.

## 3. Régler

**Dans la Console** : **Serveur** → **Réseau des bornes**.

1. Déclarer les équipements à l'avance, un par un ou par liste (une ligne par équipement : adresse MAC, espace, nom).
2. Choisir **Barbacane**, la première adresse et le nombre d'adresses, puis **Demander le changement**. Un second administrateur valide,
   ou le même confirme avec son mot de passe en mode administrateur seul.
3. Ensuite, un équipement inconnu qui demande une adresse apparaît dans la page. L'**autoriser** après avoir vérifié son adresse MAC sur place.

Autoriser ou retirer un équipement demande un seul administrateur. Changer de mode ou de plage en demande deux.

**Par commande**, sur le serveur :

```
sudo barbacane executer reseau.autoriser --mac 02:00:00:00:00:01 --nom "Hall nord"
sudo barbacane executer reseau.autoriser --fichier usb:bornes.txt
sudo barbacane executer reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 50 --simuler
sudo barbacane executer reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 50
sudo barbacane executer reseau.etat --json
sudo barbacane executer reseau.retirer --mac 02:00:00:00:00:01
sudo barbacane executer reseau.regler --mode si
```

`--simuler` cherche aussi un autre serveur DHCP. Une fois la Console ouverte, `reseau.regler` est refusé : le changement passe par la double
validation. Le [fichier de réglages](commandes.md) accepte `[reseau]` et `[[equipements]]`.

L'adresse MAC d'une borne est écrite sur la machine ou dans son BIOS.

## 4. Protections

- **Rien ne parle au service DHCP** sans figurer dans la liste : le tri se fait dans le pare-feu, sur la trame reçue, avant le service.
- **Réseau des bornes seulement** : aucune réponse sur le réseau d'administration.
- **Aucun paquet ajouté** : le service est celui de systemd-networkd, déjà présent, sans droits root.
- **La Console n'agit pas en root** : elle écrit une demande, que le serveur relit et contrôle entièrement avant de l'appliquer.
- **Inconnus bornés** : 64 au plus, un jour au plus, une ligne de journal par dix minutes. Un flot de fausses adresses ne remplit rien.

## 5. Limites

- **Une adresse MAC se copie : c'est un garde-fou, pas une authentification.** L'identité d'une borne reste son certificat, né à
  l'enrôlement ; une machine qui obtient une adresse ne peut rien faire sans lui.
- Un équipement qui se donne lui-même une adresse fixe contourne la liste. Seul le commutateur peut l'en empêcher (802.1X, ports limités).
- Pendant un flot de fausses adresses, un vrai nouvel équipement peut manquer dans la liste : le déclarer à la main.
- Un DHCP du SI qui ne répond qu'à ses propres machines peut échapper à la recherche. **Vérifier avec l'équipe réseau** avant la mise en service :
  deux serveurs DHCP ne doivent jamais répondre sur le même réseau.
- Un équipement réinstallé qui change d'identifiant DHCP attend la fin de son bail, une heure au plus. Les bornes installées
  avec une ISO 2.15.0 ou suivante gardent le leur et n'attendent pas.
- Retour arrière du serveur vers une version antérieure : plus de DHCP. Rendre d'abord les adresses au SI.

## 6. Profils et homologation

Les préréglages ne changent pas ce choix ; la [comparaison](preregles.md) le montre :

| Profil | Mode SI | Mode Barbacane |
|---|---|---|
| Standard, NIS 2 et ISO 27001 | respecté | respecté, réseau réservé aux bornes nécessaire |
| Diffusion Restreinte (II 901) | respecté | écart : service de plus, à justifier |
| Préparation IGI 1300 | sans objet : borne autonome, jamais sur un réseau | sans objet |

Ni l'IGI 1300 ni l'II 901 ne citent le DHCP. Elles demandent de réduire les services au nécessaire et de justifier les autres : c'est ce qui
fonde l'écart ci-dessus. Une homologation reste possible dans les deux modes ; elle est décidée par l'autorité de l'organisme.
À joindre au dossier : le mode choisi, l'isolement du réseau des bornes, la liste des équipements, la réaction prévue à une alerte.

## 7. Messages

| Message | À faire |
|---|---|
| un autre serveur DHCP répond déjà (adresse) | l'arrêter sur ce réseau, ou garder le mode SI ; puis refaire la demande |
| le service DHCP n'a pas démarré | brancher le câble du réseau des bornes, puis refaire la demande |
| plage pleine | agrandir la plage, ou retirer un équipement remplacé |
| Nouvel équipement sur le réseau des bornes | attendu : l'autoriser ; inattendu : chercher la machine et la débrancher |
| réglage illisible | rendre les adresses au SI, puis régler de nouveau |

## 8. Essais

`sudo tests/serveur/dhcp.sh` (Docker, une minute) : vrai service DHCP, vrai pare-feu, vraie commande, une borne cliente et un second serveur DHCP.
Sur le labo : [essais-2.15.0.md](essais-2.15.0.md).
