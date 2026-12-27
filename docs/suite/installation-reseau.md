# Installer les bornes par le réseau (HTTPS Boot, v2.16.0)

**La clé USB reste le choix par défaut, et notre conseil.** L'installation par le réseau est une option décochée, pour les **bornes connectées**
seulement. La borne autonome n'est jamais sur un réseau, même à l'installation.

> **Risque : un serveur piraté, ou sa clé copiée, peut installer une fausse borne, et Secure Boot ne l'empêche pas.**

État des essais : bon en machine virtuelle (micrologiciel OVMF, Secure Boot actif). **Pas essayé sur un vrai poste** ; ni avec une vraie puce TPM
côté serveur.

## 1. Est-ce utile pour vous ?

| Situation | Conseil |
|---|---|
| Première installation de quelques bornes | clé USB : aussi rapide, car il faut de toute façon régler le BIOS de chaque poste |
| Réinstaller souvent, ou loin | réseau possible, si les postes sont compatibles (§3) et le risque accepté |
| Diffusion Restreinte | clé USB ; sinon, écart à justifier (§8) |
| Préparation IGI 1300, borne autonome | clé USB seulement |

Le poste télécharge l'ISO générique des bornes connectées, la garde en mémoire et démarre dessus. L'installation continue comme avec une clé USB, sans
rien télécharger d'autre. L'enrôlement et sa validation restent obligatoires.

## 2. Ce qui protège, ce qui ne protège pas

| Attaque | Protégé ? |
|---|---|
| Faux serveur sur le réseau des bornes | oui : le BIOS n'accepte que le certificat du serveur Barbacane |
| Poste branché par erreur, ou resté réglé sur le réseau | oui : rien n'est effacé sans **EFFACER** tapé devant le poste |
| Poste non choisi | servi seulement si son adresse MAC est dans la fenêtre ; une adresse MAC se copie, c'est un garde-fou |
| ISO abîmée ou remplacée sur le serveur | empreinte contrôlée avant chaque ouverture ; un serveur piraté peut contourner ce contrôle |
| **Serveur piraté** | **non** |
| **Clé du serveur copiée** | **non**, tant que son certificat reste dans les BIOS |

**Secure Boot ne suffit pas** : il contrôle le chargeur et le noyau, pas le reste de l'image. Une ISO modifiée a démarré avec Secure Boot actif
(essayé). Seul le certificat mis dans le BIOS protège : **le BIOS doit avoir un mot de passe**.

Avec une clé USB, l'empreinte de l'ISO se compare à la note de version, sans croire le serveur. Par le réseau, cette comparaison n'existe pas.

**Certificat expiré.** Le micrologiciel ne contrôle pas la date : il accepte un certificat expiré (essayé). Un certificat volé resterait donc valable
sans limite. Ce qui compense : la clé est scellée par le TPM du serveur et n'est ouverte que pendant une fenêtre ; elle ne sert à rien d'autre ; désactiver
l'option la détruit. **Risque restant** : une clé copiée pendant une fenêtre par un attaquant devenu root. Seul remède : retirer le certificat de
**chaque** BIOS (§7).

Le TPM protège la clé au repos : un disque ou une sauvegarde volés ne la donnent pas. Pendant une fenêtre, elle est en mémoire du serveur HTTPS.

## 3. Vérifier qu'un poste est compatible

À faire sur **un** poste de chaque modèle, avant d'en acheter ou d'en prévoir plusieurs.

1. BIOS à jour, mode UEFI, Secure Boot actif.
2. Chercher un menu **HTTP Boot** ou **HTTPS Boot**, souvent dans les réglages du réseau.
3. Chercher un menu pour **ajouter un certificat d'autorité TLS** (souvent « TLS Auth Configuration », « Server CA »). Absent : clé USB.
4. Vérifier que l'adresse `https://…` peut être saisie, ou choisie une seule fois au démarrage.
5. Mémoire : **4 Go au moins**, car l'ISO y est gardée entière.
6. Faire l'installation complète du §5, puis redémarrer : la borne doit démarrer de son disque.
7. Contre-essai : retirer le certificat du BIOS et recommencer. Le poste **doit refuser**. S'il démarre, ne pas utiliser l'installation par le réseau.

Garder le modèle, la version du BIOS et le résultat au dossier.

## 4. Permettre l'installation par le réseau

**Dans la Console** : **Serveur**, **Installation des bornes**. Cocher « J'ai lu ce risque et je l'accepte », puis **Permettre l'installation par le
réseau**. Un second administrateur valide, ou le même confirme avec son mot de passe en mode administrateur seul.

Le serveur crée alors sa clé et son certificat. **Rien n'est encore servi.**

**Par commande** (avant l'ouverture de la Console seulement ; ensuite la double validation est obligatoire) :

```
sudo barbacane executer installation.activer --accepter-risque
sudo barbacane executer installation.certificat --dossier usb:
```

## 5. Installer

1. Page **Installation des bornes** : saisir l'adresse MAC des postes et la durée, de 1 à 8 heures, puis **Demander l'ouverture**. Faire valider.
   Si le serveur donne les adresses ([réseau des bornes](reseau-bornes.md)), déclarer d'abord les postes.
2. Télécharger le certificat `barbacane-installation.cer` et le copier sur une clé USB en FAT32.
3. Dans le BIOS du poste, l'ajouter aux autorités TLS. **Comparer son empreinte** à celle de la page.
4. Démarrer une seule fois en HTTPS Boot, avec l'adresse affichée par la page.
5. L'écran montre le disque qui sera effacé. Vérifier, puis taper **EFFACER** en majuscules. Toute autre réponse repose la question.
6. L'installation se termine seule. Enrôler la borne et la valider, comme d'habitude.
7. **Fermer maintenant**, sans attendre la fin de la fenêtre.

```
sudo barbacane executer installation.ouvrir --mac 0c:9d:92:12:34:56 --heures 2 --simuler
sudo barbacane executer installation.ouvrir --mac 0c:9d:92:12:34:56 --heures 2
sudo barbacane executer installation.etat --json
sudo barbacane executer installation.fermer
```

Fermer et désactiver se font seul, à tout moment, dans la Console ou par commande.

## 6. Protections

- **Fermé par défaut** : aucun service, aucun port, aucune clé tant que l'option est décochée.
- **Fenêtre courte** : 8 heures et 20 postes au plus. Le pare-feu la referme lui-même, même si le reste du serveur est arrêté.
- **Serveur à part** : stunnel (OpenSSL), sous un compte jetable, sans droits root. Il ne voit ni le registre ni les réglages, et ne sait
  répondre qu'à une adresse avec un seul fichier. Réseau des bornes seulement, port 443.
- **TLS 1.2 et RSA** : les micrologiciels essayés ne parlent rien d'autre. Ce serveur est donc séparé de la passerelle, qui reste en TLS 1.3.
- **Aucun secret dans l'image servie** : ni jeton, ni PIN, ni clé. Les ISO personnalisées ne sont jamais servies.
- **Traces** : activation, ouverture, fermeture, refus et chaque téléchargement au journal, avec l'adresse MAC, donc aussi dans l'export Syslog. Alerte
  sur le tableau de bord tant qu'une fenêtre est ouverte.

**Limites.** Entre deux réseaux séparés par un routeur, les adresses MAC ne sont pas visibles : l'installation par le réseau ne fonctionne pas. La Console
ne sait pas si un poste a refusé le certificat : elle voit seulement les téléchargements.

## 7. Revenir en arrière

**Revenir à la clé USB seule** ferme la fenêtre et **détruit la clé**. Retirer ensuite le certificat du BIOS des postes. Réactiver crée une nouvelle clé :
il faut alors changer le certificat dans chaque BIOS. Même chose si l'adresse du serveur change.

**Serveur piraté, ou doute** : désactiver, retirer le certificat de chaque BIOS, réinstaller avec une clé USB les bornes installées par le réseau depuis le
début du doute, et suivre la procédure d'incident du manuel.

La sauvegarde ne contient la clé que scellée. Restaurée sur une autre machine, elle ne s'ouvre pas : désactiver, réactiver, puis changer le certificat
dans chaque BIOS.

## 8. Profils et homologation

| Profil | Clé USB seulement | Réseau permis |
|---|---|---|
| Standard, NIS 2 et ISO 27001 | respecté | écart : risque à accepter et à consigner |
| Diffusion Restreinte (II 901) | respecté | écart : à justifier ; notre conseil reste la clé USB |
| Préparation IGI 1300 | respecté | écart ; sans objet pour une borne autonome |

Ni l'IGI 1300 ni l'II 901 ne citent ce mode d'installation. L'écart est notre conseil : un service de plus, et une image que seul le serveur
garantit. À joindre au dossier si l'option est utilisée : le risque accepté et par qui, les modèles vérifiés (§3), le mot de passe du BIOS, la liste des
postes qui ont reçu le certificat, et la réaction prévue si le serveur est piraté.

**PXE classique : exclu.** Rien n'y prouve l'identité du serveur, et un faux serveur peut fournir son propre installateur malgré Secure Boot.

## 9. Messages

| Message | À faire |
|---|---|
| poste pas déclaré sur le réseau des bornes | le déclarer page **Réseau des bornes**, puis recommencer |
| l'ISO des bornes a changé (empreinte fausse) | ne pas installer ; remettre l'ISO par une mise à jour du serveur, et chercher la cause |
| le serveur d'installation n'a pas démarré | câble du réseau des bornes ; si le TPM ou la carte mère a changé : désactiver puis réactiver |
| l'adresse du serveur a changé | désactiver, réactiver, changer le certificat des BIOS |
| aucun TPM 2.0 | clé USB : la clé d'installation ne pourrait pas être protégée |
| Le poste ne démarre pas, erreur de certificat ou TLS | certificat absent ou ancien dans le BIOS, ou mauvaise adresse ; sinon, clé USB |

## 10. Essais

- `sudo tests/serveur/installation.sh` (Docker, une minute) : vrai serveur HTTPS, vrai pare-feu, vraie commande, attaques et pannes.
- `sudo tests/iso/qemu-installation-reseau.sh ISO DOSSIER` : installation complète, Secure Boot et TPM logiciel, de l'écran du BIOS à la borne démarrée.
- Sur le labo : [essais-2.16.0.md](essais-2.16.0.md).
