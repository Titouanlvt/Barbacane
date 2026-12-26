# Supervision du serveur par Checkmk (v2.15.0)

Checkmk peut surveiller le serveur Barbacane : services, disques, sauvegardes, certificats, bornes, antivirus, annuaire.
Il **lit** une page de la Console et ne peut rien commander. C'est facultatif et **fermé par défaut**.

## 1. Pourquoi cette méthode

| Méthode | Ce qu'elle demande sur le serveur | Retenue |
|---|---|---|
| **Page de la Console au format de l'agent, lue par la règle « Individual program call »** | rien de plus : même port, même TLS 1.3, même service | **oui** |
| Agent Checkmk officiel | un programme de plus, lancé en root, un port, une clé de plus | non |
| SNMPv3 | un service et un port de plus, des mots de passe, une table d'objets à écrire | non |
| Export Syslog existant | envoie le journal, pas l'état du serveur ; un serveur muet ne se voit pas | non, il garde son rôle |

La règle existe dans l'édition gratuite. Si la Console s'arrête, Checkmk le voit aussitôt : son service « Check_MK » passe en critique.

## 2. Protections

- **Certificat propre à Checkmk**, émis par l'autorité des administrateurs. Sa clé naît sur Checkmk et n'en sort pas : le serveur ne reçoit que la
  demande.
- **Une seule page, une seule adresse.** Ce certificat n'ouvre que `/checkmk/lecture`, en lecture, depuis l'adresse IPv4 autorisée. Toute autre page,
  même la connexion, répond 403. Volé, il ne sert à rien ailleurs.
- **Double validation** pour ouvrir, changer ou fermer. Le second administrateur compare l'empreinte de la demande. Un changement ou un arrêt
  **révoque** l'ancien certificat aussitôt.
- **Rien de personnel** : des états, des nombres et des dates. Ni nom de personne, de borne ou de site, ni message du journal.
- **Réseau inchangé** : réseau d'administration seulement, aucune règle de pare-feu, aucune route, aucun DNS, aucun SSH.
- **Relevé du système sans droit de root** : chaque minute, sous le compte de la Console, sans réseau, seulement si Checkmk est autorisé.
- Au journal : demandes, validations, arrêt, et une lecture refusée par heure au plus. Les lectures normales n'y sont pas.

## 3. Ce que Checkmk voit

| Service | Attention | Critique |
|---|---|---|
| Barbacane Services | unité du système en échec | pare-feu, service des clés, Liaison bornes, export Syslog, heure ou audit à l'arrêt ; relevé vieux de plus de 5 minutes |
| Barbacane Disques | volume rempli à 80 % | à 90 % |
| Barbacane Sauvegardes | aucune planifiée | en échec, en retard ou sans support |
| Barbacane Intégrité | aucun contrôle encore fait | fichier du système modifié, contrôle arrêté |
| Barbacane Version | mise à jour non appliquée, redémarrage attendu | |
| Barbacane Certificats | certificat à moins de 30 jours, liste de révocation à moins de 2 jours | 7 jours, 1 jour |
| Barbacane Bornes | muette, hors service, à l'heure fausse, certificat à renouveler | |
| Barbacane Antivirus | base d'une borne trop ancienne | |
| Barbacane Enrôlements | **nouvel équipement** : une borne attend une décision, ou une machine inconnue demande une adresse ; adresses des bornes à vérifier (autre serveur DHCP, refus, suivi arrêté) | |
| Barbacane Annuaire, Barbacane Syslog | à vérifier dans la Console | |

Sans annuaire ou sans export Syslog, ces deux services restent OK. Une lecture impossible donne « inconnu », jamais OK. L'état transmis par le
système (sauvegardes, intégrité) est écrit chaque heure ; vieux de plus de 3 heures, il devient critique.

Le détail (quelle borne, quelle erreur) se lit dans la Console.

## 4. Mettre en place

Avant : le serveur Checkmk a une adresse **dans le réseau d'administration**. Le serveur Barbacane n'a pas de route vers les autres réseaux.

Dans la Console : **Serveur** → **Supervision par Checkmk**. La page donne les commandes et les fichiers à copier.

1. Sur Checkmk, sous le compte du site, lancer la commande de l'étape 1. Elle crée la clé et affiche la demande de certificat, puis son
   empreinte.
2. Dans la Console, saisir l'adresse de Checkmk, coller la demande, **Demander l'autorisation**. Un second administrateur compare l'empreinte et valide.
   En mode administrateur seul : comparer l'empreinte soi-même, puis confirmer avec son mot de passe.
3. Sur Checkmk, écrire dans `~/etc/barbacane` les deux fichiers affichés : `checkmk.pem` et `racine.pem`.
4. Dans Checkmk, créer un hôte avec l'adresse du serveur, puis deux règles **pour ce seul hôte** :
   - **Individual program call instead of agent access** : la ligne affichée par la Console ;
   - **Host check command** : *Use the status of the Checkmk Agent*. Le serveur ne répond pas au ping.
5. Lancer la découverte des services : onze services « Barbacane … » apparaissent.

**Par commande**, avant l'ouverture de la Console (ensuite, la double validation est obligatoire) :

```
sudo barbacane executer checkmk.configurer --adresse 10.0.0.5 --demande usb:checkmk.csr --simuler
sudo barbacane executer checkmk.configurer --adresse 10.0.0.5 --demande usb:checkmk.csr
sudo barbacane executer checkmk.etat        # certificat à copier sur Checkmk
sudo barbacane executer checkmk.essayer     # ce que Checkmk lit
sudo barbacane executer checkmk.arreter
```

Le certificat dure un an. Checkmk avertit 30 jours avant. Pour le renouveler : refaire les étapes 1 à 3.

## 5. En cas de problème

| Checkmk affiche | Cause |
|---|---|
| `error: 403` | mauvaise adresse source, ou autre page demandée |
| `certificate revoked` | certificat remplacé ou lecture arrêtée : refaire les étapes 1 à 3 |
| `certificate verify failed`, `unable to get local issuer` | `racine.pem` absent ou d'un autre serveur |
| `Connection timed out` | Checkmk hors du réseau d'administration, ou serveur arrêté |
| « Barbacane Services » critique, « aucun relevé du système » | attendre deux minutes après l'activation ; sinon `systemctl status barbacane-sante.timer` |

Une mise à jour du serveur coupe la Console quelques minutes : prévoir une maintenance (*downtime*) dans Checkmk.

## 6. Diffusion restreinte et IGI 1300

- **DR** : possible, mais le serveur Checkmk entre alors dans le périmètre à homologuer. Il doit rester dans le réseau d'administration, avec des
  administrateurs identifiés. La page « Réglages et textes » le rappelle quand la lecture est ouverte. Sans besoin, la laisser fermée.
- **IGI 1300** : le serveur n'est pas utilisé à ce niveau. La borne autonome, hors réseau, n'est jamais supervisée.
- Checkmk apprend l'état de sécurité du serveur (antivirus en retard, sauvegarde manquante) : protéger son accès en conséquence.

## 7. Essais

`tests/serveur/checkmk.sh` joue tout avec de vrais Checkmk en conteneur : règle recopiée de la page, découverte, pannes, attaques, arrêt.
Bon le 26/12/2026 avec **Checkmk 2.4.0p44 (Raw)** et **2.5.0p24 (Community)** : 27 contrôles sur chacun
([preuve](../preuves/v2.15.0-checkmk/checkmk-conteneurs.txt)). Reste à essayer sur un serveur installé : [essais-2.15.0.md](essais-2.15.0.md), partie K.
