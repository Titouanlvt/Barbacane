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

## 3. Mise en place, services, renouvellement et pannes

Pas à pas, avec captures : **manuel, §10.14** (`docs/Barbacane-installation.md`). C'est la seule description à tenir à jour.

## 4. Diffusion restreinte et IGI 1300

- **DR** : possible, mais le serveur Checkmk entre alors dans le périmètre à homologuer. Il doit rester dans le réseau d'administration, avec des
  administrateurs identifiés. La page « Réglages et textes » le rappelle quand la lecture est ouverte. Sans besoin, la laisser fermée.
- **IGI 1300** : le serveur n'est pas utilisé à ce niveau. La borne autonome, hors réseau, n'est jamais supervisée.
- Checkmk apprend l'état de sécurité du serveur (antivirus en retard, sauvegarde manquante) : protéger son accès en conséquence.

## 5. Essais

`tests/serveur/checkmk.sh` joue tout avec de vrais Checkmk en conteneur : règle recopiée de la page, découverte, pannes, attaques, arrêt.
Bon le 26/12/2026 avec **Checkmk 2.4.0p44 (Raw)** et **2.5.0p24 (Community)** : 27 contrôles sur chacun
([preuve](../preuves/v2.15.0-checkmk/checkmk-conteneurs.txt)). Le pas à pas du manuel a été
suivi à la souris sur les deux versions, renouvellement du certificat compris. Reste à essayer sur un serveur installé : [essais-2.15.0.md](essais-2.15.0.md), partie K.
