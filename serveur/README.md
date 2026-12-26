# Serveur Barbacane (suite en ligne)

Serveur de gestion des Bornes connectées : Liaison bornes (passerelle), Console (interface web), Journal
d'audit, Quarantaine. Vue d'ensemble FAIT/PRÉVU : `docs/suite/README.md` ;
conception : `docs/conception-barbacane-suite.md` ; décisions : `docs/suite/decisions.md`.

**Rien ici n'entre dans la Borne autonome** : `systeme/iso/build-iso.sh` (profil hors-ligne, le
défaut) n'utilise pas ce dossier, et `tests/iso/hors-ligne.sh` le vérifie sur l'ISO produite.

| Dossier | Rôle | Doc | Tests |
|---|---|---|---|
| `pki/racine-test.sh DOSSIER` | PKI de **TEST** seulement (racine, CA bornes/serveur/administrateurs, CRL) ; jamais dans le dépôt | `docs/suite/politique-certification.md` | utilisé par les tests ci-dessous |
| `pki/ceremonie-racine.sh`, `pki/barbacane-pki` | cérémonie de la racine hors ligne (procès-verbaux, deux clés USB chiffrées) et outil PKI du serveur (v2.4.0) | `docs/suite/cles-tpm.md`, `politique-certification.md` | `tests/serveur/ceremonie-qemu.sh` |
| `cles/` | service des clés `barbacane-cles` : toutes les clés et secrets du serveur dans le TPM 2.0, sockets par rôle ; clé d'échange des clés de secours des bornes (v2.5.0) | `docs/suite/cles-tpm.md`, `chiffrement-bornes.md` | `cargo test -p barbacane-cles`, `tests/serveur/tpm.sh` |
| `protocole/` | messages borne ↔ serveur, partagés avec `borne/agent` | `docs/suite/protocole-agent.md` | `cargo test -p barbacane-protocole` |
| `passerelle/` | passerelle mTLS (service et enrôlement), registre, utilisateurs, rapports, quarantaine ; commande `barbacane-registre` | `docs/suite/serveur-socle.md`, `serveur-utilisateurs.md`, `quarantaine.md` | `cargo test -p barbacane-passerelle` (openssl requis) |
| `audit/` | journal d'audit chaîné SHA-384, points de contrôle P-384 | `docs/suite/serveur-maj-audit.md` | `cargo test -p barbacane-audit` |
| `maj/barbacane-plancher-prepare` | plancher de version signé des mises à jour | `docs/suite/serveur-maj-audit.md` | — |
| `web/` | interface web d'administration (mTLS, charte v2, sans JavaScript) | `docs/suite/serveur-web.md` | `cargo test -p barbacane-web` |
| `iso/build-iso-serveur.sh` | ISO du serveur (LUKS2 scellé TPM, nftables, Podman sans root) ; `--help` | `docs/suite/serveur-iso.md` | `tests/serveur/qemu-serveur.sh`, `tests/iso/serveur-config.sh` |
| `iso-bornes/barbacane-iso-borne` | personnalisation des ISO de bornes embarquées (enrôlement sans saisie) | `docs/suite/serveur-iso-bornes.md` | `tests/iso-bornes/` |
| `commande/` | commande `barbacane` du serveur : guide de premier démarrage et actions sans question | `docs/suite/commandes.md` | `cargo test -p barbacane-serveur`, `tests/serveur/qemu-commande.sh` |
| `maj-serveur/` | mises à jour signées du serveur (`.bms`), retour arrière | `docs/suite/maj-serveur.md` | `tests/serveur/qemu-serveur.sh` avec `MAJ_ISO` |
| `sauvegarde/barbacane-sauvegarde` | sauvegarde chiffrée et signée, restauration | `docs/suite/serveur-iso.md` | `tests/serveur/sauvegarde.sh` |
