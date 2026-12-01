# Politique de certification — PKI Barbacane suite (v0.2, 01/12/2026 ; v0.1 du 19/11/2026)

Document minimal exigé avant l'étape « Socle » (conception §3.5, §8 étape 0). Il fixe ce que la
PKI émet, avec quoi, pour combien de temps, et comment on révoque. Décisions : `decisions.md`
(D6 cryptographie, D7 racine, D8 révocation). Mécanismes conformes au RGS et au guide des
mécanismes cryptographiques de l'ANSSI.

## 1. Hiérarchie

```
Racine Barbacane (HORS LIGNE, jamais sur un système en réseau ; coffres)
├── CA « serveur »          (HORS LIGNE avec la racine) → certificat TLS du serveur (passerelle et Console)
├── CA « bornes »           (TPM du serveur, service barbacane-cles) → certificats clients des bornes (mTLS)
└── CA « administrateurs »  (TPM du serveur, service barbacane-cles) → certificats des comptes de la Console
```

v2.4.0 : la CA « serveur » reste avec la racine (elle ne signe qu'un certificat par an, à la
cérémonie) ; les CA « bornes » et « administrateurs » sont dans le TPM du serveur, utilisées par le
seul service `barbacane-cles`, jamais par la passerelle (`cles-tpm.md`).

Un identifiant de site (`site-<n>`) figure dans chaque certificat de borne : un futur serveur
central (conception §11) pourra chapeauter plusieurs serveurs de site sans réémettre.

## 2. Algorithmes

| Élément | Clé | Signature |
|---|---|---|
| Racine | ECDSA P-384 | ECDSA-SHA384 |
| CA intermédiaires | ECDSA P-384 | ECDSA-SHA384 |
| Borne, serveur | ECDSA P-256 | ECDSA-SHA256 |
| TLS | 1.3 seul ; `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256` ; groupes `secp384r1`, `secp256r1` | — |

Pas de RSA, pas de SHA-1, pas de TLS 1.2 (refusé côté passerelle et côté agent).

## 3. Profils

| Profil | Durée | Extensions |
|---|---|---|
| Racine | 10 ans | `basicConstraints CA:TRUE, pathlen:1` critique ; `keyUsage keyCertSign, cRLSign` critique |
| CA intermédiaire | 3 ans | `basicConstraints CA:TRUE, pathlen:0` critique ; `keyUsage keyCertSign, cRLSign` critique ; `nameConstraints` : la CA bornes n'émet que des noms `*.bornes.barbacane.invalid`, la CA serveur que le nom du serveur |
| Borne | **90 jours**, renouvelé à mi-vie par l'agent | `keyUsage digitalSignature` critique ; `extendedKeyUsage clientAuth` ; SAN `URI:urn:barbacane:borne:<site>:<uuid>` ; clé générée et non exportable dans le TPM |
| Serveur | 1 an | `keyUsage digitalSignature` critique ; `extendedKeyUsage serverAuth` ; SAN DNS/IP du serveur |

Nom distinctif : `CN=<type> <identifiant>, OU=<site>, O=Barbacane`. Les certificats et clés de
**TEST** du lab portent `O=Barbacane TEST — NE PAS UTILISER EN PRODUCTION` : un serveur en mode
**production** (défaut, v2.4.0) refuse tout certificat qui porte la marque TEST (chaîne du serveur,
CA bornes, CA administrateurs, racine) et vérifie que ses CA sont émises par la racine attendue
(`racine.pem` déposée avec la PKI) ; la cérémonie refuse un nom contenant « TEST ». Seul un serveur
installé depuis une ISO de TEST est en mode test (bandeau visible dans la Console et l'état).

## 4. Émission

- **Borne** : uniquement après un enrôlement validé par un administrateur (jeton 1 h à usage
  unique + comparaison de l'empreinte de la demande affichée sur la borne et dans l'interface web).
  Renouvellement : l'agent présente son certificat valide et une nouvelle demande signée dans le
  TPM ; même identité, pas de nouvelle validation humaine.
- **Serveur** : à l'installation, clé née dans le TPM du serveur, demande (`barbacane-pki demandes`)
  signée par la CA serveur à la cérémonie (§8) ; renouvelée chaque année (même clé, nouvelle demande).
- **CA bornes et administrateurs** : clés nées dans le TPM du serveur, demandes signées par la racine
  lors d'une **cérémonie hors ligne** (§8) ; aucune clé de CA ne sort du serveur.
- **Administrateurs** : par la Console (double validation), ou `barbacane-pki premier-administrateur`
  pour le premier compte ; clé tirée en mémoire, remise dans un `.p12`.

## 5. Révocation

- Motifs : borne volée ou réformée, clé suspecte, changement de site, fin de vie.
- CRL par CA intermédiaire, **validité 7 jours**, republiée chaque jour et à chaque révocation ;
  la passerelle refuse toute connexion si sa CRL est expirée (fail-closed).
- Révocation d'une borne : effet à la connexion suivante (la passerelle lit la CRL à chaque
  poignée de main). Révocation massive : double validation (conception §3.10).
- CRL de la racine (révocation d'une CA intermédiaire) : produite lors de la cérémonie, validité
  1 an, republiée chaque année (`ceremonie-racine.sh crl`) ; CRL de la CA serveur de même.
- Le service des clés tient la liste des révocations de chaque CA du serveur : une CRL ne peut que
  grossir (un composant compromis ne peut pas retirer une révocation).

## 6. Garde des clés

| Clé | Où | Qui |
|---|---|---|
| Racine, CA serveur | clé chiffrée (PKCS#8, scrypt, AES-256 ; phrase en deux moitiés, une par détenteur) sur **deux clés USB** rangées au coffre en deux lieux ; en clair seulement en mémoire du poste de cérémonie | deux détenteurs nommés, présents ensemble |
| CA bornes, CA administrateurs | **TPM du serveur** (nées dans le TPM, ou scellées si le TPM ne connaît pas P-384), non exportables | service `barbacane-cles` (compte dédié) |
| Serveur (TLS) | TPM du serveur, née dans le TPM | service `barbacane-cles` (la passerelle et la Console demandent les signatures) |
| Borne | TPM de la borne, non exportable (prévu) | agent |

Pas de jeton matériel ni de HSM (décision du 01/12/2026). Perte du TPM du serveur : nouvelle
cérémonie et ré-enrôlement des bornes (`cles-tpm.md` §3).

## 7. Journalisation

Toute émission, renouvellement et révocation entre dans le journal d'audit chaîné (conception
§3.9) : empreinte du certificat, numéro de série, sujet, opérateur, horodatage.

## 8. Cérémonie de la racine (production)

Script `serveur/pki/ceremonie-racine.sh` (v2.4.0), éprouvé dans une VM sans carte réseau
(`tests/serveur/ceremonie-qemu.sh`). Matériel : poste sans interface réseau (carte retirée ou
désactivée dans le micrologiciel), **live Debian 13 officiel** (empreinte SHA-256 vérifiée), trois
clés USB : deux **coffres**, une de **transfert** (le script et les demandes du serveur à l'aller,
les certificats et les procès-verbaux au retour). Deux détenteurs présents.

1. **Serveur** : `sudo barbacane-pki demandes /media/transfert/demandes` (demandes du serveur, de la
   CA bornes, de la CA administrateurs, et empreintes des clés du TPM).
2. **Initialisation** (une fois) : `ceremonie-racine.sh initialiser NOM COFFRE1 COFFRE2 TRANSFERT` :
   contrôle du poste (aucune interface réseau, aucune route), racine P-384 (10 ans) et CA serveur
   P-384 (3 ans), clés chiffrées par la phrase en deux moitiés sur les deux coffres, **relues et
   vérifiées sur chacun**, CRL de la racine et de la CA serveur (1 an) ; empreinte SHA-256 de la
   racine lue à voix haute et inscrite au procès-verbal.
3. **Signature** : `ceremonie-racine.sh signer COFFRE TRANSFERT` : contrôle des demandes (signature,
   courbe : P-384 pour les CA, P-256 pour le serveur ; noms), CA bornes et CA administrateurs (3 ans)
   par la racine, certificat du serveur (1 an, noms de la demande) par la CA serveur, chaînes
   vérifiées ; empreintes comparées à celles annoncées par le serveur.
4. **Serveur** : `sudo barbacane-pki deposer /media/transfert/signes` : chaque certificat doit
   correspondre à SA clé du TPM et à la racine ; aucune marque TEST ; CRL initiales signées par le
   TPM ; services démarrés. Puis `barbacane-pki premier-administrateur`.
5. Mémoire effacée, poste éteint ; base des CA recopiée sur le second coffre ; coffres rangés ;
   procès-verbal imprimé et signé ; empreinte de la racine publiée hors bande (note imprimée) et
   embarquée dans l'ISO des bornes.

Chaque commande écrit un **procès-verbal** horodaté (avec son empreinte SHA-256) sur la clé de
transfert ; une tentative interrompue (mauvaise phrase…) est consignée comme telle.

## 9. Renouvellement et révocation

| Objet | Quand | Comment |
|---|---|---|
| Certificat du serveur | chaque année (1 an) | `barbacane-pki demandes` puis `ceremonie-racine.sh signer` (même clé du TPM) puis `barbacane-pki deposer` |
| CRL de la racine et de la CA serveur | chaque année | `ceremonie-racine.sh crl COFFRE TRANSFERT` ; CRL déposées avec la PKI |
| CA bornes, CA administrateurs | avant 3 ans | nouvelle signature des demandes de la même clé (cérémonie) ; changement de clé : réinstallation du serveur |
| CA serveur | avant 3 ans | nouvelle cérémonie d'initialisation de la CA serveur (à faire en 2.x : aujourd'hui, nouvelle racine) |
| Racine | avant 10 ans | nouvelle cérémonie complète, nouvelle empreinte publiée, ISO des bornes refaites |
| Révocation d'une CA intermédiaire | compromission, retrait | `ceremonie-racine.sh revoquer COFFRE TRANSFERT racine SÉRIE MOTIF` ; CRL de la racine déposée |
| Révocation d'un certificat de serveur | compromission | `… revoquer … ca-serveur SÉRIE MOTIF` |
| Borne, administrateur | à tout moment | Console ou `barbacane-registre revoquer` (CRL par le service des clés) |

## 10. Lab (clé de TEST)

La racine de TEST est générée par `serveur/pki/racine-test.sh` ; son nom porte la mention TEST. Elle
n'est jamais embarquée dans une ISO de production. Une ISO de TEST (`--pki-test`) installe un serveur
en **mode test** : ses clés de TEST sont reprises dans le TPM puis effacées à l'installation.
