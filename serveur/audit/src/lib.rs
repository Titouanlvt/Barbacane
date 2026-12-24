//! Journal d'audit chaîné du serveur Barbacane (conception §3.9, `docs/suite/serveur-maj-audit.md`).
//!
//! - **Schéma strict** : chaque ligne est un [`Enregistrement`] JSON dont la forme est
//!   canonique (la ligne doit être exactement la sérialisation de son contenu : champ inconnu,
//!   répété, réordonné ou espace ajouté → refus) ; chaque texte est borné en longueur et en jeu
//!   de caractères ; aucun nom de fichier (D2).
//! - **Chaînage SHA-384** : `prec` = SHA-384 de la ligne précédente (96 zéros pour la première) ;
//!   `n` = numéro d'ordre à partir de 1.
//! - **Ajout seul** : ouverture `O_APPEND`, jamais de réécriture ni de troncature (compatible
//!   avec l'attribut `chattr +a`), verrou exclusif `flock` entre écrivains.
//! - **Points de contrôle signés** (ECDSA P-384 / SHA-384, D6) par une **clé d'audit distincte**,
//!   que le processus exposé au réseau (passerelle) ne lit jamais : `barbacane-audit sceller`,
//!   lancé périodiquement sous un compte dédié, vérifie toute la chaîne puis ajoute un
//!   enregistrement `point_de_controle` qui signe le numéro et l'empreinte du dernier.
//! - **Export** des empreintes des points de contrôle, à sortir du serveur chaque jour :
//!   une réécriture complète du journal (même re-signée avec une clé volée) ou une troncature
//!   devient détectable.
//! - **Segments scellés** (v2.3.0, `docs/suite/journal-conservation.md`) : `barbacane-audit
//!   conservation` scelle puis range le journal actif dans `audit-segments/` une fois par jour
//!   (UTC) ; le nouveau segment s'ouvre par un enregistrement [`Evenement::SegmentOuvert`] signé
//!   qui ancre la chaîne (numéro et empreinte du dernier enregistrement du segment précédent).
//!   Un segment plus ancien que la durée de conservation est purgé (événement
//!   [`Evenement::SegmentPurge`] inscrit AVANT la suppression) : les segments restants se
//!   vérifient depuis l'ancre signée.
//! - **Format structuré** ([`structure`]) : une ligne JSON par événement, champs stables, horodatage
//!   RFC 3339 UTC, identifiant, gravité RFC 5424 ; c'est le message envoyé au collecteur Syslog.
#![forbid(unsafe_code)]

pub mod conservation;
mod segments;
pub mod structure;

pub use segments::{Lecture, SegmentPurge, nom_segment};

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};

/// Version du schéma portée par chaque NOUVEL enregistrement. La version 2 (v2.3.0) ajoute
/// les segments, purges, réglage de conservation et Syslog ; les lignes de version 1 restent
/// lues telles quelles (journal d'un serveur 2.2.0), mais un événement de la version 2 n'est
/// jamais accepté dans une ligne de version 1.
///
/// La version 3 (v2.4.0) ajoute le remplacement signé de la clé d'audit
/// ([`Evenement::CleAuditRemplacee`]).
///
/// La version 4 (v2.6.0) ajoute les actions faites sur une borne en ligne au nom d'un
/// administrateur connecté par son PIN nominatif ([`Evenement::AdministrationBorne`]).
pub const VERSION_SCHEMA: u16 = 4;
/// Taille maximale d'une ligne (sans le saut de ligne).
pub const TAILLE_ENREGISTREMENT_MAX: usize = 2048;
/// Contexte signé avec chaque point de contrôle (séparation des usages de la clé).
pub const CONTEXTE_SIGNATURE: &str = "barbacane-audit-v1 point-de-controle";
/// Contexte signé avec chaque ouverture de segment (ancre de la chaîne).
pub const CONTEXTE_ANCRE: &str = "barbacane-audit-v2 ouverture-de-segment";
/// Contexte signé par la clé SORTANTE lors d'un remplacement de la clé d'audit (v2.4.0).
pub const CONTEXTE_TRANSITION: &str = "barbacane-audit-v3 remplacement-de-cle";
/// En-tête SubjectPublicKeyInfo d'une clé publique ECDSA P-384 (point non compressé).
const SPKI_P384: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// Empreinte « précédente » du premier enregistrement.
pub fn empreinte_initiale() -> String {
    "0".repeat(96)
}

/// SHA-384 (hexadécimal minuscule) d'une ligne du journal, sans son saut de ligne.
pub fn empreinte(ligne: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA384, ligne))
}

// ───────────────────────────── Schéma ─────────────────────────────────────────────────────────

/// Battement anormal (journalisé au changement d'état, pas à chaque battement).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Anomalie {
    HorlogeDerivee,
    HorsService,
    BorneRefusee,
}

/// Motif de refus d'un paquet ou d'un plancher de mise à jour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusMaj {
    CleAbsente,
    NonSigne,
    SignatureInvalide,
    FormatInvalide,
    TropGros,
    PlancherAbsent,
    SousLePlancher,
    VersionNonCroissante,
    PlancherEnRecul,
}

/// Données purgées par la conservation (v2.3.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjetPurge {
    /// Rapports de passage (fichiers et index).
    Passages,
    /// Sauvegardes chiffrées présentes sur le support monté.
    Sauvegardes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultatMaj {
    Appliquee,
    Echec,
}

/// Verdict d'un passage rapporté par une borne (protocole §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictPassage {
    Sain,
    Menace,
    Refuse,
    Erreur,
}

/// Résultat d'une vérification d'utilisateur demandée par une borne
/// (`docs/suite/serveur-utilisateurs.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultatUtilisateur {
    Acceptee,
    /// Identifiant inconnu ou PIN faux.
    Refusee,
    PinAChanger,
    /// Compte verrouillé (5 échecs) : refusé sans vérifier le PIN.
    Verrouille,
    /// Borne bloquée (trop d'échecs sur cette borne).
    BorneBloquee,
    /// Mode du site incompatible (mode Aucun, PIN absent ou superflu) : rien n'est conservé.
    HorsMode,
}

/// Événements audités. Toute évolution change [`VERSION_SCHEMA`] — exception : les ajouts
/// des étapes « mises à jour », « utilisateurs » et « rapports de passage » (20/11/2026), faits avant toute
/// installation du serveur, gardent la version 1 (aucun journal existant à relire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Evenement {
    JetonCree {
        site: String,
        expire_le: u64,
    },
    EnrolementDemande {
        demande: String,
        empreinte: String,
    },
    EnrolementValide {
        demande: String,
        borne: String,
    },
    EnrolementRefuse {
        demande: String,
    },
    Revocation {
        borne: String,
        motif: String,
    },
    CrlPubliee {
        numero: u64,
    },
    CertificatRenouvele {
        borne: String,
    },
    BattementAnormal {
        borne: String,
        anomalie: Anomalie,
        ecart_s: i64,
    },
    PlancherInstalle {
        version_min: u64,
    },
    MajDeposee {
        version_maj: u64,
        sha256: String,
        taille: u64,
    },
    MajRefusee {
        sha256: String,
        refus: RefusMaj,
    },
    MajDiffusee {
        version_maj: u64,
    },
    MajProposee {
        borne: String,
        version_maj: u64,
    },
    MajTelechargee {
        borne: String,
        version_maj: u64,
    },
    MajRapportee {
        borne: String,
        version_maj: u64,
        resultat: ResultatMaj,
    },
    /// Utilisateurs (étape 4) : JAMAIS d'identifiant en clair ni de PIN, seulement le
    /// pseudonyme `u-<16 hex>` (HMAC-SHA256 à clé du serveur), ou `inconnu`.
    UtilisateursImportes {
        source: String,
        ajoutes: u64,
        retires: u64,
        actifs: u64,
    },
    UtilisateurVerifie {
        borne: String,
        utilisateur: String,
        resultat: ResultatUtilisateur,
    },
    /// Alerte : 5 échecs consécutifs, compte verrouillé jusqu'au déverrouillage.
    UtilisateurVerrouille {
        utilisateur: String,
        borne: String,
    },
    /// Alerte : trop d'échecs sur une borne, vérifications refusées jusqu'à `jusqua`.
    BorneBloquee {
        borne: String,
        jusqua: u64,
    },
    PinReinitialise {
        utilisateur: String,
    },
    PinChange {
        utilisateur: String,
        borne: String,
    },
    UtilisateurDeverrouille {
        utilisateur: String,
    },
    UtilisateursPurges {
        nombre: u64,
    },
    ModeSite {
        site: String,
        mode: String,
    },
    PolitiqueUsbSite {
        site: String,
        entree_non_enrolees: String,
    },
    CleUsbEnrolee {
        cle: String,
        fabricant: String,
        site: String,
    },
    CleUsbRetiree {
        cle: String,
    },
    /// Politique d'un site servie à une borne (au changement de version seulement).
    PolitiqueServie {
        borne: String,
        version_politique: u64,
    },
    /// Rapport minimal de passage reçu d'une borne (protocole §10) : JAMAIS de nom de fichier
    /// ni de chemin (D2) ; une ligne par partie nouvellement reçue (un rejeu n'en ajoute pas).
    RapportPassage {
        borne: String,
        passage: String,
        partie: u32,
        verdict: VerdictPassage,
        fichiers: u64,
    },
    /// Autre action d'administration (consultation, export…) : nom court.
    Administration {
        action: String,
    },
    /// Quarantaine (étape 11, ajout du 20/11/2026 avant toute installation : version 1
    /// gardée). `action` : nom court (`activation-refusee`, `reception`, `export-valide`…) ;
    /// `element` : identifiant d'élément ou de demande, uuid de borne, ou `-`. Jamais de nom de
    /// fichier ni de contenu.
    Quarantaine {
        action: String,
        element: String,
    },
    /// Écrit seulement par [`Journal::sceller`].
    PointDeControle {
        jusqua: u64,
        empreinte: String,
        cle: String,
        signature: String,
    },
    // ── Version 2 (v2.3.0) ──
    /// Première ligne d'un segment ouvert par la rotation (écrite seulement par
    /// [`Journal::tourner`]) : signe `precedent` (numéro du dernier enregistrement du segment
    /// rangé) et `empreinte` (SHA-384 de sa ligne). Une fois le segment précédent purgé, c'est
    /// l'ancre qui permet de vérifier les segments restants.
    SegmentOuvert {
        precedent: u64,
        empreinte: String,
        cle: String,
        signature: String,
    },
    /// Segment supprimé par la conservation : numéros extrêmes et empreinte de sa dernière
    /// ligne (celle que l'ancre du segment suivant signe). Inscrit AVANT la suppression.
    SegmentPurge {
        premier: u64,
        dernier: u64,
        empreinte: String,
    },
    /// Purge de données personnelles par la conservation : `avant` = limite (secondes Unix,
    /// tout ce qui est reçu avant est supprimé).
    Purge {
        objet: ObjetPurge,
        nombre: u64,
        avant: u64,
    },
    /// Durée de conservation appliquée (après double validation, ou valeur par défaut posée
    /// à la migration) ; `effective_le` : date d'effet (préavis d'une réduction).
    ConservationReglee {
        jours: u32,
        effective_le: u64,
    },
    /// Export Syslog : `action` (`configuration`, `clair`, `injoignable`, `reprise`,
    /// `debordement`, `perte`…), `detail` (mode et cible, ou numéros), jamais de secret.
    Syslog {
        action: String,
        detail: String,
    },
    // ── Version 3 (v2.4.0) ──
    /// Remplacement de la clé d'audit (migration vers le TPM), écrit seulement par
    /// [`Journal::changer_cle`] : `ancienne` et `nouvelle` = points publics (hex) ; `signature`
    /// = signature par la clé SORTANTE de `precedent` (numéro de l'enregistrement qui précède),
    /// `empreinte` (sa ligne) et `nouvelle`. Le point de contrôle qui suit est signé par la
    /// NOUVELLE clé : la chaîne reste vérifiable de bout en bout, avec l'ancienne comme avec
    /// la nouvelle clé publique.
    CleAuditRemplacee {
        precedent: u64,
        empreinte: String,
        ancienne: String,
        nouvelle: String,
        signature: String,
    },
    // ── Version 4 (v2.6.0) ──
    /// Action d'administration faite SUR une borne en ligne, rapportée par la borne :
    /// `administrateur` = identifiant du compte de la Console connecté par son PIN nominatif
    /// (`pin-partage` : ancien PIN de la borne, avant la distribution des PIN nominatifs ;
    /// `inconnu` : identifiant saisi absent du cache, jamais recopié) ; `action` : opération
    /// (`connexion`, `set_limits`, `apply_update`…) ; `le_borne` : heure de la borne. Jamais de PIN.
    AdministrationBorne {
        borne: String,
        administrateur: String,
        action: String,
        resultat: String,
        le_borne: u64,
    },
}

/// Identifiant ou mot court : `[A-Za-z0-9._:+~=-]`, 1 à 128.
pub fn ident_valide(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:+~=-".contains(&c))
}

fn hex_valide(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

impl Evenement {
    /// Contrôle des champs (longueurs, jeux de caractères).
    pub fn valider(&self) -> bool {
        use Evenement::*;
        match self {
            JetonCree { site, .. } => ident_valide(site),
            EnrolementDemande { demande, empreinte } => {
                ident_valide(demande) && hex_valide(empreinte, 64)
            }
            EnrolementValide { demande, borne } => ident_valide(demande) && ident_valide(borne),
            EnrolementRefuse { demande } => ident_valide(demande),
            Revocation { borne, motif } => ident_valide(borne) && ident_valide(motif),
            CertificatRenouvele { borne }
            | BattementAnormal { borne, .. }
            | MajProposee { borne, .. }
            | MajTelechargee { borne, .. }
            | MajRapportee { borne, .. } => ident_valide(borne),
            RapportPassage { borne, passage, .. } => ident_valide(borne) && ident_valide(passage),
            MajDeposee { sha256, .. } | MajRefusee { sha256, .. } => hex_valide(sha256, 64),
            Administration { action } => ident_valide(action),
            Quarantaine { action, element } => ident_valide(action) && ident_valide(element),
            UtilisateursImportes { source, .. } => ident_valide(source),
            UtilisateurVerifie {
                borne, utilisateur, ..
            }
            | UtilisateurVerrouille { utilisateur, borne }
            | PinChange { utilisateur, borne } => ident_valide(borne) && ident_valide(utilisateur),
            BorneBloquee { borne, .. } | PolitiqueServie { borne, .. } => ident_valide(borne),
            PinReinitialise { utilisateur } | UtilisateurDeverrouille { utilisateur } => {
                ident_valide(utilisateur)
            }
            ModeSite { site, mode } => ident_valide(site) && ident_valide(mode),
            PolitiqueUsbSite {
                site,
                entree_non_enrolees,
            } => ident_valide(site) && ident_valide(entree_non_enrolees),
            CleUsbEnrolee {
                cle,
                fabricant,
                site,
            } => ident_valide(cle) && hex_valide(fabricant, 4) && ident_valide(site),
            CleUsbRetiree { cle } => ident_valide(cle),
            UtilisateursPurges { .. } => true,
            PointDeControle {
                empreinte,
                cle,
                signature,
                ..
            } => hex_valide(empreinte, 96) && hex_valide(cle, 16) && hex_valide(signature, 192),
            CrlPubliee { .. } | PlancherInstalle { .. } | MajDiffusee { .. } => true,
            SegmentOuvert {
                empreinte,
                cle,
                signature,
                ..
            } => hex_valide(empreinte, 96) && hex_valide(cle, 16) && hex_valide(signature, 192),
            SegmentPurge {
                premier,
                dernier,
                empreinte,
            } => premier <= dernier && hex_valide(empreinte, 96),
            Purge { .. } => true,
            ConservationReglee { jours, .. } => {
                (conservation::JOURS_MIN..=conservation::JOURS_MAX).contains(jours)
            }
            Syslog { action, detail } => ident_valide(action) && ident_valide(detail),
            AdministrationBorne {
                borne,
                administrateur,
                action,
                resultat,
                ..
            } => {
                ident_valide(borne)
                    && ident_valide(administrateur)
                    && ident_valide(action)
                    && matches!(resultat.as_str(), "reussite" | "echec")
            }
            CleAuditRemplacee {
                empreinte,
                ancienne,
                nouvelle,
                signature,
                ..
            } => {
                hex_valide(empreinte, 96)
                    && hex_valide(ancienne, 194)
                    && hex_valide(nouvelle, 194)
                    && hex_valide(signature, 192)
                    && ancienne != nouvelle
            }
        }
    }

    /// Version de schéma à partir de laquelle l'événement existe.
    pub fn version_min(&self) -> u16 {
        use Evenement::*;
        match self {
            SegmentOuvert { .. }
            | SegmentPurge { .. }
            | Purge { .. }
            | ConservationReglee { .. }
            | Syslog { .. } => 2,
            CleAuditRemplacee { .. } => 3,
            AdministrationBorne { .. } => 4,
            _ => 1,
        }
    }
}

/// Une ligne du journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enregistrement {
    pub v: u16,
    /// Numéro d'ordre (1, 2, 3…).
    pub n: u64,
    /// Heure de réception par le serveur (secondes Unix, UTC).
    pub le: u64,
    /// `passerelle`, `admin:<compte>`, `audit`…
    pub acteur: String,
    pub evenement: Evenement,
    /// SHA-384 de la ligne précédente.
    pub prec: String,
}

impl Enregistrement {
    /// Analyse stricte d'une ligne (sans saut de ligne).
    pub fn analyser(ligne: &[u8]) -> Result<Enregistrement, String> {
        if ligne.len() > TAILLE_ENREGISTREMENT_MAX {
            return Err("ligne trop longue".into());
        }
        let e: Enregistrement =
            serde_json::from_slice(ligne).map_err(|e| format!("JSON refusé : {e}"))?;
        if !(1..=VERSION_SCHEMA).contains(&e.v) {
            return Err(format!("version de schéma {} non gérée", e.v));
        }
        if e.evenement.version_min() > e.v {
            return Err("événement absent de cette version de schéma".into());
        }
        if !ident_valide(&e.acteur) || !hex_valide(&e.prec, 96) || !e.evenement.valider() {
            return Err("champ hors bornes".into());
        }
        if serde_json::to_vec(&e).map_err(|e| e.to_string())? != ligne {
            return Err("forme non canonique".into());
        }
        Ok(e)
    }

    fn ligne(&self) -> Result<Vec<u8>> {
        if !ident_valide(&self.acteur) || !self.evenement.valider() {
            bail!("enregistrement d'audit hors bornes");
        }
        let o = serde_json::to_vec(self)?;
        if o.len() > TAILLE_ENREGISTREMENT_MAX {
            bail!("enregistrement d'audit trop long");
        }
        Ok(o)
    }
}

// ───────────────────────────── Clés ───────────────────────────────────────────────────────────

fn pem(etiquette: &str, der: &[u8]) -> String {
    let b64 = data_encoding::BASE64.encode(der);
    let mut s = format!("-----BEGIN {etiquette}-----\n");
    for bloc in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(bloc).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(&format!("-----END {etiquette}-----\n"));
    s
}

fn depem(texte: &str, etiquette: &str) -> Result<Vec<u8>> {
    let debut = format!("-----BEGIN {etiquette}-----");
    let fin = format!("-----END {etiquette}-----");
    let mut lignes = texte.lines().map(str::trim).skip_while(|l| *l != debut);
    if lignes.next().is_none() {
        bail!("bloc PEM « {etiquette} » absent");
    }
    let mut b64 = String::new();
    for l in lignes {
        if l == fin {
            return data_encoding::BASE64
                .decode(b64.as_bytes())
                .context("PEM : base64 invalide");
        }
        b64.push_str(l);
    }
    bail!("bloc PEM « {etiquette} » non terminé")
}

/// Clé publique d'audit (ECDSA P-384).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClePublique {
    point: Vec<u8>,
}

impl ClePublique {
    pub fn depuis_pem(texte: &str) -> Result<ClePublique> {
        let der = depem(texte, "PUBLIC KEY")?;
        let point = der
            .strip_prefix(&SPKI_P384[..])
            .filter(|p| p.len() == 97 && p[0] == 4)
            .context("clé publique d'audit : ECDSA P-384 attendue")?;
        Ok(ClePublique {
            point: point.to_vec(),
        })
    }

    pub fn lire(chemin: &Path) -> Result<ClePublique> {
        ClePublique::depuis_pem(
            &std::fs::read_to_string(chemin)
                .with_context(|| format!("lecture de {}", chemin.display()))?,
        )
    }

    /// Depuis un SubjectPublicKeyInfo DER (clé du TPM, service des clés).
    pub fn depuis_spki(der: &[u8]) -> Result<ClePublique> {
        let point = der
            .strip_prefix(&SPKI_P384[..])
            .filter(|p| p.len() == 97 && p[0] == 4)
            .context("clé publique d'audit : ECDSA P-384 attendue")?;
        Ok(ClePublique {
            point: point.to_vec(),
        })
    }

    /// Depuis un point non compressé en hexadécimal (enregistrement de remplacement).
    pub fn depuis_point_hex(h: &str) -> Option<ClePublique> {
        let point = hex::decode(h).ok()?;
        (point.len() == 97 && point[0] == 4).then_some(ClePublique { point })
    }

    pub fn point_hex(&self) -> String {
        hex::encode(&self.point)
    }

    pub fn pem(&self) -> String {
        let mut der = SPKI_P384.to_vec();
        der.extend_from_slice(&self.point);
        pem("PUBLIC KEY", &der)
    }

    /// Identifiant court : 16 premiers caractères du SHA-256 du point.
    pub fn id(&self) -> String {
        hex::encode(ring::digest::digest(&ring::digest::SHA256, &self.point))[..16].to_owned()
    }

    fn verifier(&self, message: &[u8], signature_hex: &str) -> bool {
        let Ok(sig) = hex::decode(signature_hex) else {
            return false;
        };
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &self.point)
            .verify(message, &sig)
            .is_ok()
    }
}

/// Clé privée d'audit (ECDSA P-384). Jamais lue par la passerelle. Production (v2.4.0) :
/// dans le TPM, utilisée par le service des clés (socket « racine ») ; fichier PKCS#8 pour les
/// essais et pour signer la transition depuis la clé de la 2.3.0.
pub enum CleAudit {
    Fichier {
        paire: EcdsaKeyPair,
        alea: SystemRandom,
    },
    Service {
        client: barbacane_cles::Client,
        publique: ClePublique,
    },
}

impl CleAudit {
    /// Nouvelle clé : PKCS#8 en PEM.
    pub fn generer() -> Result<String> {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| anyhow::anyhow!("génération de la clé d'audit"))?;
        Ok(pem("PRIVATE KEY", doc.as_ref()))
    }

    pub fn depuis_pem(texte: &str) -> Result<CleAudit> {
        let der = depem(texte, "PRIVATE KEY")?;
        let alea = SystemRandom::new();
        let paire = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &der, &alea)
            .map_err(|_| anyhow::anyhow!("clé d'audit : PKCS#8 ECDSA P-384 attendue"))?;
        Ok(CleAudit::Fichier { paire, alea })
    }

    /// Clé d'audit du TPM, par le service des clés (`barbacane-cles`, socket « racine »).
    pub fn service(client: barbacane_cles::Client) -> Result<CleAudit> {
        let publique = ClePublique::depuis_spki(&client.publique("audit")?)?;
        Ok(CleAudit::Service { client, publique })
    }

    /// Lit la clé ; refuse un fichier lisible par le groupe ou les autres (comme ssh).
    pub fn lire(chemin: &Path) -> Result<CleAudit> {
        let mode = std::fs::metadata(chemin)
            .with_context(|| format!("clé d'audit {}", chemin.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "clé d'audit {} lisible par d'autres comptes (mode {:o}) : refusée",
                chemin.display(),
                mode & 0o777
            );
        }
        CleAudit::depuis_pem(&std::fs::read_to_string(chemin)?)
    }

    pub fn publique(&self) -> ClePublique {
        match self {
            CleAudit::Fichier { paire, .. } => ClePublique {
                point: paire.public_key().as_ref().to_vec(),
            },
            CleAudit::Service { publique, .. } => publique.clone(),
        }
    }

    fn signer(&self, message: &[u8]) -> Result<String> {
        let fixe = match self {
            CleAudit::Fichier { paire, alea } => paire
                .sign(alea, message)
                .map_err(|_| anyhow::anyhow!("signature du point de contrôle"))?
                .as_ref()
                .to_vec(),
            CleAudit::Service { client, publique } => {
                let der = client.signer("audit", message)?;
                let fixe = barbacane_cles::outils::der_vers_fixe(&der, 48)?;
                // Contrôle : la signature du TPM se vérifie avec la clé publique annoncée.
                if !publique.verifier(message, &hex::encode(&fixe)) {
                    bail!("signature d'audit du TPM invalide");
                }
                fixe
            }
        };
        Ok(hex::encode(fixe))
    }
}

/// Message signé par un point de contrôle.
fn message_point(jusqua: u64, empreinte: &str) -> Vec<u8> {
    format!("{CONTEXTE_SIGNATURE}\n{jusqua}\n{empreinte}\n").into_bytes()
}

/// Message signé par la clé sortante lors d'un remplacement de clé.
fn message_transition(precedent: u64, empreinte: &str, nouvelle: &str) -> Vec<u8> {
    format!("{CONTEXTE_TRANSITION}\n{precedent}\n{empreinte}\n{nouvelle}\n").into_bytes()
}

/// Message signé par une ouverture de segment.
fn message_ancre(precedent: u64, empreinte: &str) -> Vec<u8> {
    format!("{CONTEXTE_ANCRE}\n{precedent}\n{empreinte}\n").into_bytes()
}

// ───────────────────────────── Vérification ───────────────────────────────────────────────────

/// Altération détectée (numéro de ligne = numéro attendu de l'enregistrement).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Defaut {
    /// Dernière ligne sans saut de ligne (écriture interrompue ou troncature).
    FinIncomplete,
    Illisible {
        ligne: u64,
        cause: String,
    },
    /// Numéro d'ordre inattendu : suppression ou réordonnancement.
    Numero {
        ligne: u64,
        trouve: u64,
    },
    /// `prec` différent de l'empreinte de la ligne précédente : modification.
    Chainage {
        ligne: u64,
    },
    PointDeControle {
        ligne: u64,
        cause: &'static str,
    },
    /// Ouverture de segment (ancre) invalide, absente ou mal placée.
    Ancre {
        ligne: u64,
        cause: &'static str,
    },
    /// Fichier de segment incohérent (nom, vide, segment manquant).
    Segment {
        fichier: String,
        cause: &'static str,
    },
    /// Désaccord avec une empreinte exportée hors du serveur.
    Export {
        point: u64,
        cause: &'static str,
    },
    /// Chaîne des clés d'audit (remplacement de clé, v2.4.0) invalide.
    Cle {
        ligne: u64,
        cause: &'static str,
    },
}

impl std::fmt::Display for Defaut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Defaut::FinIncomplete => write!(f, "dernière ligne incomplète"),
            Defaut::Illisible { ligne, cause } => write!(f, "ligne {ligne} illisible : {cause}"),
            Defaut::Numero { ligne, trouve } => write!(
                f,
                "ligne {ligne} : numéro {trouve} (suppression ou réordonnancement)"
            ),
            Defaut::Chainage { ligne } => write!(
                f,
                "ligne {ligne} : chaînage rompu (ligne précédente modifiée)"
            ),
            Defaut::PointDeControle { ligne, cause } => {
                write!(f, "point de contrôle ligne {ligne} : {cause}")
            }
            Defaut::Ancre { ligne, cause } => {
                write!(f, "ouverture de segment ligne {ligne} : {cause}")
            }
            Defaut::Segment { fichier, cause } => write!(f, "segment {fichier} : {cause}"),
            Defaut::Cle { ligne, cause } => write!(f, "clé d'audit ligne {ligne} : {cause}"),
            Defaut::Export { point, cause } => write!(f, "point exporté n° {point} : {cause}"),
        }
    }
}

impl std::error::Error for Defaut {}

/// Point de contrôle (tel qu'exporté).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointExporte {
    /// Numéro de l'enregistrement `point_de_controle`.
    pub n: u64,
    pub le: u64,
    /// SHA-384 de sa ligne.
    pub empreinte: String,
}

/// Résultat d'une vérification réussie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bilan {
    /// Enregistrements présents (lignes vérifiées).
    pub enregistrements: u64,
    pub points: Vec<PointExporte>,
    /// Enregistrements postérieurs au dernier point de contrôle (non encore protégés par une
    /// signature : une troncature de cette fin n'est pas détectable).
    pub non_scelles: u64,
    /// Empreinte de la dernière ligne.
    pub derniere: String,
    /// Numéro du dernier enregistrement (0 si vide).
    pub dernier: u64,
    /// Numéro du premier enregistrement présent (1, ou suivant de la partie purgée).
    pub premier: u64,
    /// Enregistrements purgés avant le premier présent (0 si rien n'a été purgé) : la
    /// vérification part alors de l'ancre signée du premier segment présent.
    pub purges: u64,
    /// Fichiers vérifiés (segments rangés + journal actif).
    pub segments: u64,
    /// Points exportés hors du serveur antérieurs à la partie purgée (non revérifiables).
    pub exports_purges: u64,
    /// Identifiant de la clé d'audit en vigueur à la fin de la chaîne (v2.4.0).
    pub cle: String,
}

/// État de la chaîne à la fin d'un segment : numéro et empreinte de sa dernière ligne.
pub type Depart = (u64, String);

/// Vérifie tout le contenu d'un journal d'un seul fichier (sans segments) : forme, numéros,
/// chaînage, signatures des points de contrôle, et accord avec les empreintes exportées.
pub fn verifier(
    contenu: &[u8],
    cle: &ClePublique,
    exports: &[PointExporte],
) -> Result<Bilan, Defaut> {
    let b = verifier_segment(contenu, cle, None)?;
    controler_exports(b, exports)
}

/// Clés d'audit au fil de la vérification (v2.4.0) : la clé courante change à chaque
/// [`Evenement::CleAuditRemplacee`] signé par la clé sortante.
#[derive(Debug, Clone)]
pub struct ChaineCles {
    courante: ClePublique,
    confiance: ClePublique,
    /// La clé fournie par l'auditeur a-t-elle signé quelque chose de vérifié ? Exigé si ce
    /// n'est pas la première clé de la chaîne (sinon une chaîne de clés inventée passerait).
    confiance_a_signe: bool,
}

impl ChaineCles {
    /// Parcourt les contenus pour retrouver la première clé ; `cle` (fournie par l'auditeur)
    /// doit être l'une des clés de la chaîne.
    pub fn depuis(contenus: &[&[u8]], cle: &ClePublique) -> Result<ChaineCles, Defaut> {
        let mut cles: Vec<(u64, ClePublique)> = Vec::new();
        for c in contenus {
            for ligne in c.split(|o| *o == b'\n').filter(|l| !l.is_empty()) {
                if let Ok(e) = Enregistrement::analyser(ligne)
                    && let Evenement::CleAuditRemplacee {
                        ancienne, nouvelle, ..
                    } = &e.evenement
                {
                    let (Some(a), Some(n)) = (
                        ClePublique::depuis_point_hex(ancienne),
                        ClePublique::depuis_point_hex(nouvelle),
                    ) else {
                        return Err(Defaut::Cle {
                            ligne: e.n,
                            cause: "clé illisible",
                        });
                    };
                    if cles.is_empty() {
                        cles.push((0, a));
                    }
                    cles.push((e.n, n));
                }
            }
        }
        let Some((_, premiere)) = cles.first().cloned() else {
            return Ok(ChaineCles {
                courante: cle.clone(),
                confiance: cle.clone(),
                confiance_a_signe: true,
            });
        };
        if !cles.iter().any(|(_, k)| k == cle) {
            return Err(Defaut::Cle {
                ligne: 0,
                cause: "la clé publique fournie n'est pas dans la chaîne des clés d'audit",
            });
        }
        Ok(ChaineCles {
            confiance_a_signe: premiere == *cle,
            courante: premiere,
            confiance: cle.clone(),
        })
    }

    fn verifier(&mut self, message: &[u8], signature: &str) -> bool {
        let ok = self.courante.verifier(message, signature);
        if ok && self.courante == self.confiance {
            self.confiance_a_signe = true;
        }
        ok
    }

    /// Fin de vérification : la clé fournie doit avoir signé (sauf première clé).
    pub fn conclure(&self, ligne: u64) -> Result<(), Defaut> {
        if self.confiance_a_signe {
            Ok(())
        } else {
            Err(Defaut::Cle {
                ligne,
                cause: "aucune signature de la clé fournie après le remplacement : chaîne non authentifiée",
            })
        }
    }
}

/// Vérifie un segment. `depart` : fin du segment précédent (le segment doit alors s'ouvrir par
/// une ancre qui la signe) ; `None` : premier fichier présent, qui commence soit au tout premier
/// enregistrement, soit par une ancre signée (segments antérieurs purgés).
pub fn verifier_segment(
    contenu: &[u8],
    cle: &ClePublique,
    depart: Option<&Depart>,
) -> Result<Bilan, Defaut> {
    let mut cles = ChaineCles::depuis(&[contenu], cle)?;
    let b = verifier_segment_cles(contenu, &mut cles, depart)?;
    cles.conclure(b.dernier)?;
    Ok(b)
}

/// Comme [`verifier_segment`], avec la chaîne des clés (plusieurs segments).
pub fn verifier_segment_cles(
    contenu: &[u8],
    cles: &mut ChaineCles,
    depart: Option<&Depart>,
) -> Result<Bilan, Defaut> {
    if !contenu.is_empty() && !contenu.ends_with(b"\n") {
        return Err(Defaut::FinIncomplete);
    }
    let (mut n, mut prec) = depart.cloned().unwrap_or_else(|| (0, empreinte_initiale()));
    let mut points = Vec::new();
    let mut premier = 0u64;
    let mut purges = 0u64;
    let mut lignes = 0u64;
    let corps = contenu.strip_suffix(b"\n").unwrap_or(contenu);
    if contenu.is_empty() && depart.is_some() {
        return Err(Defaut::Ancre {
            ligne: n + 1,
            cause: "segment vide : ancre absente",
        });
    }
    if !contenu.is_empty() {
        for ligne in corps.split(|o| *o == b'\n') {
            let e = Enregistrement::analyser(ligne).map_err(|cause| Defaut::Illisible {
                ligne: n + 1,
                cause,
            })?;
            let h = empreinte(ligne);
            if lignes == 0 {
                match (&e.evenement, depart) {
                    (
                        Evenement::SegmentOuvert {
                            precedent,
                            empreinte: e_ancre,
                            cle: id,
                            signature,
                        },
                        _,
                    ) => {
                        let defaut = |cause| Defaut::Ancre { ligne: e.n, cause };
                        if let Some((n0, h0)) = depart
                            && (*precedent != *n0 || e_ancre != h0)
                        {
                            return Err(defaut("ne prolonge pas le segment précédent"));
                        }
                        if e.n != precedent + 1 || e.prec != *e_ancre {
                            return Err(defaut("incohérente avec son propre enregistrement"));
                        }
                        if *id != cles.courante.id() {
                            return Err(defaut("clé d'audit inconnue"));
                        }
                        if !cles.verifier(&message_ancre(*precedent, e_ancre), signature) {
                            return Err(defaut("signature invalide"));
                        }
                        if depart.is_none() {
                            purges = *precedent;
                        }
                        n = *precedent;
                        prec = e_ancre.clone();
                    }
                    (_, Some(_)) => {
                        return Err(Defaut::Ancre {
                            ligne: n + 1,
                            cause: "segment sans ouverture signée",
                        });
                    }
                    (_, None) => {}
                }
                premier = n + 1;
            } else if matches!(e.evenement, Evenement::SegmentOuvert { .. }) {
                return Err(Defaut::Ancre {
                    ligne: n + 1,
                    cause: "ouverture de segment hors de la première ligne",
                });
            }
            let attendu = n + 1;
            if e.n != attendu {
                return Err(Defaut::Numero {
                    ligne: attendu,
                    trouve: e.n,
                });
            }
            if e.prec != prec {
                return Err(Defaut::Chainage { ligne: attendu });
            }
            if let Evenement::PointDeControle {
                jusqua,
                empreinte: e_point,
                cle: id,
                signature,
            } = &e.evenement
            {
                let defaut = |cause| Defaut::PointDeControle {
                    ligne: attendu,
                    cause,
                };
                if *jusqua != n || *e_point != prec {
                    return Err(defaut("incohérent avec la chaîne"));
                }
                if *id != cles.courante.id() {
                    return Err(defaut("clé d'audit inconnue"));
                }
                if !cles.verifier(&message_point(*jusqua, e_point), signature) {
                    return Err(defaut("signature invalide"));
                }
                points.push(PointExporte {
                    n: attendu,
                    le: e.le,
                    empreinte: h.clone(),
                });
            }
            if let Evenement::CleAuditRemplacee {
                precedent,
                empreinte: e_prec,
                ancienne,
                nouvelle,
                signature,
            } = &e.evenement
            {
                let defaut = |cause| Defaut::Cle {
                    ligne: attendu,
                    cause,
                };
                if *precedent != n || *e_prec != prec {
                    return Err(defaut("incohérent avec la chaîne"));
                }
                if *ancienne != cles.courante.point_hex() {
                    return Err(defaut("la clé sortante n'est pas la clé en vigueur"));
                }
                if !cles.verifier(&message_transition(*precedent, e_prec, nouvelle), signature) {
                    return Err(defaut("signature de la clé sortante invalide"));
                }
                cles.courante = ClePublique::depuis_point_hex(nouvelle)
                    .ok_or(defaut("nouvelle clé illisible"))?;
            }
            prec = h;
            n = attendu;
            lignes += 1;
        }
    }
    let dernier_point = points
        .last()
        .map(|p| p.n)
        .unwrap_or(premier.saturating_sub(1));
    Ok(Bilan {
        enregistrements: lignes,
        non_scelles: n - dernier_point.max(premier.saturating_sub(1)),
        points,
        derniere: prec,
        dernier: n,
        premier: if lignes == 0 { 0 } else { premier },
        purges,
        segments: 1,
        exports_purges: 0,
        cle: cles.courante.id(),
    })
}

/// Accord avec les empreintes exportées hors du serveur. Un point antérieur à la partie purgée
/// n'est plus revérifiable : il est compté (`exports_purges`), pas refusé.
pub fn controler_exports(mut b: Bilan, exports: &[PointExporte]) -> Result<Bilan, Defaut> {
    for x in exports {
        match b.points.iter().find(|p| p.n == x.n) {
            Some(p) if p.empreinte == x.empreinte => {}
            Some(_) => {
                return Err(Defaut::Export {
                    point: x.n,
                    cause: "empreinte différente (journal réécrit)",
                });
            }
            None if b.purges > 0 && x.n <= b.purges => b.exports_purges += 1,
            None if x.n > b.dernier => {
                return Err(Defaut::Export {
                    point: x.n,
                    cause: "absent : journal tronqué",
                });
            }
            None => {
                return Err(Defaut::Export {
                    point: x.n,
                    cause: "n'est plus un point de contrôle (journal réécrit)",
                });
            }
        }
    }
    Ok(b)
}

// ───────────────────────────── Export ─────────────────────────────────────────────────────────

/// `AAAA-MM-JJ HH:MM:SS UTC` (calendrier grégorien proleptique).
pub fn date_utc(secondes: u64) -> String {
    let jours = (secondes / 86400) as i64;
    let s = secondes % 86400;
    // Algorithme « civil_from_days » (H. Hinnant).
    let z = jours + 719_468;
    let ere = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let jour = doy - (153 * mp + 2) / 5 + 1;
    let mois = if mp < 10 { mp + 3 } else { mp - 9 };
    let annee = yoe + ere * 400 + i64::from(mois <= 2);
    format!(
        "{annee:04}-{mois:02}-{jour:02} {:02}:{:02}:{:02} UTC",
        s / 3600,
        (s / 60) % 60,
        s % 60
    )
}

/// Texte de l'export quotidien (à copier hors du serveur).
pub fn texte_export(bilan: &Bilan, maintenant: u64) -> String {
    let mut s = String::from(
        "# barbacane-audit : empreintes SHA-384 des points de contrôle du journal d'audit\n# À conserver HORS du serveur (support non réinscriptible ou serveur de journaux distinct).\n",
    );
    s.push_str(&format!(
        "# exporté le {} ; {} enregistrements ; dernière empreinte {}\n",
        date_utc(maintenant),
        bilan.enregistrements,
        bilan.derniere
    ));
    for p in &bilan.points {
        s.push_str(&format!("point {} {} {}\n", p.n, p.le, p.empreinte));
    }
    s
}

/// Lit un export (lignes `point N LE EMPREINTE`, commentaires `#`).
pub fn lire_export(texte: &str) -> Result<Vec<PointExporte>> {
    let mut v = Vec::new();
    for (i, l) in texte.lines().enumerate() {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let c: Vec<&str> = l.split(' ').collect();
        match c.as_slice() {
            ["point", n, le, h] if hex_valide(h, 96) => v.push(PointExporte {
                n: n.parse()
                    .with_context(|| format!("export ligne {}", i + 1))?,
                le: le
                    .parse()
                    .with_context(|| format!("export ligne {}", i + 1))?,
                empreinte: (*h).to_owned(),
            }),
            _ => bail!("export ligne {} : « point N LE EMPREINTE » attendu", i + 1),
        }
    }
    Ok(v)
}

// ───────────────────────────── Journal (fichier) ──────────────────────────────────────────────

/// Journal d'audit sur disque : `CHEMIN` (journal actif, ajout seul), `CHEMIN.verrou`, et les
/// segments rangés par la rotation dans `audit-segments/` (même dossier).
#[derive(Debug, Clone)]
pub struct Journal {
    chemin: PathBuf,
}

/// Un fichier créé par root dans un dossier de barbacane-svc prend son propriétaire et son groupe, et
/// 0660 : la Console et la Liaison bornes (comptes distincts, groupe commun, v2.11.0) doivent pouvoir
/// continuer à y ajouter. Un fichier déjà du groupe est laissé tel quel, quel que soit son compte.
pub(crate) fn aligner_proprietaire(f: &File, dossier: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let d = std::fs::metadata(dossier).with_context(|| format!("{}", dossier.display()))?;
    let m = f.metadata()?;
    if m.gid() != d.gid() {
        std::os::unix::fs::fchown(f, Some(d.uid()), Some(d.gid()))
            .context("propriétaire d'un fichier du journal d'audit")?;
        let droits = if m.is_dir() { 0o750 } else { 0o660 };
        f.set_permissions(std::fs::Permissions::from_mode(droits))?;
    }
    Ok(())
}

impl Journal {
    pub fn new(chemin: impl Into<PathBuf>) -> Journal {
        Journal {
            chemin: chemin.into(),
        }
    }

    pub fn chemin(&self) -> &Path {
        &self.chemin
    }

    /// Dossier du journal (celui du journal actif).
    pub(crate) fn dossier(&self) -> &Path {
        self.chemin
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    fn suffixe(&self, s: &str) -> PathBuf {
        let mut nom = self.chemin.as_os_str().to_owned();
        nom.push(s);
        PathBuf::from(nom)
    }

    pub(crate) fn verrou(&self) -> Result<File> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o660)
            .open(self.suffixe(".verrou"))
            .context("verrou du journal d'audit")?;
        aligner_proprietaire(&f, self.dossier())?;
        f.lock().context("prise du verrou du journal d'audit")?;
        Ok(f)
    }

    /// Journal actif « en cours de remplacement » (rotation interrompue).
    pub(crate) fn chemin_nouveau(&self) -> PathBuf {
        self.suffixe(".nouveau")
    }

    /// Ouvre le journal actif (sous verrou). Une rotation interrompue entre le rangement du
    /// segment et la mise en place du nouveau journal est terminée ici ; un journal actif
    /// disparu alors que des segments existent n'est JAMAIS recréé vide (la chaîne repartirait
    /// de 1 sans ancre) : refus, vérification requise.
    pub(crate) fn ouvrir(&self) -> Result<File> {
        if !self.chemin.exists() {
            let nouveau = self.chemin_nouveau();
            if nouveau.exists() {
                std::fs::rename(&nouveau, &self.chemin)
                    .context("fin d'une rotation interrompue du journal d'audit")?;
            } else if !self.segments()?.is_empty() {
                bail!(
                    "journal d'audit actif absent alors que des segments existent : vérification requise (barbacane-audit verifier)"
                );
            }
        }
        let f = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o660)
            .open(&self.chemin)
            .with_context(|| format!("journal d'audit {}", self.chemin.display()))?;
        aligner_proprietaire(&f, self.dossier())?;
        Ok(f)
    }

    /// Dernier enregistrement d'un fichier (lecture de la fin seulement) : numéro, empreinte,
    /// enregistrement. `None` si le fichier est vide.
    pub(crate) fn dernier_enr(f: &mut File) -> Result<Option<(u64, String, Enregistrement)>> {
        let taille = f.metadata()?.len();
        if taille == 0 {
            return Ok(None);
        }
        let debut = taille.saturating_sub(2 * TAILLE_ENREGISTREMENT_MAX as u64 + 2);
        f.seek(SeekFrom::Start(debut))?;
        let mut fin = Vec::new();
        f.read_to_end(&mut fin)?;
        let Some(fin) = fin.strip_suffix(b"\n") else {
            bail!("journal d'audit : dernière ligne incomplète (vérification requise)");
        };
        let ligne = match fin.iter().rposition(|o| *o == b'\n') {
            Some(p) => &fin[p + 1..],
            None if debut == 0 => fin,
            None => bail!("journal d'audit : ligne trop longue"),
        };
        let e = Enregistrement::analyser(ligne)
            .map_err(|c| anyhow::anyhow!("journal d'audit : dernière ligne : {c}"))?;
        Ok(Some((e.n, empreinte(ligne), e)))
    }

    /// Numéro et empreinte du dernier enregistrement.
    fn dernier(f: &mut File) -> Result<(u64, String)> {
        Ok(Journal::dernier_enr(f)?
            .map(|(n, h, _)| (n, h))
            .unwrap_or_else(|| (0, empreinte_initiale())))
    }

    pub(crate) fn ecrire(f: &mut File, le: u64, acteur: &str, evenement: Evenement) -> Result<u64> {
        let (n, prec) = Journal::dernier(f)?;
        let e = Enregistrement {
            v: VERSION_SCHEMA,
            n: n + 1,
            le,
            acteur: acteur.into(),
            evenement,
            prec,
        };
        let mut ligne = e.ligne()?;
        ligne.push(b'\n');
        f.write_all(&ligne)?;
        f.sync_data()?;
        Ok(e.n)
    }

    /// Ajoute un événement (tout sauf un point de contrôle ou une ouverture de segment).
    /// Renvoie son numéro.
    pub fn ajouter(&self, le: u64, acteur: &str, evenement: Evenement) -> Result<u64> {
        if matches!(
            evenement,
            Evenement::PointDeControle { .. }
                | Evenement::SegmentOuvert { .. }
                | Evenement::SegmentPurge { .. }
                | Evenement::CleAuditRemplacee { .. }
        ) {
            bail!(
                "un point de contrôle ou une ouverture de segment s'écrit par « barbacane-audit »"
            );
        }
        let _v = self.verrou()?;
        let mut f = self.ouvrir()?;
        Journal::ecrire(&mut f, le, acteur, evenement)
    }

    /// Contenu du journal ACTIF (vide s'il n'existe pas encore). Pour tout le journal :
    /// [`Journal::contenus`].
    pub fn lire(&self) -> Result<Vec<u8>> {
        match std::fs::read(&self.chemin) {
            Ok(o) => Ok(o),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e).context("lecture du journal d'audit"),
        }
    }

    /// Scelle le journal actif sous verrou déjà pris (vérifié depuis la fin du segment
    /// précédent).
    pub(crate) fn sceller_sous_verrou(&self, f: &mut File, cle: &CleAudit, le: u64) -> Result<u64> {
        self.sceller_verifie_par(f, cle, &cle.publique(), le)
    }

    /// Scelle avec `cle` après vérification de toute la chaîne avec `verif`.
    fn sceller_verifie_par(
        &self,
        f: &mut File,
        cle: &CleAudit,
        verif: &ClePublique,
        le: u64,
    ) -> Result<u64> {
        // TOUTE la chaîne (segments rangés compris) : une chaîne altérée n'est jamais scellée.
        let bilan = self
            .verifier_tout(verif, &[])
            .map_err(|d| anyhow::anyhow!("journal d'audit altéré, non scellé : {d}"))?;
        if bilan.cle != cle.publique().id() {
            bail!(
                "clé d'audit remplacée : seule la clé en vigueur ({}) scelle",
                bilan.cle
            );
        }
        let signature = cle.signer(&message_point(bilan.dernier, &bilan.derniere))?;
        Journal::ecrire(
            f,
            le,
            "audit",
            Evenement::PointDeControle {
                jusqua: bilan.dernier,
                empreinte: bilan.derniere,
                cle: cle.publique().id(),
                signature,
            },
        )
    }

    /// Vérifie toute la chaîne (segments rangés et journal actif) puis ajoute un point de
    /// contrôle signé. Une chaîne altérée n'est jamais scellée.
    pub fn sceller(&self, cle: &CleAudit, le: u64) -> Result<u64> {
        let _v = self.verrou()?;
        let mut f = self.ouvrir()?;
        self.sceller_sous_verrou(&mut f, cle, le)
    }

    /// Remplace la clé d'audit (v2.4.0) : vérifie toute la chaîne avec l'ANCIENNE clé, la
    /// scelle avec elle, inscrit le remplacement signé par elle, puis un point de contrôle
    /// signé par la NOUVELLE. Renvoie le numéro de l'enregistrement de remplacement.
    pub fn changer_cle(&self, ancienne: &CleAudit, nouvelle: &CleAudit, le: u64) -> Result<u64> {
        let (a, n) = (ancienne.publique(), nouvelle.publique());
        if a == n {
            bail!("nouvelle clé d'audit identique à l'ancienne");
        }
        let _v = self.verrou()?;
        let mut f = self.ouvrir()?;
        let dernier_est_point = matches!(
            Journal::dernier_enr(&mut f)?.map(|(_, _, e)| e.evenement),
            Some(Evenement::PointDeControle { .. })
        );
        if !dernier_est_point {
            self.sceller_sous_verrou(&mut f, ancienne, le)?;
        } else {
            self.verifier_tout(&a, &[])
                .map_err(|d| anyhow::anyhow!("journal d'audit altéré, clé non remplacée : {d}"))?;
        }
        let (dernier, h) = Journal::dernier(&mut f)?;
        let nouvelle_hex = n.point_hex();
        let signature = ancienne.signer(&message_transition(dernier, &h, &nouvelle_hex))?;
        let r = Journal::ecrire(
            &mut f,
            le,
            "audit",
            Evenement::CleAuditRemplacee {
                precedent: dernier,
                empreinte: h,
                ancienne: a.point_hex(),
                nouvelle: nouvelle_hex,
                signature,
            },
        )?;
        self.sceller_verifie_par(&mut f, nouvelle, &a, le)?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forme_canonique_exigee() {
        let e = Enregistrement {
            v: 1,
            n: 1,
            le: 5,
            acteur: "passerelle".into(),
            evenement: Evenement::CrlPubliee { numero: 3 },
            prec: empreinte_initiale(),
        };
        let ligne = e.ligne().unwrap();
        assert_eq!(Enregistrement::analyser(&ligne).unwrap(), e);
        let texte = String::from_utf8(ligne).unwrap();
        for variante in [
            texte.replacen("{\"v\"", "{ \"v\"", 1),
            texte.replacen("{\"v\":1,", "{\"v\":1,\"v\":1,", 1),
            texte.replacen("\"numero\":3", "\"numero\":3,\"nom\":\"x.doc\"", 1),
            texte.replacen("passerelle", "passe relle", 1),
        ] {
            assert!(
                Enregistrement::analyser(variante.as_bytes()).is_err(),
                "{variante}"
            );
        }
    }

    #[test]
    fn administration_borne_version_4() {
        let ev = |admin: &str, resultat: &str| Evenement::AdministrationBorne {
            borne: "0b6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11".into(),
            administrateur: admin.into(),
            action: "set_limits".into(),
            resultat: resultat.into(),
            le_borne: 7,
        };
        let mut e = Enregistrement {
            v: 4,
            n: 1,
            le: 5,
            acteur: "passerelle".into(),
            evenement: ev("alice", "reussite"),
            prec: empreinte_initiale(),
        };
        let ligne = e.ligne().unwrap();
        assert_eq!(Enregistrement::analyser(&ligne).unwrap(), e);
        assert_eq!(crate::structure::gravite(&e.evenement).0, 5);
        assert_eq!(crate::structure::gravite(&ev("alice", "echec")).0, 4);
        e.v = 3;
        let l3 = serde_json::to_vec(&e).unwrap();
        assert!(
            Enregistrement::analyser(&l3).is_err(),
            "événement de la version 4 dans une ligne de version 3"
        );
        assert!(!ev("alice", "peut-etre").valider());
        assert!(!ev("alice bob", "echec").valider());
    }

    #[test]
    fn rapport_passage_sans_nom() {
        let e = |passage: &str| Evenement::RapportPassage {
            borne: "0b6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11".into(),
            passage: passage.into(),
            partie: 1,
            verdict: VerdictPassage::Menace,
            fichiers: 2,
        };
        assert!(e("1c6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11").valider());
        assert!(!e("rapport/secret.docx").valider());
        assert!(!e("a b").valider());
        let ligne = serde_json::to_string(&e("x")).unwrap();
        assert!(ligne.contains("\"rapport_passage\""), "{ligne}");
    }

    #[test]
    fn cle_pem_aller_retour() {
        let cle = CleAudit::depuis_pem(&CleAudit::generer().unwrap()).unwrap();
        let p = cle.publique();
        assert_eq!(ClePublique::depuis_pem(&p.pem()).unwrap(), p);
        let m = message_point(3, &empreinte_initiale());
        let s = cle.signer(&m).unwrap();
        assert!(p.verifier(&m, &s));
        assert!(!p.verifier(&message_point(4, &empreinte_initiale()), &s));
    }

    #[test]
    fn dates() {
        assert_eq!(date_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(date_utc(1_795_000_000), "2026-11-18 11:06:40 UTC");
        assert_eq!(date_utc(951_782_400), "2000-02-29 00:00:00 UTC");
    }
}
