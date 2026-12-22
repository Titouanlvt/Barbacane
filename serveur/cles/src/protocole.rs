//! Messages entre les services du serveur et `barbacane-cles` (socket Unix locale) : une
//! requête puis une réponse par connexion, JSON précédé de sa longueur (u32 gros-boutiste),
//! taille bornée, champs inconnus refusés.

use std::io::{Read, Write};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::ac::{CertificatEmis, EntreeCrl};
use crate::magasin::DescriptionCle;

/// Taille maximale d'un message (CSR, certificats, CRL de quelques milliers d'entrées).
pub const TAILLE_MAX: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuelleCa {
    Bornes,
    Administrateurs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Requete {
    /// Clé publique (SubjectPublicKeyInfo DER, hex) ou certificat d'une CA.
    Publique {
        cle: String,
    },
    /// Signature ECDSA (DER, hex) d'un message (hex) : clés du serveur (TLS), du client Syslog,
    /// d'audit et des sauvegardes, chacune réservée à son rôle. JAMAIS une clé de CA.
    Signer {
        cle: String,
        message: String,
    },
    EmettreBorne {
        csr_pem: String,
        nom: String,
        site: String,
        uuid: String,
    },
    RenouvelerBorne {
        certificat_pem: String,
        csr_pem: String,
    },
    Crl {
        ca: QuelleCa,
        entrees: Vec<EntreeCrl>,
        numero_min: u64,
    },
    EmettreAdministrateur {
        /// SubjectPublicKeyInfo DER (hex) de la clé P-256 tirée par la Console.
        spki: String,
        identifiant: String,
        validite_j: u64,
    },
    Pseudonyme {
        identifiant: String,
    },
    HacherPin {
        pin: String,
    },
    VerifierPin {
        phc: Option<String>,
        pin: String,
    },
    /// Poivre des bornes (PIN d'administration nominatifs), dérivé du poivre des PIN.
    PoivrePinsBornes,
    /// Enveloppe une clé de fichier de quarantaine (32 octets, hex).
    Envelopper {
        aad: String,
        clair: String,
    },
    Desenvelopper {
        aad: String,
        enveloppe: String,
    },
    /// Ouvre la clé de secours chiffrée d'une borne (v2.5.0) : ECDH par la clé d'échange
    /// `secours` du TPM, puis AES-256-GCM ; Console seulement (après double validation).
    OuvrirSecours {
        luks_uuid: String,
        cle: barbacane_protocole::secours::CleSecoursChiffree,
    },
    /// Nouvelle clé client Syslog (née dans le TPM) ; renvoie sa demande de certificat.
    NouvelleCleSyslog {
        cn: String,
    },
    /// Demande de certificat de la clé client Syslog en place.
    DemandeSyslog {
        cn: String,
    },
    /// Demande de certificat (PEM) d'une clé du serveur pour la cérémonie (`serveur`,
    /// `ca-bornes`, `ca-administrateurs`) ; sujet et noms fixés par le service.
    Demande {
        cle: String,
        cn: String,
        noms: Vec<String>,
    },
    Etat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "r", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Reponse {
    Octets {
        hex: String,
    },
    Texte {
        texte: String,
    },
    Certificat {
        certificat: CertificatEmis,
        chaine: String,
    },
    Booleen {
        oui: bool,
    },
    Etat {
        mode: String,
        moteur: String,
        cles: Vec<DescriptionCle>,
    },
    Erreur {
        message: String,
    },
}

pub fn ecrire<T: Serialize>(flux: &mut impl Write, m: &T) -> Result<()> {
    let o = serde_json::to_vec(m)?;
    if o.len() > TAILLE_MAX {
        bail!("message trop grand");
    }
    flux.write_all(&u32::try_from(o.len())?.to_be_bytes())?;
    flux.write_all(&o)?;
    flux.flush()?;
    Ok(())
}

pub fn lire<T: DeserializeOwned>(flux: &mut impl Read) -> Result<T> {
    let mut n = [0u8; 4];
    flux.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    if n == 0 || n > TAILLE_MAX {
        bail!("taille de message invalide");
    }
    let mut o = vec![0u8; n];
    flux.read_exact(&mut o)?;
    Ok(serde_json::from_slice(&o)?)
}
