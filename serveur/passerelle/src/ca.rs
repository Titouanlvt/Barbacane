//! CA émettrices vues de la passerelle et de la Console (politique de certification §3).
//!
//! Production (v2.4.0) : la clé de la CA est dans le TPM, utilisée par le seul service
//! `barbacane-cles` ([`CaBornes::Service`]) : la passerelle demande une émission, un
//! renouvellement ou une CRL et ne détient plus aucune clé de signature. Essais (mode test) :
//! clé PEM en fichier ([`CaBornes::Locale`]), comme en 2.3.0.

use std::path::Path;

use anyhow::{Context, Result};
use barbacane_cles::ac::Ac;
pub use barbacane_cles::ac::{
    CertificatEmis, CsrVerifiee, EntreeCrl, EtatCrl, VALIDITE_CRL_S, code_motif, verifier_csr,
};
use barbacane_cles::{Client, QuelleCa};
use rcgen::{KeyPair, PublicKeyData};
use rustls::pki_types::CertificateRevocationListDer;
use rustls::pki_types::pem::PemObject;
use x509_parser::prelude::FromDer;
use x509_parser::revocation_list::CertificateRevocationList;

use crate::outils::ecrire_atomique_mode;

pub enum CaBornes {
    /// ESSAIS : clé PEM en fichier (mode test).
    Locale(Box<Ac<KeyPair>>),
    /// Production : service des clés (TPM).
    Service {
        client: Client,
        quelle: QuelleCa,
        cert_pem: String,
    },
}

fn pem_demande(der: &[u8]) -> String {
    let b = data_encoding::BASE64.encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
    for l in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(l).unwrap_or_default());
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE REQUEST-----\n");
    s
}

/// Numéro d'une CRL PEM.
fn numero_crl(pem: &[u8]) -> Result<u64> {
    let der = CertificateRevocationListDer::from_pem_slice(pem).context("CRL")?;
    let (_, crl) = CertificateRevocationList::from_der(der.as_ref())
        .map_err(|e| anyhow::anyhow!("CRL : {e}"))?;
    let octets = crl.crl_number().context("CRL sans numéro")?.to_bytes_be();
    if octets.len() > 8 {
        anyhow::bail!("numéro de CRL trop grand");
    }
    let mut t = [0u8; 8];
    t[8 - octets.len()..].copy_from_slice(&octets);
    Ok(u64::from_be_bytes(t))
}

impl CaBornes {
    /// ESSAIS : certificat et clé de la CA en fichiers.
    pub fn charger(cert: &Path, cle: &Path) -> Result<CaBornes> {
        let cert_pem = std::fs::read_to_string(cert)
            .with_context(|| format!("lecture de {}", cert.display()))?;
        let cle_pem = std::fs::read_to_string(cle)
            .with_context(|| format!("lecture de {}", cle.display()))?;
        CaBornes::depuis_pem(&cert_pem, &cle_pem)
    }

    /// ESSAIS : depuis le texte PEM (certificat de la CA, clé PKCS#8).
    pub fn depuis_pem(cert_pem: &str, cle_pem: &str) -> Result<CaBornes> {
        let cle = KeyPair::from_pem(cle_pem).context("clé de la CA illisible")?;
        Ok(CaBornes::Locale(Box::new(Ac::nouvelle(
            cert_pem, cle, "CA",
        )?)))
    }

    /// Production : CA tenue par le service des clés ; `cert` = certificat de la CA (public).
    pub fn service(client: Client, quelle: QuelleCa, cert: &Path) -> Result<CaBornes> {
        let cert_pem = std::fs::read_to_string(cert)
            .with_context(|| format!("lecture de {}", cert.display()))?;
        Ok(CaBornes::Service {
            client,
            quelle,
            cert_pem,
        })
    }

    pub fn cert_pem(&self) -> &str {
        match self {
            CaBornes::Locale(ac) => &ac.cert_pem,
            CaBornes::Service { cert_pem, .. } => cert_pem,
        }
    }

    /// Émet un certificat de borne (90 jours) pour la clé de la demande.
    pub fn emettre(
        &self,
        csr: &CsrVerifiee,
        nom: &str,
        site: &str,
        uuid: &str,
        maintenant: u64,
    ) -> Result<CertificatEmis> {
        match self {
            CaBornes::Locale(ac) => ac.emettre_borne(csr, nom, site, uuid, maintenant),
            CaBornes::Service { client, .. } => {
                client.emettre_borne(&pem_demande(&csr.der), nom, site, uuid)
            }
        }
    }

    /// Renouvellement à mi-vie : le service revérifie le certificat ACTUEL (émis par la CA,
    /// valide, non révoqué) et en reprend l'identité.
    pub fn renouveler(
        &self,
        certificat_actuel_pem: &str,
        csr: &CsrVerifiee,
        nom: &str,
        site: &str,
        uuid: &str,
        maintenant: u64,
    ) -> Result<CertificatEmis> {
        match self {
            CaBornes::Locale(ac) => ac.emettre_borne(csr, nom, site, uuid, maintenant),
            CaBornes::Service { client, .. } => {
                client.renouveler_borne(certificat_actuel_pem, &pem_demande(&csr.der))
            }
        }
    }

    /// Certificat d'ADMINISTRATEUR de la Console (CA « administrateurs »).
    pub fn emettre_administrateur(
        &self,
        cle: &impl PublicKeyData,
        identifiant: &str,
        validite_j: u64,
        maintenant: u64,
    ) -> Result<CertificatEmis> {
        match self {
            CaBornes::Locale(ac) => {
                ac.emettre_administrateur(cle, identifiant, validite_j, maintenant)
            }
            CaBornes::Service { client, .. } => client.emettre_administrateur(
                &cle.subject_public_key_info(),
                identifiant,
                validite_j,
            ),
        }
    }

    /// Chaîne renvoyée : le certificat puis la CA.
    pub fn chaine(&self, certificat_pem: &str) -> String {
        format!("{}{}", certificat_pem, self.cert_pem())
    }

    /// Republie la CRL dans `chemin` (écriture atomique) : révocations déjà publiées +
    /// `entrees`, numéro strictement croissant ; `mode` : droits du fichier. Renvoie le numéro utilisé.
    pub fn publier_crl(
        &self,
        chemin: &Path,
        entrees: &[EntreeCrl],
        numero_precedent: u64,
        maintenant: u64,
        mode: u32,
    ) -> Result<u64> {
        let pem = match self {
            CaBornes::Locale(ac) => {
                let mut etat = match std::fs::read(chemin) {
                    Ok(o) => EtatCrl::depuis_crl(&o).unwrap_or_default(),
                    Err(_) => EtatCrl::default(),
                };
                ac.crl(&mut etat, entrees, numero_precedent, maintenant)?
            }
            CaBornes::Service { client, quelle, .. } => {
                // Le service tient les révocations ; on lui redonne celles du fichier actuel
                // (reprise sans perte si son état était plus ancien).
                let mut toutes = entrees.to_vec();
                let mut min = numero_precedent;
                if let Ok(o) = std::fs::read(chemin)
                    && let Ok(e) = EtatCrl::depuis_crl(&o)
                {
                    min = min.max(e.numero);
                    toutes.extend(e.entrees.into_values());
                }
                client.crl(*quelle, &toutes, min)?
            }
        };
        ecrire_atomique_mode(chemin, pem.as_bytes(), mode)?;
        numero_crl(pem.as_bytes())
    }
}
