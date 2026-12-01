//! Autorités émettrices du serveur (politique de certification §3) : CA « bornes » (certificats
//! clients des bornes, 90 jours) et CA « administrateurs » (certificats de la Console).
//!
//! Le code est générique sur la clé de signature (`rcgen::SigningKey`) : en production, la
//! clé est dans le TPM et seul le service `barbacane-cles` l'utilise (`service`) ; la passerelle
//! et la Console demandent une émission ou une CRL, jamais une signature arbitraire.
//!
//! Garde-fous du service (en plus de la vérification faite par l'appelant) : profil fixé ici
//! (sujet, noms, extensions, durée), demande P-256 signée, renouvellement seulement pour une
//! identité déjà émise par CETTE CA, non expirée, non révoquée et à mi-vie ; la liste des
//! révocations est tenue par le service (une CRL ne peut que grossir : un appelant compromis
//! ne peut pas « dérévoquer » une borne).

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use barbacane_protocole::{CodeErreur, DUREE_CERTIFICAT_JOURS};
use rcgen::{
    CertificateParams, CertificateRevocationListParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, PublicKeyData,
    RevocationReason, RevokedCertParams, SanType, SerialNumber, SigningKey, SubjectPublicKeyInfo,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, CertificateSigningRequestDer,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256,
};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::revocation_list::CertificateRevocationList;

use crate::outils::{aleatoire, serie_hex, sha256_hex};

/// Validité de la CRL (D8).
pub const VALIDITE_CRL_S: u64 = 7 * 24 * 3600;
const JOUR: u64 = 24 * 3600;
/// Validité maximale d'un certificat d'administrateur émis par la Console.
pub const VALIDITE_ADMINISTRATEUR_MAX_J: u64 = 400;
/// Marque des certificats de la PKI de TEST (politique §3), refusée en production.
pub const MARQUE_TEST: &str = "TEST";

/// Demande de certificat vérifiée : signature correcte, clé ECDSA P-256.
#[derive(Debug, Clone)]
pub struct CsrVerifiee {
    pub der: Vec<u8>,
    /// SHA-256 de la demande DER (affichée sur la borne, comparée par l'administrateur).
    pub empreinte: String,
    pub spki: Vec<u8>,
}

/// Analyse et vérifie une demande PEM. Le sujet et les extensions demandés sont ignorés.
pub fn verifier_csr(pem: &str) -> Result<CsrVerifiee, CodeErreur> {
    let invalide = |_| CodeErreur::DemandeInvalide;
    let der = CertificateSigningRequestDer::from_pem_slice(pem.as_bytes()).map_err(invalide)?;
    let (reste, csr) = X509CertificationRequest::from_der(der.as_ref())
        .map_err(|_| CodeErreur::DemandeInvalide)?;
    if !reste.is_empty() {
        return Err(CodeErreur::DemandeInvalide);
    }
    let spki = &csr.certification_request_info.subject_pki;
    let courbe = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok());
    let point = spki.subject_public_key.data.as_ref();
    let p256 = spki.algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
        && courbe == Some(OID_EC_P256)
        && point.len() == 65
        && point[0] == 4;
    if !p256 || csr.signature_algorithm.algorithm != OID_SIG_ECDSA_WITH_SHA256 {
        return Err(CodeErreur::DemandeInvalide);
    }
    csr.verify_signature()
        .map_err(|_| CodeErreur::DemandeInvalide)?;
    Ok(CsrVerifiee {
        empreinte: sha256_hex(der.as_ref()),
        spki: spki.raw.to_vec(),
        der: der.as_ref().to_vec(),
    })
}

/// Certificat émis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertificatEmis {
    pub pem: String,
    /// Numéro de série en hexadécimal normalisé.
    pub serie: String,
    pub emis_le: u64,
    pub expire_le: u64,
}

/// Motif de révocation (politique §5) et son code RFC 5280.
pub fn code_motif(code: u8) -> Option<RevocationReason> {
    Some(match code {
        0 => RevocationReason::Unspecified,
        1 => RevocationReason::KeyCompromise,
        2 => RevocationReason::CaCompromise,
        3 => RevocationReason::AffiliationChanged,
        4 => RevocationReason::Superseded,
        5 => RevocationReason::CessationOfOperation,
        6 => RevocationReason::CertificateHold,
        9 => RevocationReason::PrivilegeWithdrawn,
        10 => RevocationReason::AaCompromise,
        _ => return None,
    })
}

/// Entrée de CRL : numéro de série (hexadécimal normalisé), date, code de motif.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntreeCrl {
    pub serie: String,
    pub le: u64,
    pub motif: u8,
}

impl EntreeCrl {
    fn valide(&self) -> bool {
        (1..=40).contains(&self.serie.len())
            && self
                .serie
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            && code_motif(self.motif).is_some()
    }
}

/// Révocations tenues par l'émetteur (service) : ne peut que grossir.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EtatCrl {
    pub numero: u64,
    pub entrees: BTreeMap<String, EntreeCrl>,
}

impl EtatCrl {
    /// Reprend une CRL existante (PEM) : numéro et entrées (migration, mode fichiers).
    pub fn depuis_crl(pem: &[u8]) -> Result<EtatCrl> {
        let mut e = EtatCrl::default();
        let der = CertificateRevocationListDer::from_pem_slice(pem).context("CRL PEM")?;
        let (_, crl) = CertificateRevocationList::from_der(der.as_ref())
            .map_err(|e| anyhow::anyhow!("CRL : {e}"))?;
        if let Some(n) = crl.crl_number() {
            let octets = n.to_bytes_be();
            if octets.len() <= 8 {
                let mut tampon = [0u8; 8];
                tampon[8 - octets.len()..].copy_from_slice(&octets);
                e.numero = u64::from_be_bytes(tampon);
            }
        }
        for r in crl.iter_revoked_certificates() {
            let x = EntreeCrl {
                serie: serie_hex(r.raw_serial()),
                le: u64::try_from(r.revocation_date.timestamp()).unwrap_or(0),
                motif: r.reason_code().map(|(_, c)| c.0).unwrap_or(0),
            };
            e.entrees.insert(x.serie.clone(), x);
        }
        Ok(e)
    }

    pub fn revoque(&self, serie: &str) -> bool {
        self.entrees.contains_key(serie)
    }
}

/// Une autorité émettrice : certificat + clé (fichier en essai, TPM en production).
pub struct Ac<S> {
    issuer: Issuer<'static, S>,
    /// Certificat de la CA (PEM), joint aux chaînes renvoyées.
    pub cert_pem: String,
    cert_der: Vec<u8>,
    organisation: String,
    ski: Vec<u8>,
}

fn temps(secondes: u64) -> Result<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(i64::try_from(secondes)?).context("date hors bornes")
}

fn serie_aleatoire() -> [u8; 16] {
    let mut serie = aleatoire::<16>();
    serie[0] &= 0x7f; // entier positif
    serie[0] |= 0x40; // longueur fixe (pas de zéro de tête)
    serie
}

/// Le texte contient-il la marque de la PKI de TEST ?
pub fn porte_marque_test(x: &X509Certificate<'_>) -> bool {
    let dans = |n: &x509_parser::x509::X509Name<'_>| {
        n.iter_organization()
            .chain(n.iter_common_name())
            .filter_map(|o| o.as_str().ok())
            .any(|s| s.contains(MARQUE_TEST))
    };
    dans(x.subject()) || dans(x.issuer())
}

/// Refuse (production) tout certificat de la PKI de TEST dans un fichier PEM (CA, chaîne).
pub fn refuser_test(pem: &[u8], quoi: &str) -> Result<()> {
    for c in CertificateDer::pem_slice_iter(pem) {
        let c = c.with_context(|| format!("{quoi} : PEM illisible"))?;
        let (_, x) =
            X509Certificate::from_der(c.as_ref()).map_err(|e| anyhow::anyhow!("{quoi} : {e}"))?;
        if porte_marque_test(&x) {
            bail!(
                "{quoi} : certificat de la PKI de TEST (« {} ») refusé en production",
                x.subject()
            );
        }
    }
    Ok(())
}

/// Vérifie que le certificat de CA `ca_pem` est signé par la racine `racine_pem` (et que la
/// racine est auto-signée). Sert au contrôle de la racine attendue en production.
pub fn verifier_par_racine(ca_pem: &[u8], racine_pem: &[u8]) -> Result<()> {
    let ca = CertificateDer::from_pem_slice(ca_pem).context("certificat de CA")?;
    let r = CertificateDer::from_pem_slice(racine_pem).context("certificat racine")?;
    let (_, ca) = X509Certificate::from_der(ca.as_ref()).map_err(|e| anyhow::anyhow!("{e}"))?;
    let (_, r) = X509Certificate::from_der(r.as_ref()).map_err(|e| anyhow::anyhow!("{e}"))?;
    r.verify_signature(None)
        .map_err(|_| anyhow::anyhow!("racine non auto-signée"))?;
    if ca.issuer() != r.subject() {
        bail!("CA « {} » non émise par la racine attendue", ca.subject());
    }
    ca.verify_signature(Some(r.public_key()))
        .map_err(|_| anyhow::anyhow!("CA « {} » : signature de la racine invalide", ca.subject()))
}

impl<S: SigningKey> Ac<S> {
    /// CA depuis son certificat (PEM) et sa clé ; refuse une clé non P-384 (D6) ou qui ne
    /// correspond pas au certificat.
    pub fn nouvelle(cert_pem: &str, cle: S, quoi: &str) -> Result<Ac<S>> {
        if cle.algorithm() != &rcgen::PKCS_ECDSA_P384_SHA384 {
            bail!("clé de la {quoi} : ECDSA P-384 exigée (D6)");
        }
        let der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .with_context(|| format!("certificat de la {quoi} illisible"))?;
        let (_, x509) = X509Certificate::from_der(der.as_ref())
            .map_err(|e| anyhow::anyhow!("certificat de la {quoi} : {e}"))?;
        if x509.public_key().raw != cle.subject_public_key_info().as_slice() {
            bail!("la clé ne correspond pas au certificat de la {quoi}");
        }
        let organisation = x509
            .subject()
            .iter_organization()
            .next()
            .and_then(|o| o.as_str().ok())
            .with_context(|| format!("{quoi} sans organisation (O)"))?
            .to_owned();
        let ski = x509
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
                _ => None,
            })
            .with_context(|| format!("{quoi} sans subjectKeyIdentifier"))?;
        let issuer = Issuer::from_ca_cert_der(&der, cle).with_context(|| quoi.to_owned())?;
        Ok(Ac {
            issuer,
            cert_pem: cert_pem.to_owned(),
            cert_der: der.as_ref().to_vec(),
            organisation,
            ski,
        })
    }

    /// Certificat de borne (90 jours) pour la clé de la demande. Le serveur fixe seul le sujet,
    /// les noms et les extensions.
    pub fn emettre_borne(
        &self,
        csr: &CsrVerifiee,
        nom: &str,
        site: &str,
        uuid: &str,
        maintenant: u64,
    ) -> Result<CertificatEmis> {
        if !nom_valide(nom) || !site_valide(site) || !uuid_valide(uuid) {
            bail!("nom, site ou identifiant de borne invalide");
        }
        let cle = SubjectPublicKeyInfo::from_der(&csr.spki).context("clé de la demande")?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("borne {nom}"));
        dn.push(DnType::OrganizationalUnitName, site);
        dn.push(DnType::OrganizationName, self.organisation.as_str());
        let mut p = CertificateParams::default();
        p.distinguished_name = dn;
        p.subject_alt_names = vec![
            SanType::URI(format!("urn:barbacane:borne:{site}:{uuid}").try_into()?),
            SanType::DnsName(format!("{uuid}.bornes.barbacane.invalid").try_into()?),
        ];
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.use_authority_key_identifier_extension = true;
        let serie = serie_aleatoire();
        p.serial_number = Some(SerialNumber::from_slice(&serie));
        let emis_le = maintenant.saturating_sub(60);
        let expire_le = maintenant + DUREE_CERTIFICAT_JOURS * JOUR;
        p.not_before = temps(emis_le)?;
        p.not_after = temps(expire_le)?;
        let cert = p.signed_by(&cle, &self.issuer)?;
        Ok(CertificatEmis {
            pem: cert.pem(),
            serie: serie_hex(&serie),
            emis_le,
            expire_le,
        })
    }

    /// Identité (nom, site, uuid, série) d'un certificat de borne émis par CETTE CA, non
    /// expiré ; erreur sinon.
    pub fn identite_borne(
        &self,
        certificat_pem: &str,
        maintenant: u64,
    ) -> Result<(String, String, String, String, u64, u64)> {
        let der = CertificateDer::from_pem_slice(certificat_pem.as_bytes())
            .context("certificat actuel illisible")?;
        let (_, x) = X509Certificate::from_der(der.as_ref())
            .map_err(|e| anyhow::anyhow!("certificat actuel : {e}"))?;
        let (_, ca) =
            X509Certificate::from_der(&self.cert_der).map_err(|e| anyhow::anyhow!("CA : {e}"))?;
        if x.issuer() != ca.subject() {
            bail!("certificat non émis par cette CA");
        }
        x.verify_signature(Some(ca.public_key()))
            .map_err(|_| anyhow::anyhow!("certificat actuel : signature de la CA invalide"))?;
        let emis = u64::try_from(x.validity().not_before.timestamp()).unwrap_or(u64::MAX);
        let expire = u64::try_from(x.validity().not_after.timestamp()).unwrap_or(0);
        if expire <= maintenant {
            bail!("certificat actuel expiré");
        }
        let nom = x
            .subject()
            .iter_common_name()
            .next()
            .and_then(|c| c.as_str().ok())
            .and_then(|c| c.strip_prefix("borne "))
            .context("certificat sans CN « borne … »")?
            .to_owned();
        let mut ident = None;
        if let Ok(Some(san)) = x.subject_alternative_name() {
            for n in &san.value.general_names {
                if let GeneralName::URI(u) = n
                    && let Some((s, u)) = u
                        .strip_prefix("urn:barbacane:borne:")
                        .and_then(|r| r.split_once(':'))
                {
                    if ident.is_some() {
                        bail!("plusieurs identités dans le certificat");
                    }
                    ident = Some((s.to_owned(), u.to_owned()));
                }
            }
        }
        let (site, uuid) = ident.context("certificat sans identité Barbacane")?;
        Ok((nom, site, uuid, serie_hex(x.raw_serial()), emis, expire))
    }

    /// Renouvellement : même identité que le certificat actuel (émis par cette CA, valide, non
    /// révoqué, à mi-vie au moins).
    pub fn renouveler_borne(
        &self,
        certificat_pem: &str,
        csr: &CsrVerifiee,
        revocations: &EtatCrl,
        maintenant: u64,
    ) -> Result<CertificatEmis> {
        let (nom, site, uuid, serie, emis, expire) =
            self.identite_borne(certificat_pem, maintenant)?;
        if revocations.revoque(&serie) {
            bail!("certificat actuel révoqué");
        }
        if maintenant < emis + (expire - emis) / 2 {
            bail!("renouvellement prématuré (avant la mi-vie)");
        }
        self.emettre_borne(csr, &nom, &site, &uuid, maintenant)
    }

    /// Certificat d'ADMINISTRATEUR de la Console (clientAuth, `validite_j` jours) pour une clé
    /// P-256 tirée par le serveur (`docs/suite/comptes-administrateurs.md` §4).
    pub fn emettre_administrateur(
        &self,
        cle: &impl PublicKeyData,
        identifiant: &str,
        validite_j: u64,
        maintenant: u64,
    ) -> Result<CertificatEmis> {
        if !identifiant_administrateur_valide(identifiant)
            || validite_j == 0
            || validite_j > VALIDITE_ADMINISTRATEUR_MAX_J
        {
            bail!("identifiant ou validité d'administrateur invalide");
        }
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("administrateur {identifiant}"));
        dn.push(DnType::OrganizationName, self.organisation.as_str());
        let mut p = CertificateParams::default();
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.use_authority_key_identifier_extension = true;
        let serie = serie_aleatoire();
        p.serial_number = Some(SerialNumber::from_slice(&serie));
        let emis_le = maintenant.saturating_sub(60);
        let expire_le = maintenant + validite_j * JOUR;
        p.not_before = temps(emis_le)?;
        p.not_after = temps(expire_le)?;
        let cert = p.signed_by(cle, &self.issuer)?;
        Ok(CertificatEmis {
            pem: cert.pem(),
            serie: serie_hex(&serie),
            emis_le,
            expire_le,
        })
    }

    /// Chaîne renvoyée à la borne : son certificat puis la CA.
    pub fn chaine(&self, certificat_pem: &str) -> String {
        format!("{}{}", certificat_pem, self.cert_pem)
    }

    /// Nouvelle CRL (PEM) : révocations tenues `etat` + `nouvelles`, numéro strictement
    /// croissant (et au moins `numero_min + 1`). Met `etat` à jour.
    pub fn crl(
        &self,
        etat: &mut EtatCrl,
        nouvelles: &[EntreeCrl],
        numero_min: u64,
        maintenant: u64,
    ) -> Result<String> {
        for e in nouvelles {
            if !e.valide() {
                bail!("entrée de CRL invalide");
            }
            etat.entrees
                .entry(e.serie.clone())
                .or_insert_with(|| e.clone());
        }
        etat.numero = etat.numero.max(numero_min) + 1;
        let revoked_certs = etat
            .entrees
            .values()
            .map(|e| {
                Ok(RevokedCertParams {
                    serial_number: SerialNumber::from_slice(&hex::decode(&e.serie)?),
                    revocation_time: temps(e.le)?,
                    reason_code: code_motif(e.motif),
                    invalidity_date: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let params = CertificateRevocationListParams {
            this_update: temps(maintenant)?,
            next_update: temps(maintenant + VALIDITE_CRL_S)?,
            crl_number: SerialNumber::from(etat.numero),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::PreSpecified(self.ski.clone()),
        };
        Ok(params.signed_by(&self.issuer)?.pem()?)
    }
}

pub fn nom_valide(nom: &str) -> bool {
    (1..=32).contains(&nom.len())
        && nom
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub fn site_valide(site: &str) -> bool {
    let b = site.as_bytes();
    (1..=32).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

pub fn uuid_valide(u: &str) -> bool {
    u.len() == 36
        && u.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

pub fn identifiant_administrateur_valide(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
}
