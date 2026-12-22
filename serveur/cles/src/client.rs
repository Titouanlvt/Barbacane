//! Client du service des clés : appels par la socket Unix du rôle, clé TLS distante pour rustls
//! (la clé privée du serveur ne quitte jamais le TPM : chaque poignée de main y est signée).

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::ac::{CertificatEmis, EntreeCrl};
use crate::magasin::DescriptionCle;
use crate::protocole::{QuelleCa, Reponse, Requete, ecrire, lire};

/// Délai d'un appel (Argon2id et TPM compris).
const DELAI: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    socket: PathBuf,
}

impl Client {
    pub fn new(socket: &Path) -> Client {
        Client {
            socket: socket.to_owned(),
        }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    fn appel(&self, r: &Requete) -> Result<Reponse> {
        let mut s = UnixStream::connect(&self.socket).with_context(|| {
            format!(
                "service des clés injoignable ({}) : barbacane-cles démarré ?",
                self.socket.display()
            )
        })?;
        s.set_read_timeout(Some(DELAI))?;
        s.set_write_timeout(Some(DELAI))?;
        ecrire(&mut s, r)?;
        match lire::<Reponse>(&mut s)? {
            Reponse::Erreur { message } => bail!("service des clés : {message}"),
            autre => Ok(autre),
        }
    }

    fn octets(&self, r: &Requete) -> Result<Vec<u8>> {
        match self.appel(r)? {
            Reponse::Octets { hex } => Ok(hex::decode(hex)?),
            _ => bail!("service des clés : réponse inattendue"),
        }
    }

    fn texte(&self, r: &Requete) -> Result<String> {
        match self.appel(r)? {
            Reponse::Texte { texte } => Ok(texte),
            _ => bail!("service des clés : réponse inattendue"),
        }
    }

    fn certificat(&self, r: &Requete) -> Result<CertificatEmis> {
        match self.appel(r)? {
            Reponse::Certificat { certificat, .. } => Ok(certificat),
            _ => bail!("service des clés : réponse inattendue"),
        }
    }

    /// Clé publique (SubjectPublicKeyInfo DER).
    pub fn publique(&self, cle: &str) -> Result<Vec<u8>> {
        self.octets(&Requete::Publique { cle: cle.into() })
    }

    /// Signature ECDSA DER de `message` par la clé `cle` (selon le rôle de la socket).
    pub fn signer(&self, cle: &str, message: &[u8]) -> Result<Vec<u8>> {
        self.octets(&Requete::Signer {
            cle: cle.into(),
            message: hex::encode(message),
        })
    }

    pub fn emettre_borne(
        &self,
        csr_pem: &str,
        nom: &str,
        site: &str,
        uuid: &str,
    ) -> Result<CertificatEmis> {
        self.certificat(&Requete::EmettreBorne {
            csr_pem: csr_pem.into(),
            nom: nom.into(),
            site: site.into(),
            uuid: uuid.into(),
        })
    }

    pub fn renouveler_borne(&self, certificat_pem: &str, csr_pem: &str) -> Result<CertificatEmis> {
        self.certificat(&Requete::RenouvelerBorne {
            certificat_pem: certificat_pem.into(),
            csr_pem: csr_pem.into(),
        })
    }

    /// Nouvelle CRL (PEM) de la CA : révocations du service + `entrees`.
    pub fn crl(&self, ca: QuelleCa, entrees: &[EntreeCrl], numero_min: u64) -> Result<String> {
        self.texte(&Requete::Crl {
            ca,
            entrees: entrees.to_vec(),
            numero_min,
        })
    }

    pub fn emettre_administrateur(
        &self,
        spki: &[u8],
        identifiant: &str,
        validite_j: u64,
    ) -> Result<CertificatEmis> {
        self.certificat(&Requete::EmettreAdministrateur {
            spki: hex::encode(spki),
            identifiant: identifiant.into(),
            validite_j,
        })
    }

    pub fn pseudonyme(&self, identifiant: &str) -> Result<String> {
        self.texte(&Requete::Pseudonyme {
            identifiant: identifiant.into(),
        })
    }

    pub fn hacher_pin(&self, pin: &str) -> Result<String> {
        self.texte(&Requete::HacherPin { pin: pin.into() })
    }

    pub fn verifier_pin(&self, phc: Option<&str>, pin: &str) -> Result<bool> {
        match self.appel(&Requete::VerifierPin {
            phc: phc.map(str::to_owned),
            pin: pin.into(),
        })? {
            Reponse::Booleen { oui } => Ok(oui),
            _ => bail!("service des clés : réponse inattendue"),
        }
    }

    /// Poivre des bornes (PIN d'administration nominatifs, v2.6.0).
    pub fn poivre_pins_bornes(&self) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let o = zeroize::Zeroizing::new(self.octets(&Requete::PoivrePinsBornes)?);
        let mut p = zeroize::Zeroizing::new([0u8; 32]);
        if o.len() != 32 {
            bail!("service des clés : poivre des bornes de longueur inattendue");
        }
        p.copy_from_slice(&o);
        Ok(p)
    }

    pub fn envelopper(&self, aad: &[u8], clair: &[u8]) -> Result<Vec<u8>> {
        self.octets(&Requete::Envelopper {
            aad: hex::encode(aad),
            clair: hex::encode(clair),
        })
    }

    pub fn desenvelopper(&self, aad: &[u8], enveloppe: &[u8]) -> Result<Vec<u8>> {
        self.octets(&Requete::Desenvelopper {
            aad: hex::encode(aad),
            enveloppe: hex::encode(enveloppe),
        })
    }

    /// Clé de secours d'une borne, en clair (v2.5.0 ; socket « console » seulement, après
    /// double validation dans la Console). Effacée de la mémoire à la destruction.
    pub fn ouvrir_secours(
        &self,
        luks_uuid: &str,
        cle: &barbacane_protocole::secours::CleSecoursChiffree,
    ) -> Result<zeroize::Zeroizing<String>> {
        Ok(zeroize::Zeroizing::new(self.texte(
            &Requete::OuvrirSecours {
                luks_uuid: luks_uuid.into(),
                cle: cle.clone(),
            },
        )?))
    }

    pub fn nouvelle_cle_syslog(&self, cn: &str) -> Result<String> {
        self.texte(&Requete::NouvelleCleSyslog { cn: cn.into() })
    }

    pub fn demande_syslog(&self, cn: &str) -> Result<String> {
        self.texte(&Requete::DemandeSyslog { cn: cn.into() })
    }

    pub fn demande(&self, cle: &str, cn: &str, noms: &[String]) -> Result<String> {
        self.texte(&Requete::Demande {
            cle: cle.into(),
            cn: cn.into(),
            noms: noms.to_vec(),
        })
    }

    pub fn etat(&self) -> Result<(String, String, Vec<DescriptionCle>)> {
        match self.appel(&Requete::Etat)? {
            Reponse::Etat { mode, moteur, cles } => Ok((mode, moteur, cles)),
            _ => bail!("service des clés : réponse inattendue"),
        }
    }

    /// Clé TLS distante (P-256) pour rustls : `cle` = `serveur` ou `syslog-client`.
    pub fn cle_tls(&self, cle: &str) -> Result<Arc<dyn rustls::sign::SigningKey>> {
        let spki = self.publique(cle)?;
        crate::magasin::point(crate::tpm::Courbe::P256, &spki)
            .with_context(|| format!("clé TLS « {cle} » : P-256 attendue"))?;
        Ok(Arc::new(CleTlsDistante {
            client: self.clone(),
            cle: cle.to_owned(),
            spki,
        }))
    }
}

#[derive(Debug)]
struct CleTlsDistante {
    client: Client,
    cle: String,
    spki: Vec<u8>,
}

impl rustls::sign::SigningKey for CleTlsDistante {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| {
                Box::new(SignataireDistant {
                    client: self.client.clone(),
                    cle: self.cle.clone(),
                }) as Box<dyn rustls::sign::Signer>
            })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct SignataireDistant {
    client: Client,
    cle: String,
}

impl rustls::sign::Signer for SignataireDistant {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.client
            .signer(&self.cle, message)
            .map_err(|e| rustls::Error::General(format!("signature TLS : {e}")))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}
