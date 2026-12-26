//! Reconnaissance d'une machine déjà enrôlée (ajout compatible à la version 1, v2.15.0,
//! `docs/suite/reconnaissance-machine.md`).
//!
//! Le TPM de la borne recalcule toujours la même clé de signature (clé primaire de sa hiérarchie
//! d'approbation) : elle survit à une réinstallation et ne quitte pas la puce. La borne prouve
//! qu'elle la détient en signant l'empreinte de sa clé de borne ([`enonce`]) : la preuve recopiée
//! ne sert à rien sans cette clé de borne. Le serveur ne garde que l'empreinte de la clé.

use serde::{Deserialize, Serialize};

use crate::secours::{TAILLE_SPKI, point_p256, sha256_hex};
use crate::{CodeErreur, Message, controle, hex_valide};

pub mod route {
    /// Écoute d'enrôlement : preuve jointe à une demande en attente (`demande_id` exigé).
    pub const DEMANDE: &str = "/enrolement/machine";
    /// Écoute de service (mTLS) : machine d'une borne déjà enrôlée (`demande_id` absent).
    pub const BORNE: &str = "/machine";
}

/// Énoncé signé par le TPM ; `empreinte` : SHA-256 (hexadécimal) de la clé publique de la borne.
/// Le même texte est produit par `systeme/machine/barbacane-machine`.
pub fn enonce(empreinte: &str) -> String {
    format!("barbacane-machine-v1 {empreinte}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreuveMachine {
    pub version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demande_id: Option<String>,
    /// Clé publique P-256 du TPM (SubjectPublicKeyInfo DER, hexadécimal).
    pub cle: String,
    /// Signature ECDSA-SHA256 (DER, hexadécimal) de [`enonce`].
    pub signature: String,
}

impl PreuveMachine {
    /// Vérifie la signature pour la clé publique de borne `spki_borne` (DER). Renvoie
    /// l'empreinte de la machine.
    pub fn verifier(&self, spki_borne: &[u8]) -> Result<String, CodeErreur> {
        let hexa = |t: &str| data_encoding::HEXLOWER.decode(t.as_bytes()).ok();
        let cle = hexa(&self.cle).ok_or(CodeErreur::RequeteInvalide)?;
        let signature = hexa(&self.signature).ok_or(CodeErreur::RequeteInvalide)?;
        let point = point_p256(&cle).ok_or(CodeErreur::RequeteInvalide)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, point)
            .verify(enonce(&sha256_hex(spki_borne)).as_bytes(), &signature)
            .map_err(|_| CodeErreur::RequeteInvalide)?;
        Ok(sha256_hex(&cle))
    }
}

impl Message for PreuveMachine {
    const TAILLE_MAX: usize = 1024;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        controle(
            self.demande_id.as_deref().is_none_or(|d| hex_valide(d, 32))
                && hex_valide(&self.cle, 2 * TAILLE_SPKI)
                // Signature ECDSA P-256 en DER : 72 octets au plus.
                && self.signature.len() <= 144
                && hex_valide(&self.signature, self.signature.len()),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccuseMachine {
    pub version: u16,
    pub heure_serveur: u64,
}

impl Message for AccuseMachine {
    const TAILLE_MAX: usize = 1024;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secours::spki_p256;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    #[test]
    fn preuve_liee_a_la_cle_de_borne() {
        let r = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &r).unwrap();
        let tpm = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &r).unwrap();
        let hexa = |o: &[u8]| data_encoding::HEXLOWER.encode(o);
        let cle = spki_p256(tpm.public_key().as_ref());
        let s = tpm
            .sign(&r, enonce(&sha256_hex(b"borne A")).as_bytes())
            .unwrap();
        let mut p = PreuveMachine {
            version: 1,
            demande_id: None,
            cle: hexa(&cle),
            signature: hexa(s.as_ref()),
        };
        assert!(p.valider().is_ok());
        assert_eq!(p.verifier(b"borne A"), Ok(sha256_hex(&cle)));
        // Preuve recopiée par une autre borne, clé d'une autre machine, champs malformés.
        assert!(p.verifier(b"borne B").is_err());
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &r).unwrap();
        let autre = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &r).unwrap();
        p.cle = hexa(&spki_p256(autre.public_key().as_ref()));
        assert!(p.verifier(b"borne A").is_err());
        p.signature = "zz".into();
        assert!(p.valider().is_err() && p.verifier(b"borne A").is_err());
        p.signature = "00".repeat(73);
        assert!(p.valider().is_err());
        p.signature = String::new();
        assert!(p.verifier(b"borne A").is_err());
        p.cle = "00".repeat(TAILLE_SPKI);
        assert!(p.verifier(b"borne A").is_err());
    }
}
