//! Calculs avec les secrets de 32 octets du serveur, faits là où le secret réside (service des
//! clés en production ; fichiers en essai) : pseudonymes, PIN Argon2id poivrés, enveloppes de
//! quarantaine. Formats IDENTIQUES à ceux de la 2.3.0 (les données existantes restent lisibles
//! après la reprise des secrets dans le TPM).

use std::sync::{Mutex, OnceLock};

use anyhow::{Result, bail};
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

use crate::outils::aleatoire;

/// Paramètres Argon2id (RFC 9106, 2e choix recommandé : 64 Mio ; 3 passes ; 1 voie).
pub const ARGON2_MEMOIRE_KIO: u32 = 64 * 1024;
pub const ARGON2_PASSES: u32 = 3;

/// Une seule dérivation Argon2 à la fois dans le processus : mémoire bornée (64 Mio).
static ARGON2: Mutex<()> = Mutex::new(());

/// Pseudonyme d'un identifiant : `u-` + 64 bits de HMAC-SHA256.
pub fn pseudonyme(cle: &[u8; 32], identifiant: &str) -> String {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, cle);
    let tag = ring::hmac::sign(&k, identifiant.as_bytes());
    format!("u-{}", hex::encode(&tag.as_ref()[..8]))
}

fn argon2(poivre: &[u8; 32]) -> Result<Argon2<'_>> {
    let p = Params::new(ARGON2_MEMOIRE_KIO, ARGON2_PASSES, 1, None)
        .map_err(|e| anyhow::anyhow!("Argon2 : {e}"))?;
    Argon2::new_with_secret(poivre, Algorithm::Argon2id, Version::V0x13, p)
        .map_err(|e| anyhow::anyhow!("Argon2 : {e}"))
}

/// PHC Argon2id poivré d'un PIN.
pub fn hacher_pin(poivre: &[u8; 32], pin: &str) -> Result<String> {
    let _g = ARGON2.lock().unwrap_or_else(|e| e.into_inner());
    Ok(argon2(poivre)?
        .hash_password(pin.as_bytes())
        .map_err(|e| anyhow::anyhow!("Argon2 : {e}"))?
        .to_string())
}

/// Vérifie un PIN contre un PHC ; `None` : hachage factice (temps identique).
pub fn verifier_pin(poivre: &[u8; 32], phc: Option<&str>, pin: &str) -> Result<bool> {
    static FACTICE: OnceLock<String> = OnceLock::new();
    let factice = match FACTICE.get() {
        Some(f) => f.clone(),
        None => FACTICE
            .get_or_init(|| hacher_pin(poivre, "00000000").unwrap_or_default())
            .clone(),
    };
    if pin.len() > 64 || phc.is_some_and(|p| p.len() > 512) {
        bail!("PIN ou PHC trop long");
    }
    let _g = ARGON2.lock().unwrap_or_else(|e| e.into_inner());
    let ok = argon2(poivre)?
        .verify_password(pin.as_bytes(), phc.unwrap_or(&factice))
        .is_ok();
    Ok(ok && phc.is_some())
}

/// Poivre des bornes (PIN d'administration nominatifs, v2.6.0) : HMAC-SHA256 du poivre des
/// PIN sur une étiquette fixe. Distribué aux bornes en ligne avec le cache des empreintes ; le
/// poivre des PIN lui-même ne sort jamais du service.
pub fn poivre_pins_bornes(poivre: &[u8; 32]) -> [u8; 32] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, poivre);
    let tag = ring::hmac::sign(&k, b"barbacane/pin-administrateur-borne/v1");
    let mut o = [0u8; 32];
    o.copy_from_slice(tag.as_ref());
    o
}

/// AES-256-GCM : nonce (12) ‖ chiffré ‖ étiquette.
pub fn envelopper(cle: &[u8; 32], aad: &[u8], clair: &[u8]) -> Result<Vec<u8>> {
    let k = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, cle).map_err(|_| anyhow::anyhow!("clé AES"))?,
    );
    let n = aleatoire::<NONCE_LEN>();
    let mut tampon = clair.to_vec();
    k.seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut tampon)
        .map_err(|_| anyhow::anyhow!("chiffrement"))?;
    let mut sortie = n.to_vec();
    sortie.extend_from_slice(&tampon);
    Ok(sortie)
}

pub fn desenvelopper(cle: &[u8; 32], aad: &[u8], scelle: &[u8]) -> Result<Vec<u8>> {
    if scelle.len() < NONCE_LEN + AES_256_GCM.tag_len() {
        bail!("chiffré tronqué");
    }
    let k = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, cle).map_err(|_| anyhow::anyhow!("clé AES"))?,
    );
    let (n, c) = scelle.split_at(NONCE_LEN);
    let n = Nonce::try_assume_unique_for_key(n).map_err(|_| anyhow::anyhow!("nonce"))?;
    let mut tampon = c.to_vec();
    let clair = k
        .open_in_place(n, Aad::from(aad), &mut tampon)
        .map_err(|_| anyhow::anyhow!("intégrité AES-GCM en défaut"))?;
    Ok(clair.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pseudonyme_stable_et_enveloppe() {
        let k = [7u8; 32];
        assert_eq!(pseudonyme(&k, "a"), pseudonyme(&k, "a"));
        assert_ne!(pseudonyme(&k, "a"), pseudonyme(&[8u8; 32], "a"));
        let e = envelopper(&k, b"aad", b"clair").unwrap();
        assert_eq!(desenvelopper(&k, b"aad", &e).unwrap(), b"clair");
        assert!(desenvelopper(&k, b"autre", &e).is_err());
    }

    #[test]
    fn poivre_des_bornes_derive() {
        let p = poivre_pins_bornes(&[1u8; 32]);
        assert_eq!(p, poivre_pins_bornes(&[1u8; 32]));
        assert_ne!(p, poivre_pins_bornes(&[2u8; 32]));
        assert_ne!(p, [1u8; 32]);
    }

    #[test]
    fn pin_poivre() {
        let h = hacher_pin(&[1u8; 32], "12345678").unwrap();
        assert!(verifier_pin(&[1u8; 32], Some(&h), "12345678").unwrap());
        assert!(!verifier_pin(&[2u8; 32], Some(&h), "12345678").unwrap());
        assert!(!verifier_pin(&[1u8; 32], None, "12345678").unwrap());
    }
}
