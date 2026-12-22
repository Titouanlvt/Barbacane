//! Clé de secours du disque des bornes en ligne (ajout compatible à la version 1, v2.5.0,
//! `docs/suite/chiffrement-bornes.md`).
//!
//! Chaque borne en ligne a un disque LUKS2 déverrouillé par son TPM ; sa **clé de secours**
//! (format `systemd-cryptenroll --recovery-key`) est tirée sur la borne puis **chiffrée pour le
//! serveur** avant de sortir de la mémoire du processus qui la crée : elle n'existe jamais en
//! clair hors de la borne. Le serveur ne la déchiffre qu'à la demande validée par deux
//! administrateurs (Console), dans son service des clés (TPM).
//!
//! Chiffrement (ECIES, mécanismes D6) : clé d'échange P-256 du serveur (née dans son TPM) ;
//! la borne tire une clé éphémère P-256, calcule le secret ECDH `Z`, en dérive une clé
//! AES-256-GCM par HKDF-SHA-256 (sel = point éphémère ‖ point du serveur, info = [`INFO`]),
//! et chiffre la clé de secours avec, en données associées, l'identifiant LUKS du disque et
//! l'empreinte de la clé du serveur. Le serveur calcule `Z` dans son TPM (`tpm2_ecdhzgen`).
//!
//! La clé publique d'échange est remise à la borne avec une **attestation** : signature ECDSA
//! de [`enonce_attestation`] par la clé TLS du serveur. Le processus root de la borne qui crée la
//! clé de secours vérifie la chaîne du serveur (CA épinglée) et cette signature : l'agent,
//! exposé au réseau, ne peut pas faire chiffrer la clé de secours pour une autre clé.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::passage::uuid_valide;
use crate::{CodeErreur, Message, controle, hex_valide};

pub mod route {
    /// Clé publique d'échange du serveur et son attestation (corps [`super::DemandeCleSecours`]).
    pub const CLE: &str = "/secours/cle";
    /// Dépôt de l'état du disque et de la clé de secours chiffrée (corps [`super::DepotSecours`]).
    pub const DEPOT: &str = "/secours/depot";
}

/// Étiquette de dérivation (HKDF) et préfixe des données associées.
pub const INFO: &[u8] = b"barbacane-secours-v1";
/// Préfixe de l'énoncé signé par la clé TLS du serveur (distinct de tout contexte TLS 1.3).
pub const PREFIXE_ATTESTATION: &[u8] = b"barbacane-secours-v1 cle-serveur\0";
/// SubjectPublicKeyInfo DER d'une clé P-256 : 91 octets.
pub const TAILLE_SPKI: usize = 91;
const PREFIXE_SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// Taille maximale du texte chiffré (clé de secours de 71 caractères + étiquette GCM).
const CHIFFRE_MAX: usize = 256;

/// Énoncé signé par la clé TLS du serveur pour attester sa clé d'échange.
pub fn enonce_attestation(spki: &[u8]) -> Vec<u8> {
    let mut v = PREFIXE_ATTESTATION.to_vec();
    v.extend_from_slice(spki);
    v
}

/// Point non compressé (65 octets) d'un SubjectPublicKeyInfo P-256, contrôle strict.
pub fn point_p256(spki: &[u8]) -> Option<&[u8]> {
    (spki.len() == TAILLE_SPKI
        && spki.starts_with(&PREFIXE_SPKI_P256)
        && spki[PREFIXE_SPKI_P256.len()] == 4)
        .then(|| &spki[PREFIXE_SPKI_P256.len()..])
}

/// SubjectPublicKeyInfo DER d'un point P-256 non compressé.
pub fn spki_p256(point: &[u8]) -> Vec<u8> {
    let mut v = PREFIXE_SPKI_P256.to_vec();
    v.extend_from_slice(point);
    v
}

/// SHA-256 (hexadécimal) d'octets.
pub fn sha256_hex(o: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, o).as_ref())
}

/// Clé de secours au format de `systemd-cryptenroll --recovery-key` : 8 groupes de 8
/// caractères « modhex » séparés par des tirets.
pub fn cle_secours_valide(c: &str) -> bool {
    let g: Vec<&str> = c.split('-').collect();
    g.len() == 8
        && g.iter()
            .all(|x| x.len() == 8 && x.bytes().all(|b| b"cbdefghijklnrtuv".contains(&b)))
}

/// `POST /secours/cle` (corps sans autre champ).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemandeCleSecours {
    pub version: u16,
}

impl Message for DemandeCleSecours {
    const TAILLE_MAX: usize = 256;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        Ok(())
    }
}

/// Clé publique d'échange du serveur (SubjectPublicKeyInfo DER P-256, hex), signature ECDSA
/// (DER, hex) de [`enonce_attestation`] par la clé TLS du serveur, et chaîne du serveur (PEM)
/// pour vérifier cette signature contre la CA épinglée de la borne.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleSecoursServeur {
    pub version: u16,
    pub spki: String,
    pub attestation: String,
    pub chaine_pem: String,
    pub heure_serveur: u64,
}

impl Message for CleSecoursServeur {
    const TAILLE_MAX: usize = crate::TAILLE_CHAINE_MAX + 1024;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        let spki = data_encoding::HEXLOWER.decode(self.spki.as_bytes()).ok();
        controle(
            spki.as_deref().and_then(point_p256).is_some()
                && (16..=144).contains(&self.attestation.len())
                && self.attestation.len().is_multiple_of(2)
                && hex_valide(&self.attestation, self.attestation.len())
                && crate::pem_valide(&self.chaine_pem, "CERTIFICATE", 4, crate::TAILLE_CHAINE_MAX),
        )
    }
}

/// Clé de secours chiffrée pour le serveur (tout en hexadécimal minuscule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleSecoursChiffree {
    /// SHA-256 du SubjectPublicKeyInfo de la clé d'échange du serveur.
    pub cle_serveur: String,
    /// Point éphémère P-256 non compressé (65 octets).
    pub ephemere: String,
    /// Nonce AES-GCM (12 octets).
    pub nonce: String,
    /// Texte chiffré suivi de l'étiquette GCM.
    pub chiffre: String,
}

impl CleSecoursChiffree {
    fn valide(&self) -> bool {
        hex_valide(&self.cle_serveur, 64)
            && hex_valide(&self.ephemere, 130)
            && self.ephemere.starts_with("04")
            && hex_valide(&self.nonce, 24)
            && (34..=2 * CHIFFRE_MAX).contains(&self.chiffre.len())
            && self.chiffre.len().is_multiple_of(2)
            && hex_valide(&self.chiffre, self.chiffre.len())
    }
}

/// `POST /secours/depot` : état du disque de la borne et, s'il est chiffré, sa clé de secours
/// chiffrée pour le serveur. Une borne non chiffrée (installée avant la 2.5.0) le déclare : la
/// Console la signale (réinstallation nécessaire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepotSecours {
    pub version: u16,
    pub disque_chiffre: bool,
    /// UUID LUKS du disque système (chiffré seulement).
    pub luks_uuid: Option<String>,
    pub cle: Option<CleSecoursChiffree>,
    /// Création de la clé de secours (heure de la borne).
    pub cree_le: u64,
}

impl Message for DepotSecours {
    const TAILLE_MAX: usize = 2048;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        controle(match (self.disque_chiffre, &self.luks_uuid, &self.cle) {
            (true, Some(u), Some(c)) => uuid_valide(u) && c.valide(),
            (false, None, None) => true,
            _ => false,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccuseSecours {
    pub version: u16,
    pub heure_serveur: u64,
}

impl Message for AccuseSecours {
    const TAILLE_MAX: usize = 256;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        Ok(())
    }
}

/// Erreur de chiffrement ou d'ouverture (aucun détail : pas d'oracle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchecSecours;

impl std::fmt::Display for EchecSecours {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("clé de secours : chiffrement ou ouverture impossible")
    }
}

impl std::error::Error for EchecSecours {}

struct Longueur32;
impl KeyType for Longueur32 {
    fn len(&self) -> usize {
        32
    }
}

fn aad(luks_uuid: &str, cle_serveur: &str) -> Vec<u8> {
    let mut a = INFO.to_vec();
    a.push(0);
    a.extend_from_slice(luks_uuid.as_bytes());
    a.push(0);
    a.extend_from_slice(cle_serveur.as_bytes());
    a
}

/// Clé AES-256-GCM dérivée de `Z` (HKDF-SHA-256, sel = point éphémère ‖ point du serveur).
fn cle_aead(z: &[u8], ephemere: &[u8], serveur: &[u8]) -> Result<LessSafeKey, EchecSecours> {
    let mut sel = ephemere.to_vec();
    sel.extend_from_slice(serveur);
    let prk = Salt::new(HKDF_SHA256, &sel).extract(z);
    let info = [INFO];
    let okm = prk.expand(&info, Longueur32).map_err(|_| EchecSecours)?;
    let mut k = zeroize::Zeroizing::new([0u8; 32]);
    okm.fill(&mut *k).map_err(|_| EchecSecours)?;
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &*k).map_err(|_| EchecSecours)?,
    ))
}

/// Chiffre `clair` (la clé de secours) pour la clé d'échange `spki_serveur` (P-256).
pub fn sceller(
    spki_serveur: &[u8],
    luks_uuid: &str,
    clair: &[u8],
) -> Result<CleSecoursChiffree, EchecSecours> {
    let serveur = point_p256(spki_serveur).ok_or(EchecSecours)?;
    if !uuid_valide(luks_uuid) || clair.is_empty() || clair.len() > CHIFFRE_MAX - 16 {
        return Err(EchecSecours);
    }
    let alea = SystemRandom::new();
    let eph = EphemeralPrivateKey::generate(&ECDH_P256, &alea).map_err(|_| EchecSecours)?;
    let eph_pub = eph.compute_public_key().map_err(|_| EchecSecours)?;
    let eph_pub = eph_pub.as_ref().to_vec();
    let cle = agree_ephemeral(eph, &UnparsedPublicKey::new(&ECDH_P256, serveur), |z| {
        cle_aead(z, &eph_pub, serveur)
    })
    .map_err(|_| EchecSecours)??;
    let mut n = [0u8; 12];
    alea.fill(&mut n).map_err(|_| EchecSecours)?;
    let cle_serveur = sha256_hex(spki_serveur);
    let mut tampon = clair.to_vec();
    cle.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(n),
        Aad::from(aad(luks_uuid, &cle_serveur)),
        &mut tampon,
    )
    .map_err(|_| EchecSecours)?;
    let hex = |o: &[u8]| data_encoding::HEXLOWER.encode(o);
    Ok(CleSecoursChiffree {
        cle_serveur,
        ephemere: hex(&eph_pub),
        nonce: hex(&n),
        chiffre: hex(&tampon),
    })
}

/// Ouvre une clé de secours chiffrée, `z` (coordonnée x du secret ECDH, 32 octets) ayant été
/// calculé par le détenteur de la clé privée d'échange (TPM du serveur).
pub fn ouvrir(
    z: &[u8],
    spki_serveur: &[u8],
    luks_uuid: &str,
    c: &CleSecoursChiffree,
) -> Result<zeroize::Zeroizing<Vec<u8>>, EchecSecours> {
    let serveur = point_p256(spki_serveur).ok_or(EchecSecours)?;
    if z.len() != 32 || !c.valide() || sha256_hex(spki_serveur) != c.cle_serveur {
        return Err(EchecSecours);
    }
    let d = |s: &str| {
        data_encoding::HEXLOWER
            .decode(s.as_bytes())
            .map_err(|_| EchecSecours)
    };
    let eph = d(&c.ephemere)?;
    let n: [u8; 12] = d(&c.nonce)?.try_into().map_err(|_| EchecSecours)?;
    let cle = cle_aead(z, &eph, serveur)?;
    let mut tampon = zeroize::Zeroizing::new(d(&c.chiffre)?);
    let clair = cle
        .open_in_place(
            Nonce::assume_unique_for_key(n),
            Aad::from(aad(luks_uuid, &c.cle_serveur)),
            &mut tampon,
        )
        .map_err(|_| EchecSecours)?
        .to_vec();
    Ok(zeroize::Zeroizing::new(clair))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{VERSION, decoder, encoder};

    /// Clé « serveur » d'essai : ECDH statique simulé par une seconde clé éphémère dont on
    /// garde le secret commun (ring n'expose pas d'ECDH statique).
    fn spki_essai() -> Vec<u8> {
        // Point générateur de P-256 (clé privée 1) : Z = x du point éphémère.
        let g = data_encoding::HEXLOWER
            .decode(b"046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
            .unwrap();
        spki_p256(&g)
    }

    #[test]
    fn sceller_puis_ouvrir() {
        let spki = spki_essai();
        let cle = "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv";
        assert!(cle_secours_valide(cle));
        let luks = "0b4a3d6e-1f2a-4c5d-8e9f-a0b1c2d3e4f5";
        let c = sceller(&spki, luks, cle.as_bytes()).unwrap();
        // Clé privée 1 : Z = coordonnée x du point éphémère.
        let eph = data_encoding::HEXLOWER
            .decode(c.ephemere.as_bytes())
            .unwrap();
        let z = &eph[1..33];
        assert_eq!(&*ouvrir(z, &spki, luks, &c).unwrap(), cle.as_bytes());
        // Données associées : autre disque, autre clé de serveur, chiffré altéré → refus.
        assert!(ouvrir(z, &spki, "0b4a3d6e-1f2a-4c5d-8e9f-a0b1c2d3e4f6", &c).is_err());
        let mut m = c.clone();
        m.cle_serveur = "0".repeat(64);
        assert!(ouvrir(z, &spki, luks, &m).is_err());
        let mut m = c.clone();
        let fin = if m.chiffre.ends_with('0') { "1" } else { "0" };
        m.chiffre.replace_range(m.chiffre.len() - 1.., fin);
        assert!(ouvrir(z, &spki, luks, &m).is_err());
        assert!(ouvrir(&[0u8; 32], &spki, luks, &c).is_err());
        // Deux scellements du même clair diffèrent (clé éphémère, nonce).
        assert_ne!(sceller(&spki, luks, cle.as_bytes()).unwrap(), c);
    }

    #[test]
    fn messages_controles() {
        let spki = spki_essai();
        let luks = "0b4a3d6e-1f2a-4c5d-8e9f-a0b1c2d3e4f5";
        let c = sceller(&spki, luks, b"cle").unwrap();
        let d = DepotSecours {
            version: VERSION,
            disque_chiffre: true,
            luks_uuid: Some(luks.into()),
            cle: Some(c.clone()),
            cree_le: 1,
        };
        assert_eq!(
            decoder::<DepotSecours>(&encoder(&d).unwrap()),
            Ok(d.clone())
        );
        // Incohérences refusées : chiffré sans clé, non chiffré avec clé, uuid faux.
        let mut m = d.clone();
        m.cle = None;
        assert!(encoder(&m).is_err());
        let mut m = d.clone();
        m.disque_chiffre = false;
        assert!(encoder(&m).is_err());
        let mut m = d.clone();
        m.luks_uuid = Some("../x".into());
        assert!(encoder(&m).is_err());
        let n = DepotSecours {
            version: VERSION,
            disque_chiffre: false,
            luks_uuid: None,
            cle: None,
            cree_le: 0,
        };
        assert!(encoder(&n).is_ok());
        // Champ inconnu refusé (aucune donnée supplémentaire ne peut partir).
        let mut v: serde_json::Value = serde_json::from_slice(&encoder(&n).unwrap()).unwrap();
        v["nom"] = "x".into();
        assert!(decoder::<DepotSecours>(&serde_json::to_vec(&v).unwrap()).is_err());
        let k = CleSecoursServeur {
            version: VERSION,
            spki: data_encoding::HEXLOWER.encode(&spki),
            attestation: "30".repeat(36),
            chaine_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
            heure_serveur: 0,
        };
        assert!(encoder(&k).is_ok());
        let mut m = k.clone();
        m.spki = "00".repeat(91);
        assert!(encoder(&m).is_err());
        assert!(!cle_secours_valide("abcdefgh"));
        assert!(enonce_attestation(&spki).starts_with(PREFIXE_ATTESTATION));
    }
}
