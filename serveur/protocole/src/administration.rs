//! Administration locale des bornes EN LIGNE par PIN nominatif (v2.6.0, ajout compatible à la
//! version 1, `docs/suite/pin-administrateurs.md`).
//!
//! Deux routes servies UNIQUEMENT par l'écoute mTLS :
//!
//! - `POST /administration/pins` : la borne télécharge le **cache haché** des PIN des
//!   administrateurs autorisés à administrer une borne ([`CachePins`]) : au plus
//!   [`ENTREES_MAX`] empreintes Argon2id **poivrées** (poivre des bornes dérivé, par le service
//!   des clés, du poivre des PIN scellé dans le TPM du serveur), valables [`VALIDITE_CACHE_S`] ;
//!   jamais un PIN ;
//! - `POST /administration/evenement` : une action d'administration faite sur la borne, au nom
//!   de l'administrateur connecté ([`EvenementAdministration`]), inscrite au journal d'audit du
//!   serveur. Rejeu idempotent (identifiant unique).
//!
//! [`empreinte_pin`] est le MÊME calcul des deux côtés (Console à la définition du PIN, borne à
//! la connexion).

use serde::{Deserialize, Serialize};

use crate::passage::uuid_valide;
use crate::{CodeErreur, Message, TAILLE_REPONSE_MAX, controle, hex_valide};

pub mod route {
    pub const PINS: &str = "/administration/pins";
    pub const EVENEMENT: &str = "/administration/evenement";
}

/// PIN d'administration : exactement 6 chiffres.
pub const PIN_LONGUEUR: usize = 6;
/// Entrées du cache au plus.
pub const ENTREES_MAX: usize = 32;
/// Validité du cache sur la borne depuis sa dernière mise à jour par le serveur (7 jours).
pub const VALIDITE_CACHE_S: u64 = 7 * 86400;
/// Validité maximale admise pour un cache reçu (borne prudente face à un serveur déréglé).
pub const VALIDITE_MAX_S: u64 = 30 * 86400;
/// Paramètres Argon2id des empreintes (RFC 9106, 2e choix recommandé : 64 Mio ; 3 passes ;
/// 1 voie), identiques à ceux des PIN des utilisateurs.
pub const ARGON2_MEMOIRE_KIO: u32 = 64 * 1024;
pub const ARGON2_PASSES: u32 = 3;
/// Sel d'une empreinte (octets).
pub const SEL_OCTETS: usize = 16;

/// Identifiant d'un compte de la Console : `[a-z0-9._-]`, 1 à 32 (même règle que la Console).
pub fn identifiant_valide(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
}

/// PIN d'administration : 6 chiffres.
pub fn pin_valide(s: &str) -> bool {
    s.len() == PIN_LONGUEUR && s.bytes().all(|c| c.is_ascii_digit())
}

/// PIN choisi : 6 chiffres, ni un seul chiffre répété, ni une suite (123456, 987654).
pub fn pin_acceptable(s: &str) -> bool {
    pin_valide(s) && crate::utilisateurs::pin_acceptable(s)
}

/// Nom d'action : `[a-z_]`, 1 à 32.
pub fn action_valide(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
}

/// Empreinte d'un PIN : Argon2id(PIN, sel, secret = poivre des bornes), 32 octets. `None` si
/// le calcul est impossible (paramètres refusés, mémoire).
pub fn empreinte_pin(poivre: &[u8; 32], sel: &[u8; SEL_OCTETS], pin: &str) -> Option<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let p = Params::new(ARGON2_MEMOIRE_KIO, ARGON2_PASSES, 1, Some(32)).ok()?;
    let a = Argon2::new_with_secret(poivre, Algorithm::Argon2id, Version::V0x13, p).ok()?;
    let mut sortie = [0u8; 32];
    a.hash_password_into(pin.as_bytes(), sel, &mut sortie)
        .ok()?;
    Some(sortie)
}

/// Comparaison en temps constant.
pub fn egales(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

// ───────────────────────────── Cache des PIN ──────────────────────────────────────────────────

/// `POST /administration/pins` (corps `{"version":1}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemandePins {
    pub version: u16,
}

impl Message for DemandePins {
    const TAILLE_MAX: usize = 1024;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        Ok(())
    }
}

/// Une empreinte du cache.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntreePin {
    pub identifiant: String,
    /// 16 octets (hexadécimal).
    pub sel: String,
    /// [`empreinte_pin`] (hexadécimal).
    pub empreinte: String,
}

impl std::fmt::Debug for EntreePin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntreePin")
            .field("identifiant", &self.identifiant)
            .finish_non_exhaustive()
    }
}

/// Cache des PIN d'administration servi à une borne.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachePins {
    pub version: u16,
    /// Croît à chaque changement de la liste (PIN défini, changé, retiré ; compte désactivé,
    /// supprimé, rétrogradé, certificat révoqué) : la borne refuse un cache plus ancien.
    pub version_cache: u64,
    pub heure_serveur: u64,
    /// Au-delà (heure de la borne), le cache n'est plus utilisé : aucune connexion nominative.
    pub valide_jusqua: u64,
    /// Poivre des bornes (32 octets, hexadécimal), dérivé du poivre scellé dans le TPM.
    pub poivre: String,
    pub entrees: Vec<EntreePin>,
}

impl std::fmt::Debug for CachePins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachePins")
            .field("version_cache", &self.version_cache)
            .field("valide_jusqua", &self.valide_jusqua)
            .field("entrees", &self.entrees)
            .finish_non_exhaustive()
    }
}

impl Message for CachePins {
    const TAILLE_MAX: usize = TAILLE_REPONSE_MAX;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        let mut ids: Vec<&str> = self
            .entrees
            .iter()
            .map(|e| e.identifiant.as_str())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        controle(
            hex_valide(&self.poivre, 64)
                && self.entrees.len() <= ENTREES_MAX
                && ids.len() == self.entrees.len()
                && self.valide_jusqua > self.heure_serveur
                && self.valide_jusqua - self.heure_serveur <= VALIDITE_MAX_S
                && self.entrees.iter().all(|e| {
                    identifiant_valide(&e.identifiant)
                        && hex_valide(&e.sel, 2 * SEL_OCTETS)
                        && hex_valide(&e.empreinte, 64)
                }),
        )
    }
}

impl CachePins {
    pub fn entree(&self, identifiant: &str) -> Option<&EntreePin> {
        self.entrees.iter().find(|e| e.identifiant == identifiant)
    }

    /// Poivre décodé (déjà validé par le schéma).
    pub fn poivre(&self) -> Option<[u8; 32]> {
        hex::decode(&self.poivre).ok()?.try_into().ok()
    }
}

/// Décodage hexadécimal minimal (sans dépendance).
mod hex {
    pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
        if !s.len().is_multiple_of(2) {
            return Err(());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2).ok_or(())?, 16).map_err(|_| ()))
            .collect()
    }
}

/// Décode le sel et l'empreinte d'une entrée.
pub fn decoder_entree(e: &EntreePin) -> Option<([u8; SEL_OCTETS], [u8; 32])> {
    Some((
        hex::decode(&e.sel).ok()?.try_into().ok()?,
        hex::decode(&e.empreinte).ok()?.try_into().ok()?,
    ))
}

// ───────────────────────────── Événements ─────────────────────────────────────────────────────

/// Résultat d'une action d'administration faite sur une borne.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultatAction {
    Reussite,
    /// Action refusée ou en échec (détail dans le journal de la borne).
    Echec,
}

impl ResultatAction {
    pub fn texte(self) -> &'static str {
        match self {
            ResultatAction::Reussite => "reussite",
            ResultatAction::Echec => "echec",
        }
    }
}

/// `POST /administration/evenement` : une action faite sur la borne. `administrateur` :
/// identifiant du compte de la Console connecté par son PIN, `pin-partage` (ancien PIN de la
/// borne, avant la distribution des PIN nominatifs) ou `inconnu` (échec de connexion avec un
/// identifiant absent du cache : la saisie n'est jamais transmise).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvenementAdministration {
    pub version: u16,
    /// Identifiant unique (UUID) : un rejeu n'ajoute rien au journal.
    pub id: String,
    /// Heure de la borne.
    pub horodatage: u64,
    pub administrateur: String,
    pub action: String,
    pub resultat: ResultatAction,
}

impl Message for EvenementAdministration {
    const TAILLE_MAX: usize = 1024;
    fn version(&self) -> u16 {
        self.version
    }
    fn valider(&self) -> Result<(), CodeErreur> {
        controle(
            uuid_valide(&self.id)
                && identifiant_valide(&self.administrateur)
                && action_valide(&self.action),
        )
    }
}

/// Accusé de réception d'un événement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccuseEvenement {
    pub version: u16,
    pub heure_serveur: u64,
    pub deja_recu: bool,
}

impl Message for AccuseEvenement {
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
    use crate::{VERSION, decoder, encoder};

    fn cache(entrees: Vec<EntreePin>) -> CachePins {
        CachePins {
            version: VERSION,
            version_cache: 3,
            heure_serveur: 1000,
            valide_jusqua: 1000 + VALIDITE_CACHE_S,
            poivre: "ab".repeat(32),
            entrees,
        }
    }

    fn entree(id: &str) -> EntreePin {
        EntreePin {
            identifiant: id.into(),
            sel: "01".repeat(16),
            empreinte: "02".repeat(32),
        }
    }

    #[test]
    fn pin_six_chiffres() {
        assert!(pin_valide("024680"));
        assert!(!pin_valide("02468"));
        assert!(!pin_valide("0246801"));
        assert!(!pin_valide("02468a"));
        assert!(pin_acceptable("024680"));
        assert!(!pin_acceptable("123456"));
        assert!(!pin_acceptable("111111"));
        assert!(!pin_acceptable("987654"));
    }

    #[test]
    fn empreinte_poivree_et_salee() {
        let (p, s) = ([1u8; 32], [2u8; 16]);
        let e = empreinte_pin(&p, &s, "024680").unwrap();
        assert_eq!(e, empreinte_pin(&p, &s, "024680").unwrap());
        assert_ne!(
            e,
            empreinte_pin(&[3u8; 32], &s, "024680").unwrap(),
            "poivre"
        );
        assert_ne!(e, empreinte_pin(&p, &[4u8; 16], "024680").unwrap(), "sel");
        assert_ne!(e, empreinte_pin(&p, &s, "024681").unwrap());
        assert!(egales(&e, &e) && !egales(&e, &[0u8; 32]) && !egales(&e, &e[..31]));
    }

    #[test]
    fn cache_strict() {
        let c = cache(vec![entree("alice"), entree("bob")]);
        let o = encoder(&c).unwrap();
        assert_eq!(decoder::<CachePins>(&o).unwrap(), c);
        assert!(
            !format!("{c:?}").contains(&"ab".repeat(32)),
            "poivre masqué"
        );
        assert!(encoder(&cache(vec![entree("alice"), entree("alice")])).is_err());
        assert!(encoder(&cache(vec![entree("Alice")])).is_err());
        assert!(encoder(&cache((0..33).map(|i| entree(&format!("a{i}"))).collect())).is_err());
        let mut c2 = cache(vec![]);
        c2.valide_jusqua = c2.heure_serveur + VALIDITE_MAX_S + 1;
        assert!(encoder(&c2).is_err(), "validité trop longue");
        c2.valide_jusqua = c2.heure_serveur;
        assert!(encoder(&c2).is_err(), "déjà expiré");
        let mut c3 = cache(vec![entree("alice")]);
        c3.entrees[0].sel = "01".repeat(15);
        assert!(encoder(&c3).is_err());
        assert_eq!(
            decoder_entree(&entree("alice")).unwrap(),
            ([1u8; 16], [2u8; 32])
        );
        assert_eq!(cache(vec![]).poivre().unwrap(), [0xab; 32]);
    }

    #[test]
    fn evenement_strict() {
        let e = EvenementAdministration {
            version: VERSION,
            id: "0b8f6a2e-1c2d-4e5f-8a9b-0c1d2e3f4a5b".into(),
            horodatage: 1,
            administrateur: "alice".into(),
            action: "set_limits".into(),
            resultat: ResultatAction::Reussite,
        };
        assert_eq!(
            decoder::<EvenementAdministration>(&encoder(&e).unwrap()).unwrap(),
            e
        );
        for (a, act) in [("Alice", "x"), ("alice", "set-limits"), ("", "x")] {
            let mut f = e.clone();
            f.administrateur = a.into();
            f.action = act.into();
            assert!(encoder(&f).is_err(), "{a} {act}");
        }
        let mut f = e.clone();
        f.id = "x".into();
        assert!(encoder(&f).is_err());
        assert!(
            decoder::<EvenementAdministration>(
                br#"{"version":1,"id":"0b8f6a2e-1c2d-4e5f-8a9b-0c1d2e3f4a5b","horodatage":1,"administrateur":"a","action":"x","resultat":"reussite","pin":"1"}"#
            )
            .is_err(),
            "champ inconnu"
        );
    }
}
