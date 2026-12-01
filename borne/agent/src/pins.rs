//! PIN d'administration nominatifs (v2.6.0, `docs/suite/pin-administrateurs.md`), côté agent.
//!
//! - **Cache** : téléchargé après chaque battement accepté (`POST /administration/pins`),
//!   validé par le schéma strict, gardé dans `<etat>/pins-administrateurs.json` (0600 ; lu par
//!   admind, root) s'il n'est pas plus ancien que l'enregistré (anti-rejeu) ; réécrit quand sa
//!   version ou son contenu change, ou une fois par jour pour prolonger sa validité. Serveur
//!   injoignable : le dernier cache reste valable jusqu'à son échéance (7 jours), puis admind
//!   refuse toute connexion nominative.
//! - **Événements** : déposés par admind dans la file `admin-*.json` du dossier d'état,
//!   revalidés puis envoyés (`POST /administration/evenement`), retirés après l'accusé `200`.

use std::path::Path;

use anyhow::{Result, bail};
use barbacane_protocole::administration::{CachePins, DemandePins, VALIDITE_CACHE_S};
use barbacane_protocole::{VERSION, decoder, encoder};

use crate::coffre::ecrire_atomique;

/// Cache des PIN, dans le dossier d'état.
pub const FICHIER: &str = "pins-administrateurs.json";
/// Capacité de la file des événements d'administration.
pub const EVENEMENTS_MAX: usize = 1000;
/// Événements envoyés au plus par cycle.
pub const EVENEMENTS_PAR_CYCLE: usize = 200;

/// Dernier cache enregistré (None : jamais reçu ou illisible).
pub fn enregistre(etat: &Path) -> Option<CachePins> {
    decoder::<CachePins>(&std::fs::read(etat.join(FICHIER)).ok()?).ok()
}

/// Garde le cache reçu à l'heure `t` (heure de la borne) s'il n'est pas plus ancien que
/// l'enregistré. Renvoie vrai s'il a été écrit.
pub fn enregistrer(etat: &Path, c: &CachePins, t: u64) -> Result<bool> {
    if let Some(a) = enregistre(etat) {
        if c.version_cache < a.version_cache {
            bail!(
                "cache des PIN du serveur plus ancien ({} < {}) : ignoré",
                c.version_cache,
                a.version_cache
            );
        }
        // Même liste : réécrite seulement pour prolonger la validité (une fois par jour).
        let meme =
            c.version_cache == a.version_cache && c.entrees == a.entrees && c.poivre == a.poivre;
        if meme && a.valide_jusqua > t + VALIDITE_CACHE_S - 86400 {
            return Ok(false);
        }
    }
    let o = encoder(c).map_err(|e| anyhow::anyhow!("cache des PIN : {e}"))?;
    ecrire_atomique(&etat.join(FICHIER), &o, 0o600)?;
    Ok(true)
}

/// Corps de la demande du cache.
pub fn demande() -> Result<Vec<u8>> {
    encoder(&DemandePins { version: VERSION }).map_err(|c| anyhow::anyhow!("pins : {c}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use barbacane_protocole::administration::EntreePin;
    use std::os::unix::fs::PermissionsExt;

    fn cache(v: u64, t: u64, ids: &[&str]) -> CachePins {
        CachePins {
            version: VERSION,
            version_cache: v,
            heure_serveur: t,
            valide_jusqua: t + VALIDITE_CACHE_S,
            poivre: "ab".repeat(32),
            entrees: ids
                .iter()
                .map(|i| EntreePin {
                    identifiant: (*i).into(),
                    sel: "01".repeat(16),
                    empreinte: "02".repeat(32),
                })
                .collect(),
        }
    }

    #[test]
    fn jamais_plus_ancien_et_prolonge_chaque_jour() {
        let d = tempfile::tempdir().unwrap();
        assert!(enregistre(d.path()).is_none());
        assert!(enregistrer(d.path(), &cache(3, 1000, &["alice"]), 1000).unwrap());
        let m = std::fs::metadata(d.path().join(FICHIER)).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
        assert!(!enregistrer(d.path(), &cache(3, 1060, &["alice"]), 1060).unwrap());
        assert!(enregistrer(d.path(), &cache(3, 90_000, &["alice"]), 90_000).unwrap());
        assert!(enregistrer(d.path(), &cache(2, 90_100, &[]), 90_100).is_err());
        assert!(enregistrer(d.path(), &cache(4, 90_200, &[]), 90_200).unwrap());
        assert!(enregistre(d.path()).unwrap().entrees.is_empty());
    }
}
