//! Mise à jour du SERVEUR demandée depuis la Console (v2.10.0, `docs/suite/maj-serveur.md` §9).
//!
//! La Console ne met rien à jour : elle dépose un paquet, puis une demande validée par deux
//! administrateurs, dans `<registre>/serveur/`. root recopie le paquet hors de portée de la
//! Console, en vérifie la signature, et n'applique que cette copie :
//! - `depot/paquet.bms` et `depot/paquet.bms.minisig`, puis `maj-depot` (signal) ;
//! - `maj-demande` : SHA-256 du paquet que les deux administrateurs ont vu.

use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use serde::{Deserialize, Serialize};

use crate::outils::ecrire_atomique;
use crate::registre::Stockage;

/// Taille maximale d'un paquet déposé par la Console (au-delà : clé USB, à la console locale).
pub const TAILLE_MAX: u64 = 4 << 30;
pub const SIGNATURE_MAX: u64 = 1024;

/// Paquet dont root a vérifié la signature.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paquet {
    pub sha256: String,
    pub logiciel: String,
    pub version: u64,
    pub date: String,
    pub octets: u64,
}

/// Résultat de la dernière mise à jour lancée par la Console.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resultat {
    pub le: u64,
    pub logiciel: String,
    pub reussie: bool,
    pub detail: String,
    /// Le serveur doit redémarrer pour terminer.
    #[serde(default)]
    pub redemarrer: bool,
}

/// Écrit par root, lu par la Console.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EtatMaj {
    pub paquet: Option<Paquet>,
    /// Dernier dépôt refusé.
    pub refus: Option<String>,
    pub en_cours: bool,
    pub resultat: Option<Resultat>,
}

fn dossier(s: &Stockage) -> Result<PathBuf> {
    let d = s.dossier().join("serveur/depot");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&d)
        .with_context(|| format!("dossier {}", d.display()))?;
    Ok(d)
}

/// Fichier temporaire d'un dépôt en cours (remplacé s'il en reste un).
pub fn temporaire(s: &Stockage) -> Result<PathBuf> {
    Ok(dossier(s)?.join("en-cours"))
}

fn sha256_valide(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Met en place un paquet reçu en entier et prévient root, qui en vérifie la signature.
pub fn deposer(s: &Stockage, signature: &[u8], acteur: &str, t: u64) -> Result<()> {
    if signature.is_empty() || signature.len() as u64 > SIGNATURE_MAX {
        bail!("signature .minisig attendue");
    }
    let d = dossier(s)?;
    s.auditer(
        acteur,
        Evenement::Administration {
            action: "maj-serveur-deposee".into(),
        },
    )?;
    ecrire_atomique(&d.join("paquet.bms.minisig"), signature)?;
    std::fs::rename(temporaire(s)?, d.join("paquet.bms")).context("paquet déposé")?;
    ecrire_atomique(
        &s.dossier().join("serveur/maj-depot"),
        format!("{t}\n").as_bytes(),
    )
}

/// Demande validée par deux administrateurs : root applique CE paquet, et aucun autre.
pub fn demander(s: &Stockage, sha256: &str, acteur: &str) -> Result<()> {
    let etat = crate::sauvegarde::lire_etat(s)?.unwrap_or_default().maj;
    if etat.en_cours {
        bail!("une mise à jour du serveur est déjà en cours");
    }
    if !sha256_valide(sha256) || etat.paquet.is_none_or(|p| p.sha256 != sha256) {
        bail!("ce paquet n'est plus celui qui attend sur le serveur");
    }
    s.auditer(
        acteur,
        Evenement::Administration {
            action: format!("maj-serveur-demandee:{}", &sha256[..16]),
        },
    )?;
    ecrire_atomique(
        &s.dossier().join("serveur/maj-demande"),
        format!("{sha256}\n").as_bytes(),
    )
}

/// (root, par `barbacane-registre`) SHA-256 demandé, consommé : une demande ne sert qu'une fois.
pub fn prendre_demande(s: &Stockage) -> Result<Option<String>> {
    let f = s.dossier().join("serveur/maj-demande");
    let o = match std::fs::File::open(&f) {
        Ok(f) => {
            let mut t = String::new();
            f.take(80).read_to_string(&mut t)?;
            t
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("maj-demande"),
    };
    std::fs::remove_file(&f)?;
    Ok(Some(o.trim().to_owned()).filter(|h| sha256_valide(h)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sauvegarde::{EtatServeur, ecrire_etat};

    #[test]
    fn seul_le_paquet_verifie_est_demande() {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(d.path()).unwrap();
        std::fs::write(temporaire(&s).unwrap(), "x").unwrap();
        assert!(deposer(&s, b"", "web:a", 1).is_err());
        deposer(&s, b"sig", "web:a", 1).unwrap();
        assert!(d.path().join("serveur/depot/paquet.bms").exists());

        let h = "ab".repeat(32);
        assert!(demander(&s, &h, "web:a").is_err(), "aucun paquet vérifié");
        let mut e = EtatServeur::default();
        e.maj.paquet = Some(Paquet {
            sha256: h.clone(),
            ..Paquet::default()
        });
        ecrire_etat(&s, &serde_json::to_vec(&e).unwrap()).unwrap();
        assert!(demander(&s, &"cd".repeat(32), "web:a").is_err());
        demander(&s, &h, "web:a").unwrap();
        assert_eq!(prendre_demande(&s).unwrap(), Some(h.clone()));
        assert_eq!(prendre_demande(&s).unwrap(), None, "une seule fois");
        e.maj.en_cours = true;
        ecrire_etat(&s, &serde_json::to_vec(&e).unwrap()).unwrap();
        assert!(demander(&s, &h, "web:a").is_err(), "déjà en cours");
    }
}
