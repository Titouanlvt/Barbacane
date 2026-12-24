//! PIN d'administration nominatifs des bornes en ligne (v2.6.0, `docs/suite/pin-administrateurs.md`).
//!
//! - **Liste publiée par la Console** : `<registre>/administrateurs/pins-bornes.json` (0600),
//!   réécrite atomiquement à chaque écriture de la base des comptes ; seuls y figurent les
//!   comptes **utilisables pour administrer une borne** (actifs, rôle administrateur ou
//!   opérateur, certificat lié) qui ont défini un PIN : identifiant, sel, empreinte Argon2id
//!   poivrée — jamais un PIN. `version_cache` croît à chaque changement de la liste.
//! - **Cache servi à une borne** ([`cache_pour`]) : entrées dont le certificat n'a pas expiré,
//!   [`ENTREES_MAX`] au plus, poivre des bornes (dérivé du poivre scellé dans le TPM), validité
//!   [`VALIDITE_CACHE_S`] depuis l'heure du serveur.
//! - **Événements** ([`recevoir_evenement`]) : action faite sur une borne au nom d'un
//!   administrateur, inscrite au journal d'audit (`administration_borne`) ; un rejeu (même
//!   identifiant) n'ajoute rien.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use barbacane_protocole::VERSION;
use barbacane_protocole::administration::{
    CachePins, ENTREES_MAX, EntreePin, EvenementAdministration, SEL_OCTETS, VALIDITE_CACHE_S,
    identifiant_valide,
};
use barbacane_protocole::hex_valide;
use serde::{Deserialize, Serialize};

use crate::outils::{FICHIER_LISIBLE, FICHIER_PARTAGE, ecrire_atomique_mode};
use crate::registre::Stockage;

/// Liste publiée par la Console, relative au registre.
pub const FICHIER: &str = "administrateurs/pins-bornes.json";
/// Identifiants d'événements déjà reçus (anti-rejeu), relatif au registre.
const RECUS: &str = "administration-bornes/recus.json";
/// Identifiants retenus au plus.
const RECUS_MAX: usize = 20_000;

/// Une entrée de la liste publiée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntreeExport {
    pub identifiant: String,
    pub sel: String,
    pub empreinte: String,
    pub defini_le: u64,
    /// Échéance du certificat du compte (entrée ignorée au-delà).
    pub certificat_expire_le: Option<u64>,
}

/// Liste publiée par la Console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPins {
    pub version: u32,
    pub version_cache: u64,
    pub entrees: Vec<EntreeExport>,
}

impl ExportPins {
    fn valider(&self) -> Result<()> {
        if self.version != 1 {
            bail!("pins-bornes.json : version non gérée");
        }
        for (i, e) in self.entrees.iter().enumerate() {
            if !identifiant_valide(&e.identifiant)
                || !hex_valide(&e.sel, 2 * SEL_OCTETS)
                || !hex_valide(&e.empreinte, 64)
                || self.entrees[..i]
                    .iter()
                    .any(|d| d.identifiant == e.identifiant)
            {
                bail!("pins-bornes.json : entrée invalide");
            }
        }
        Ok(())
    }
}

fn chemin(registre: &Path) -> PathBuf {
    registre.join(FICHIER)
}

/// Liste publiée (`None` : jamais publiée, serveur antérieur à la 2.6.0 ou aucune écriture des
/// comptes depuis la mise à jour).
pub fn lire_export(registre: &Path) -> Result<Option<ExportPins>> {
    match std::fs::read(chemin(registre)) {
        Ok(o) => {
            let e: ExportPins = serde_json::from_slice(&o).context("pins-bornes.json illisible")?;
            e.valider()?;
            Ok(Some(e))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("lecture de pins-bornes.json"),
    }
}

/// Publie la liste (écriture atomique, 0640 : la Liaison bornes la lit). Appelée par la Console sous le verrou des comptes.
pub fn ecrire_export(registre: &Path, e: &ExportPins) -> Result<()> {
    e.valider()?;
    ecrire_atomique_mode(
        &chemin(registre),
        &serde_json::to_vec_pretty(e)?,
        FICHIER_LISIBLE,
    )
}

/// Cache servi à une borne à l'heure `t` : entrées dont le certificat est valide, les
/// [`ENTREES_MAX`] PIN définis le plus récemment.
pub fn cache_pour(export: Option<&ExportPins>, poivre: &[u8; 32], t: u64) -> CachePins {
    let mut entrees: Vec<&EntreeExport> = export
        .map(|e| e.entrees.iter().collect())
        .unwrap_or_default();
    entrees.retain(|e| e.certificat_expire_le.is_none_or(|f| f > t));
    entrees.sort_by_key(|e| std::cmp::Reverse(e.defini_le));
    entrees.truncate(ENTREES_MAX);
    entrees.sort_by(|a, b| a.identifiant.cmp(&b.identifiant));
    CachePins {
        version: VERSION,
        version_cache: export.map(|e| e.version_cache).unwrap_or(0),
        heure_serveur: t,
        valide_jusqua: t + VALIDITE_CACHE_S,
        poivre: hex::encode(poivre),
        entrees: entrees
            .into_iter()
            .map(|e| EntreePin {
                identifiant: e.identifiant.clone(),
                sel: e.sel.clone(),
                empreinte: e.empreinte.clone(),
            })
            .collect(),
    }
}

/// Inscrit au journal d'audit une action faite sur la borne `borne`. Renvoie vrai si
/// l'événement avait déjà été reçu (rejeu : rien n'est ajouté).
pub fn recevoir_evenement(
    stockage: &Stockage,
    borne: &str,
    ev: &EvenementAdministration,
    acteur: &str,
) -> Result<bool> {
    let dossier = stockage.dossier().join("administration-bornes");
    std::fs::create_dir_all(&dossier)?;
    let verrou: File = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(FICHIER_PARTAGE)
        .open(dossier.join("verrou"))
        .context("verrou des événements des bornes")?;
    verrou.lock().context("verrou des événements des bornes")?;
    let fichier = stockage.dossier().join(RECUS);
    let mut recus: Vec<String> = match std::fs::read(&fichier) {
        Ok(o) => serde_json::from_slice(&o).context("recus.json illisible")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).context("recus.json"),
    };
    let cle = format!("{borne}/{}", ev.id);
    if recus.contains(&cle) {
        return Ok(true);
    }
    stockage.auditer(
        acteur,
        Evenement::AdministrationBorne {
            borne: borne.into(),
            administrateur: ev.administrateur.clone(),
            action: ev.action.clone(),
            resultat: ev.resultat.texte().into(),
            le_borne: ev.horodatage,
        },
    )?;
    recus.push(cle);
    if recus.len() > RECUS_MAX {
        recus.drain(..recus.len() - RECUS_MAX);
    }
    ecrire_atomique_mode(&fichier, &serde_json::to_vec(&recus)?, FICHIER_PARTAGE)?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entree(id: &str, defini_le: u64, expire: Option<u64>) -> EntreeExport {
        EntreeExport {
            identifiant: id.into(),
            sel: "01".repeat(16),
            empreinte: "02".repeat(32),
            defini_le,
            certificat_expire_le: expire,
        }
    }

    #[test]
    fn cache_borne_et_filtre() {
        let d = tempfile::tempdir().unwrap();
        assert!(lire_export(d.path()).unwrap().is_none());
        let c = cache_pour(None, &[5u8; 32], 100);
        assert_eq!((c.version_cache, c.entrees.len()), (0, 0));
        let mut e = ExportPins {
            version: 1,
            version_cache: 4,
            entrees: (0..40)
                .map(|i| entree(&format!("a{i:02}"), i, None))
                .collect(),
        };
        e.entrees.push(entree("expire", 1000, Some(50)));
        std::fs::create_dir_all(d.path().join("administrateurs")).unwrap();
        ecrire_export(d.path(), &e).unwrap();
        let lu = lire_export(d.path()).unwrap().unwrap();
        assert_eq!(lu, e);
        let c = cache_pour(Some(&lu), &[5u8; 32], 100);
        assert_eq!(c.entrees.len(), ENTREES_MAX);
        assert!(c.entree("expire").is_none(), "certificat expiré");
        assert!(
            c.entree("a39").is_some() && c.entree("a00").is_none(),
            "les plus récents"
        );
        assert_eq!(c.version_cache, 4);
        assert_eq!(c.valide_jusqua, 100 + VALIDITE_CACHE_S);
        barbacane_protocole::encoder(&c).unwrap();
        // Liste altérée : refusée.
        e.entrees.push(entree("a00", 1, None));
        assert!(ecrire_export(d.path(), &e).is_err());
        std::fs::write(
            d.path().join(FICHIER),
            br#"{"version":1,"version_cache":1,"entrees":[{"identifiant":"Alice","sel":"","empreinte":"","defini_le":1,"certificat_expire_le":null}]}"#,
        )
        .unwrap();
        assert!(lire_export(d.path()).is_err());
    }
}
