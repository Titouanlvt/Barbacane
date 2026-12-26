//! Clés de secours du disque des bornes en ligne (v2.5.0, `docs/suite/chiffrement-bornes.md`).
//!
//! Dossier `<registre>/secours/` (0700) : `<uuid de borne>.json`, dernier dépôt de chaque borne
//! (état du disque et clé de secours **chiffrée pour la clé d'échange du TPM du serveur** :
//! la passerelle ne peut pas l'ouvrir ; seule la socket « console » du service des clés le
//! peut, après double validation dans la Console). Un nouveau dépôt remplace le précédent (la
//! borne efface ses anciennes clés de secours en créant la nouvelle). Chaque dépôt est audité
//! (`secours-deposee:<borne>` ou `disque-non-chiffre:<borne>`).

use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use barbacane_protocole::passage::uuid_valide;
use barbacane_protocole::secours::DepotSecours;
use serde::{Deserialize, Serialize};

use crate::outils::{DOSSIER_PARTAGE, FICHIER_PARTAGE, ecrire_atomique_mode};
use crate::registre::Stockage;

/// Dernier dépôt d'une borne.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FicheSecours {
    pub version: u16,
    pub borne: String,
    pub recu_le: u64,
    pub depot: DepotSecours,
}

pub struct Secours {
    dossier: PathBuf,
    stockage: Stockage,
}

impl Secours {
    pub fn ouvrir(stockage: &Stockage) -> Result<Secours> {
        let dossier = stockage.dossier().join("secours");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(DOSSIER_PARTAGE)
            .create(&dossier)
            .with_context(|| format!("dossier {}", dossier.display()))?;
        Ok(Secours {
            dossier,
            stockage: stockage.clone(),
        })
    }

    fn chemin(&self, borne: &str) -> Result<PathBuf> {
        if !uuid_valide(borne) {
            bail!("identifiant de borne invalide");
        }
        Ok(self.dossier.join(format!("{borne}.json")))
    }

    /// Dépôt d'une borne authentifiée (mTLS, registre). Un dépôt identique à l'enregistré est
    /// accusé sans être réécrit ni réaudité (rejeu après coupure).
    pub fn recevoir(&self, borne: &str, d: &DepotSecours, acteur: &str, t: u64) -> Result<()> {
        let chemin = self.chemin(borne)?;
        if self.fiche(borne)?.is_some_and(|f| f.depot == *d) {
            return Ok(());
        }
        let action = if d.disque_chiffre {
            "secours-deposee"
        } else {
            "disque-non-chiffre"
        };
        self.stockage.auditer(
            acteur,
            Evenement::Administration {
                action: format!("{action}:{borne}"),
            },
        )?;
        let f = FicheSecours {
            version: 1,
            borne: borne.into(),
            recu_le: t,
            depot: d.clone(),
        };
        ecrire_atomique_mode(&chemin, &serde_json::to_vec_pretty(&f)?, FICHIER_PARTAGE)?;
        self.stockage.journaliser(
            t,
            action,
            serde_json::json!({"borne": borne, "luks": d.luks_uuid}),
        );
        Ok(())
    }

    /// Borne réinstallée : la clé gardée n'ouvre pas le nouveau disque, ne plus la proposer.
    pub fn oublier(&self, borne: &str) -> Result<()> {
        match std::fs::remove_file(self.chemin(borne)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).context("fiche de secours de l'ancien disque")
            }
            _ => Ok(()),
        }
    }

    pub fn fiche(&self, borne: &str) -> Result<Option<FicheSecours>> {
        match std::fs::read(self.chemin(borne)?) {
            Ok(o) => {
                let f: FicheSecours = serde_json::from_slice(&o).context("fiche de secours")?;
                if f.borne != borne {
                    bail!("fiche de secours incohérente ({borne})");
                }
                Ok(Some(f))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("lecture de la fiche de secours"),
        }
    }

    /// Toutes les fiches (bornes ayant déposé), par borne.
    pub fn fiches(&self) -> Result<Vec<FicheSecours>> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(&self.dossier)? {
            let n = e?.file_name();
            let n = n.to_string_lossy();
            if let Some(b) = n.strip_suffix(".json")
                && uuid_valide(b)
                && let Some(f) = self.fiche(b)?
            {
                v.push(f);
            }
        }
        v.sort_by(|a, b| a.borne.cmp(&b.borne));
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use barbacane_protocole::VERSION;

    #[test]
    fn depot_remplace_et_idempotent() {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(d.path()).unwrap();
        let sec = Secours::ouvrir(&s).unwrap();
        let b = "0b6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11";
        let n = DepotSecours {
            version: VERSION,
            disque_chiffre: false,
            luks_uuid: None,
            cle: None,
            cree_le: 0,
        };
        sec.recevoir(b, &n, "passerelle", 10).unwrap();
        sec.recevoir(b, &n, "passerelle", 11).unwrap();
        let f = sec.fiche(b).unwrap().unwrap();
        assert_eq!(f.recu_le, 10, "rejeu : fiche inchangée");
        assert_eq!(sec.fiches().unwrap().len(), 1);
        assert!(sec.recevoir("../x", &n, "passerelle", 12).is_err());
        assert!(sec.fiche("../x").is_err());
        let audit = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap_or_default();
        assert_eq!(audit.matches("disque-non-chiffre").count(), 1, "{audit}");
    }
}
