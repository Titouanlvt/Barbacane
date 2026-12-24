//! Modules du serveur (v2.11.0, `docs/suite/modules.md`) : ajouter ou retirer ce qui n'est pas
//! indispensable, à l'installation ou plus tard. Le socle (Liaison bornes, parc, utilisateurs,
//! journal, sauvegardes, mises à jour, Console) ne se retire pas.
//!
//! Une marque `modules-retires/<nom>` dans le registre : absente, le module est là. Un serveur
//! d'avant la 2.11.0 garde donc tout. Écrit par la Console seule, lu par la Liaison bornes et par
//! systemd (`ConditionPathExists=!…`). Retirer un module n'efface aucune donnée : il est refusé tant
//! qu'il sert.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;

use crate::outils::{FICHIER_LISIBLE, ecrire_atomique_mode};
use crate::quarantaine::Quarantaine;
use crate::registre::Stockage;

pub const DOSSIER: &str = "modules-retires";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Module {
    Quarantaine,
    Syslog,
    IsoBornes,
}

pub const TOUS: [Module; 3] = [Module::Quarantaine, Module::Syslog, Module::IsoBornes];

impl Module {
    pub fn nom(self) -> &'static str {
        match self {
            Module::Quarantaine => "quarantaine",
            Module::Syslog => "syslog",
            Module::IsoBornes => "iso-bornes",
        }
    }

    pub fn analyser(nom: &str) -> Option<Module> {
        TOUS.into_iter().find(|m| m.nom() == nom)
    }

    pub fn libelle(self) -> &'static str {
        match self {
            Module::Quarantaine => "Quarantaine",
            Module::Syslog => "Export Syslog",
            Module::IsoBornes => "ISO des bornes",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Module::Quarantaine => {
                "Garde chiffrés sur le serveur les fichiers bloqués par les bornes."
            }
            Module::Syslog => "Envoie le journal vers le collecteur du réseau local.",
            Module::IsoBornes => {
                "Prépare dans la Console l'ISO d'installation d'une borne, avec son jeton."
            }
        }
    }

    /// Rubrique de la Console propre à ce module.
    pub fn route(self) -> Option<&'static str> {
        match self {
            Module::Quarantaine => Some("/quarantaine"),
            Module::Syslog => None,
            Module::IsoBornes => Some("/iso-bornes"),
        }
    }
}

fn marque(s: &Stockage, m: Module) -> PathBuf {
    s.dossier().join(DOSSIER).join(m.nom())
}

/// Seule l'absence constatée de la marque vaut présence : une erreur de lecture laisse le module fermé.
pub fn actif(s: &Stockage, m: Module) -> bool {
    matches!(std::fs::symlink_metadata(marque(s, m)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

pub fn retires(s: &Stockage) -> Vec<Module> {
    TOUS.into_iter().filter(|m| !actif(s, *m)).collect()
}

/// Refus d'une action d'un module retiré.
pub fn exiger(s: &Stockage, m: Module) -> Result<()> {
    if !actif(s, m) {
        bail!(
            "le module « {} » est retiré de ce serveur : il s'ajoute sur la page Serveur",
            m.libelle()
        );
    }
    Ok(())
}

/// Ce qui empêche de retirer `m` ; rien n'est coupé ni effacé à la place de l'administrateur.
fn controler_retrait(s: &Stockage, m: Module, t: u64) -> Result<()> {
    match m {
        Module::Quarantaine => {
            let q = Quarantaine::ouvrir(s)?;
            if q.statut(t)?.active {
                bail!("la quarantaine est active : désactivez-la d'abord (page Quarantaine)");
            }
            let n = q.elements(t)?.len();
            if n > 0 {
                bail!("la quarantaine garde encore {n} fichier(s) : attendez leur purge");
            }
        }
        Module::Syslog => {
            if crate::syslog::lire_actif(s)?.is_some_and(|a| a.config.is_some()) {
                bail!("l'export Syslog est en service : arrêtez-le d'abord (page Journal)");
            }
        }
        Module::IsoBornes => {}
    }
    Ok(())
}

/// Vérifie qu'un changement est possible, sans rien écrire (à la demande, puis à l'application).
pub fn controler(s: &Stockage, m: Module, voulu: bool, t: u64) -> Result<()> {
    if actif(s, m) == voulu {
        bail!(
            "le module « {} » est déjà {}",
            m.libelle(),
            if voulu { "en place" } else { "retiré" }
        );
    }
    if !voulu {
        controler_retrait(s, m, t)?;
    }
    Ok(())
}

/// Ajoute (`voulu`) ou retire un module ; audit d'abord.
pub fn regler(s: &Stockage, m: Module, voulu: bool, acteur: &str, t: u64) -> Result<()> {
    // Aucune activation de la quarantaine entre le contrôle et le retrait.
    let _v = match m {
        Module::Quarantaine => Some(Quarantaine::ouvrir(s)?.verrouiller()?),
        _ => None,
    };
    controler(s, m, voulu, t)?;
    s.auditer(
        acteur,
        Evenement::Administration {
            action: format!(
                "module-{}:{}",
                if voulu { "ajoute" } else { "retire" },
                m.nom()
            ),
        },
    )?;
    let f = marque(s, m);
    if voulu {
        return std::fs::remove_file(&f).with_context(|| f.display().to_string());
    }
    let d = s.dossier().join(DOSSIER);
    std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o750)
        .create(&d)
        .with_context(|| d.display().to_string())?;
    ecrire_atomique_mode(&f, b"", FICHIER_LISIBLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;

    #[test]
    fn quarantaine_retiree_seulement_quand_elle_ne_sert_plus() {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(d.path()).unwrap();
        let m = Module::Quarantaine;
        assert!(retires(&s).is_empty(), "tout est présent par défaut");
        let q = Quarantaine::ouvrir(&s).unwrap();
        let id = q.demander_activation("a", T).unwrap();
        q.valider(&id, "b", false, T).unwrap();
        assert!(regler(&s, m, false, "a", T).is_err(), "active");
        q.desactiver("a").unwrap();
        // Demande en attente au moment du retrait : elle ne peut plus l'activer.
        let id = q.demander_activation("a", T).unwrap();
        regler(&s, m, false, "a", T).unwrap();
        assert_eq!(retires(&s), [m]);
        assert!(q.demander_activation("a", T).is_err());
        assert!(q.valider(&id, "b", false, T).is_err());
        assert!(!q.active());
        assert!(regler(&s, m, false, "a", T).is_err(), "déjà retirée");
        regler(&s, m, true, "a", T).unwrap();
        assert!(actif(&s, m) && q.demander_activation("a", T).is_ok());
        let audit = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap();
        assert!(
            audit.contains("module-retire:quarantaine")
                && audit.contains("module-ajoute:quarantaine")
        );
    }

    #[test]
    fn syslog_retire_ne_se_configure_plus() {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(d.path()).unwrap();
        let c = crate::syslog::ConfigSyslog {
            mode: crate::syslog::Mode::UdpClair,
            adresse: "10.0.0.5".parse().unwrap(),
            port: 514,
            nom: None,
            ac: None,
            certificat_client: None,
        };
        crate::syslog::appliquer(&s, Some(c.clone()), T, "a", "a").unwrap();
        assert!(
            regler(&s, Module::Syslog, false, "a", T).is_err(),
            "en service"
        );
        crate::syslog::appliquer(&s, None, T, "a", "a").unwrap();
        regler(&s, Module::Syslog, false, "a", T).unwrap();
        assert!(crate::syslog::appliquer(&s, Some(c), T, "a", "a").is_err());
        assert!(
            crate::syslog::appliquer(&s, None, T, "a", "a").is_ok(),
            "l'arrêt reste possible"
        );
    }
}
