//! Durée de conservation des rapports de passage, du journal d'audit et des sauvegardes
//! (v2.3.0, décision de l'utilisateur du 22/11/2026, `docs/suite/journal-conservation.md`).
//!
//! Réglée par un administrateur dans la Console, changement par double validation ; fichier
//! `<registre>/conservation.json` (écrit par la Console, lu par la tâche planifiée
//! `barbacane-conservation` et par `barbacane-sauvegarde`).
//!
//! - **Défaut 365 jours** (CNIL, recommandation journalisation, 6 mois à 1 an) ;
//! - **minimum 180 jours** (6 mois : bas de la fourchette de la CNIL ; en deçà, un incident
//!   découvert tardivement ne pourrait plus être instruit) ;
//! - **minimum 365 jours au profil « dr »** (v2.10.0, II 901 EXP-CONS-JOUR : douze mois glissants) ;
//! - **plafond 730 jours** (2 ans : au-delà d'1 an, la CNIL demande une justification que
//!   l'organisme consigne dans son AIPD ; au-delà de 2 ans, aucune finalité de sécurité
//!   courante ne le justifie pour ces données). Choix de Claude, à valider (`decisions.md`).
//! - **Préavis de 7 jours** pour toute RÉDUCTION (et pour la valeur posée à la migration
//!   depuis la 2.2.0) : la purge ne commence qu'à la date d'effet, affichée dans la Console ;
//!   une augmentation prend effet aussitôt. Ainsi aucune purge massive n'est jamais
//!   immédiate, et un changement malveillant (même validé par deux administrateurs) laisse le
//!   temps de le voir, au journal comme dans le collecteur Syslog.

use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const JOURS_DEFAUT: u32 = 365;
pub const JOURS_MIN: u32 = 180;
/// Minimum d'un serveur au profil « dr » (Diffusion Restreinte, v2.10.0).
pub const JOURS_MIN_DR: u32 = 365;
pub const JOURS_MAX: u32 = 730;
/// Seuil au-delà duquel la Console rappelle la justification à consigner (CNIL).
pub const JOURS_SANS_JUSTIFICATION: u32 = 365;
pub const PREAVIS_S: u64 = 7 * 86400;
/// Nom du fichier dans le dossier du registre.
pub const FICHIER: &str = "conservation.json";

/// Nom du fichier du profil dans le dossier du registre (absent : standard).
pub const FICHIER_PROFIL: &str = "profil";

/// Niveau du système d'information servi (v2.10.0) : préréglage choisi, et durée minimale des
/// journaux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profil {
    Standard,
    /// NIS 2 et ISO/IEC 27001.
    Nis2,
    /// Diffusion Restreinte (II 901).
    Dr,
}

pub const PROFILS: [Profil; 3] = [Profil::Standard, Profil::Nis2, Profil::Dr];

impl Profil {
    pub fn analyser(s: &str) -> Option<Profil> {
        match s {
            "standard" => Some(Profil::Standard),
            "nis2" => Some(Profil::Nis2),
            "dr" => Some(Profil::Dr),
            _ => None,
        }
    }

    pub fn nom(self) -> &'static str {
        match self {
            Profil::Standard => "standard",
            Profil::Nis2 => "nis2",
            Profil::Dr => "dr",
        }
    }

    pub fn libelle(self) -> &'static str {
        match self {
            Profil::Standard => "Standard",
            Profil::Nis2 => "NIS 2 et ISO 27001",
            Profil::Dr => "Diffusion Restreinte (II 901)",
        }
    }

    pub fn jours_min(self) -> u32 {
        match self {
            Profil::Standard | Profil::Nis2 => JOURS_MIN,
            Profil::Dr => JOURS_MIN_DR,
        }
    }

    /// Profil du serveur ; un contenu inattendu compte pour le plus strict.
    pub fn lire(dossier_registre: &Path) -> Result<Profil> {
        let chemin = dossier_registre.join(FICHIER_PROFIL);
        match std::fs::read(&chemin) {
            Ok(o) => Ok(std::str::from_utf8(&o)
                .ok()
                .and_then(|s| Profil::analyser(s.trim()))
                .unwrap_or(Profil::Dr)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Profil::Standard),
            Err(e) => Err(e).with_context(|| format!("{}", chemin.display())),
        }
    }
}

/// Réglage en vigueur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reglage {
    pub version: u16,
    /// Durée choisie (jours).
    pub jours: u32,
    /// Durée appliquée jusqu'à `effective_le` (réduction en préavis) ; `None` : aucune purge
    /// avant `effective_le` (migration depuis la 2.2.0).
    pub precedent: Option<u32>,
    pub effective_le: u64,
    pub regle_le: u64,
    /// `migration-2.2.0`, `installation` ou `web:<compte demandeur>+<compte validateur>`.
    pub par: String,
}

impl Reglage {
    /// Valeur posée au premier démarrage d'un serveur sans réglage (installation neuve ou
    /// migration) : 365 jours, purge après le préavis seulement.
    pub fn initial(t: u64, par: &str) -> Reglage {
        Reglage {
            version: 1,
            jours: JOURS_DEFAUT,
            precedent: None,
            effective_le: t + PREAVIS_S,
            regle_le: t,
            par: par.into(),
        }
    }

    /// Durée appliquée à l'instant `t` (`None` : pas de purge).
    pub fn effectifs(&self, t: u64) -> Option<u32> {
        if t >= self.effective_le {
            Some(self.jours)
        } else {
            self.precedent
        }
    }

    /// Limite de purge à l'instant `t` : tout ce qui est antérieur est purgé.
    pub fn limite(&self, t: u64) -> Option<u64> {
        self.effectifs(t)
            .map(|j| t.saturating_sub(u64::from(j) * 86400))
    }

    /// Nouveau réglage : bornes contrôlées ; réduction avec préavis, augmentation immédiate.
    pub fn changer(&self, jours: u32, profil: Profil, t: u64, par: &str) -> Result<Reglage> {
        let min = profil.jours_min();
        if !(min..=JOURS_MAX).contains(&jours) {
            bail!(
                "durée de conservation : de {min} à {JOURS_MAX} jours (profil {})",
                profil.nom()
            );
        }
        if jours == self.jours {
            bail!("durée de conservation inchangée ({jours} jours)");
        }
        let (precedent, effective_le) = match self.effectifs(t) {
            // Encore aucune purge (préavis de migration) : jamais avant un nouveau préavis.
            None => (None, self.effective_le.max(t + PREAVIS_S)),
            Some(a) if jours < a => (Some(a), t + PREAVIS_S),
            Some(_) => (None, t),
        };
        Ok(Reglage {
            version: 1,
            jours,
            precedent,
            effective_le,
            regle_le: t,
            par: par.into(),
        })
    }

    pub fn valider(&self) -> Result<()> {
        if self.version != 1
            || !(JOURS_MIN..=JOURS_MAX).contains(&self.jours)
            || self
                .precedent
                .is_some_and(|p| !(JOURS_MIN..=JOURS_MAX).contains(&p))
            || !crate::ident_valide(&self.par)
        {
            bail!("réglage de conservation hors bornes");
        }
        Ok(())
    }

    /// Le même réglage, jamais sous `min` jours : le minimum du profil s'applique à toute purge,
    /// quel que soit le contenu du fichier.
    fn releve(mut self, min: u32) -> Reglage {
        self.jours = self.jours.max(min);
        self.precedent = self.precedent.map(|p| p.max(min));
        self
    }

    /// Lit le réglage (`None` s'il n'existe pas encore) ; contenu hors bornes refusé.
    pub fn lire(dossier_registre: &Path) -> Result<Option<Reglage>> {
        let chemin = dossier_registre.join(FICHIER);
        let o = match std::fs::read(&chemin) {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("{}", chemin.display())),
        };
        if o.len() > 4096 {
            bail!("{} : trop long", chemin.display());
        }
        let r: Reglage = serde_json::from_slice(&o)
            .with_context(|| format!("{} illisible", chemin.display()))?;
        r.valider()?;
        Ok(Some(r.releve(Profil::lire(dossier_registre)?.jours_min())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profil_dr_jamais_sous_un_an() {
        let d = tempfile::tempdir().unwrap();
        let t = 1_000_000_000;
        let mut r = Reglage::initial(t, "x");
        r.jours = 200;
        r.precedent = Some(180);
        std::fs::write(d.path().join(FICHIER), serde_json::to_vec(&r).unwrap()).unwrap();
        assert_eq!(Reglage::lire(d.path()).unwrap().unwrap().jours, 200);
        for contenu in ["dr\n", "autre", ""] {
            std::fs::write(d.path().join(FICHIER_PROFIL), contenu).unwrap();
            let lu = Reglage::lire(d.path()).unwrap().unwrap();
            assert_eq!((lu.jours, lu.precedent), (365, Some(365)), "{contenu:?}");
        }
        assert!(r.changer(364, Profil::Dr, t, "x").is_err());
        assert_eq!(r.changer(365, Profil::Dr, t, "x").unwrap().jours, 365);
    }

    #[test]
    fn preavis_et_bornes() {
        let t = 1_000_000_000;
        let r = Reglage::initial(t, "migration-2.2.0");
        assert_eq!(r.effectifs(t), None);
        assert_eq!(r.effectifs(t + PREAVIS_S - 1), None);
        assert_eq!(r.effectifs(t + PREAVIS_S), Some(365));
        let t2 = t + PREAVIS_S + 10;
        // Réduction : préavis de 7 jours, l'ancienne durée s'applique d'ici là.
        let r2 = r.changer(200, Profil::Standard, t2, "web:a+b").unwrap();
        assert_eq!(r2.effectifs(t2), Some(365));
        assert_eq!(r2.effectifs(t2 + PREAVIS_S), Some(200));
        assert_eq!(
            r2.limite(t2 + PREAVIS_S),
            Some(t2 + PREAVIS_S - 200 * 86400)
        );
        // Augmentation : immédiate.
        let r3 = r2
            .changer(400, Profil::Standard, t2 + 1, "web:a+b")
            .unwrap();
        assert_eq!(r3.effectifs(t2 + 1), Some(400));
        // Réduction pendant le préavis de migration : toujours aucune purge avant la date.
        let r4 = r.changer(180, Profil::Standard, t + 5, "web:a+b").unwrap();
        assert_eq!(r4.effectifs(t + 5), None);
        assert_eq!(r4.effectifs(t + 5 + PREAVIS_S), Some(180));
        for j in [0, 179, 731, 10_000] {
            assert!(r.changer(j, Profil::Standard, t, "x").is_err(), "{j}");
        }
        assert!(r.changer(365, Profil::Standard, t, "x").is_err());
        let mut mauvais = r.clone();
        mauvais.jours = 5;
        assert!(mauvais.valider().is_err());
    }
}
