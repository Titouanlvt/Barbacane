//! Sauvegarde planifiée et état du serveur vus par la Console (v2.10.0,
//! `docs/suite/sauvegarde-planifiee.md`).
//!
//! La Console (barbacane-svc) ne sauvegarde pas elle-même : elle écrit une DEMANDE dans
//! `<registre>/serveur/`, que root relit strictement (`barbacane service …`) :
//! - `plan` : une ligne, `aucun` ou `<fréquence> <HH:MM> <nombre à garder>` ;
//! - `demande` : une ligne, l'instant d'une sauvegarde demandée tout de suite.
//!
//! Le choix des supports reste à la console locale : la Console ne peut désigner aucun disque.
//! `etat.json` est écrit par root (par `barbacane-registre etat-serveur`), lu par la Console.

use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use serde::{Deserialize, Serialize};

use crate::outils::ecrire_atomique;
use crate::registre::Stockage;

const JOURS: &[(&str, &str)] = &[
    ("quotidien", "*"),
    ("lundi", "Mon"),
    ("mardi", "Tue"),
    ("mercredi", "Wed"),
    ("jeudi", "Thu"),
    ("vendredi", "Fri"),
    ("samedi", "Sat"),
    ("dimanche", "Sun"),
];
pub const GARDER_DEFAUT: u16 = 14;
pub const GARDER_MAX: u16 = 365;
/// Deux sauvegardes demandées par la Console sont espacées d'autant : une Console compromise ne
/// peut pas chasser les anciennes sauvegardes d'un support en en créant à la chaîne.
pub const ECART_DEMANDES_S: u64 = 3600;

/// Fréquences acceptées, pour les formulaires et l'aide.
pub fn frequences() -> impl Iterator<Item = &'static str> {
    JOURS.iter().map(|(n, _)| *n)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// `quotidien` ou un jour de la semaine.
    pub frequence: String,
    /// `HH:MM`, heure du serveur.
    pub heure: String,
    /// Sauvegardes gardées sur chaque support.
    pub garder: u16,
}

impl Plan {
    pub fn nouveau(frequence: &str, heure: &str, garder: u16) -> Result<Plan> {
        let p = Plan {
            frequence: frequence.into(),
            heure: heure.into(),
            garder,
        };
        p.valider()?;
        Ok(p)
    }

    pub fn valider(&self) -> Result<()> {
        if !frequences().any(|f| f == self.frequence) {
            bail!("fréquence : quotidien ou un jour de la semaine (lundi à dimanche)");
        }
        let h = self.heure.as_bytes();
        let nombre = |a: u8, b: u8| -> Option<u8> {
            (a.is_ascii_digit() && b.is_ascii_digit()).then(|| (a - b'0') * 10 + b - b'0')
        };
        let ok = h.len() == 5
            && h[2] == b':'
            && nombre(h[0], h[1]).is_some_and(|x| x < 24)
            && nombre(h[3], h[4]).is_some_and(|x| x < 60);
        if !ok {
            bail!("heure de la sauvegarde : HH:MM attendu, de 00:00 à 23:59");
        }
        if !(2..=GARDER_MAX).contains(&self.garder) {
            bail!("sauvegardes gardées : de 2 à {GARDER_MAX}");
        }
        Ok(())
    }

    pub fn analyser(ligne: &str) -> Result<Plan> {
        let v: Vec<&str> = ligne.split(' ').collect();
        let [f, h, g] = v[..] else {
            bail!("plan de sauvegarde illisible");
        };
        Plan::nouveau(f, h, g.parse().context("plan de sauvegarde illisible")?)
    }

    pub fn ligne(&self) -> String {
        format!("{} {} {}", self.frequence, self.heure, self.garder)
    }

    /// Expression `OnCalendar` de systemd.
    pub fn calendrier(&self) -> String {
        let jour = JOURS
            .iter()
            .find(|(n, _)| *n == self.frequence)
            .map_or("*", |(_, j)| j);
        let prefixe = if jour == "*" {
            String::new()
        } else {
            format!("{jour} ")
        };
        format!("{prefixe}*-*-* {}:00", self.heure)
    }

    /// Au-delà, l'absence de sauvegarde réussie est une alerte : une échéance manquée.
    pub fn retard_max_s(&self) -> u64 {
        if self.frequence == "quotidien" {
            2 * 86400
        } else {
            8 * 86400
        }
    }
}

/// Contenu du fichier `plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reglage {
    /// Jamais réglé.
    Absent,
    /// Arrêté depuis la Console.
    Arrete,
    Actif(Plan),
    /// Fichier abîmé : la Console doit rester ouverte pour le régler à nouveau.
    Illisible,
}

/// Résumé d'une sauvegarde réussie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reussite {
    pub le: u64,
    pub fichier: String,
    pub octets: u64,
    pub support: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Echec {
    pub le: u64,
    pub raison: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Support {
    pub uuid: String,
    pub nom: String,
    #[serde(default)]
    pub derniere: Option<Reussite>,
}

/// Écrit par root. Champs inconnus tolérés : un retour à une version précédente reste lisible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EtatServeur {
    pub le: u64,
    pub version: String,
    pub mode: String,
    pub profil: String,
    pub source_heure: Option<String>,
    /// Étapes de mise en service restantes, en clair.
    pub a_faire: Vec<String>,
    /// Certificat de la clé de sauvegarde déposé.
    pub destinataire: bool,
    pub supports: Vec<Support>,
    /// Dernier échec, effacé par une réussite.
    pub echec: Option<Echec>,
    pub maj: crate::maj_serveur::EtatMaj,
}

impl EtatServeur {
    pub fn derniere_reussie(&self) -> Option<&Reussite> {
        self.supports
            .iter()
            .filter_map(|s| s.derniere.as_ref())
            .max_by_key(|r| r.le)
    }
}

fn dossier(s: &Stockage) -> Result<PathBuf> {
    let d = s.dossier().join("serveur");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&d)
        .with_context(|| format!("dossier {}", d.display()))?;
    Ok(d)
}

fn lire_fichier(s: &Stockage, nom: &str, max: u64) -> Result<Option<Vec<u8>>> {
    let chemin = s.dossier().join("serveur").join(nom);
    match std::fs::File::open(&chemin) {
        Ok(f) => {
            let mut o = Vec::new();
            f.take(max + 1).read_to_end(&mut o)?;
            if o.len() as u64 > max {
                bail!("{} : trop long", chemin.display());
            }
            Ok(Some(o))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("{}", chemin.display())),
    }
}

pub fn lire(s: &Stockage) -> Result<Reglage> {
    let Some(o) = lire_fichier(s, "plan", 64)? else {
        return Ok(Reglage::Absent);
    };
    let t = String::from_utf8_lossy(&o);
    Ok(match t.trim_end() {
        "aucun" => Reglage::Arrete,
        l => Plan::analyser(l).map_or(Reglage::Illisible, Reglage::Actif),
    })
}

/// Applique un plan (`None` : arrêt) ; trace d'abord. root le relit ensuite.
pub fn regler(s: &Stockage, plan: Option<&Plan>, acteur: &str) -> Result<()> {
    if let Some(p) = plan {
        p.valider()?;
    }
    s.auditer(
        acteur,
        Evenement::Administration {
            action: match plan {
                None => "sauvegarde-plan:arrete".into(),
                Some(p) => format!("sauvegarde-plan:{}:{}:{}", p.frequence, p.heure, p.garder),
            },
        },
    )?;
    let ligne = plan.map_or_else(|| "aucun".into(), Plan::ligne);
    ecrire_atomique(&dossier(s)?.join("plan"), format!("{ligne}\n").as_bytes())
}

/// Demande une sauvegarde tout de suite (une par heure au plus).
pub fn demander(s: &Stockage, acteur: &str, t: u64) -> Result<()> {
    if let Some(d) = demandee_le(s)?
        && d <= t
        && t - d < ECART_DEMANDES_S
    {
        bail!("une sauvegarde a déjà été demandée il y a moins d'une heure");
    }
    s.auditer(
        acteur,
        Evenement::Administration {
            action: "sauvegarde-demandee".into(),
        },
    )?;
    ecrire_atomique(&dossier(s)?.join("demande"), format!("{t}\n").as_bytes())
}

fn demandee_le(s: &Stockage) -> Result<Option<u64>> {
    Ok(lire_fichier(s, "demande", 32)?
        .and_then(|o| String::from_utf8(o).ok())
        .and_then(|t| t.trim().parse().ok()))
}

pub fn ecrire_etat(s: &Stockage, json: &[u8]) -> Result<()> {
    let e: EtatServeur = serde_json::from_slice(json).context("état du serveur illisible")?;
    ecrire_atomique(&dossier(s)?.join("etat.json"), &serde_json::to_vec(&e)?)
}

pub fn lire_etat(s: &Stockage) -> Result<Option<EtatServeur>> {
    lire_fichier(s, "etat.json", 65536)?
        .map(|o| serde_json::from_slice(&o).context("état du serveur illisible"))
        .transpose()
}

/// Alertes sur les sauvegardes (Console, état du serveur).
pub fn alertes(reglage: &Reglage, etat: Option<&EtatServeur>, t: u64) -> Vec<String> {
    let mut v = Vec::new();
    let plan = match reglage {
        Reglage::Absent => {
            return vec!["Aucune sauvegarde planifiée : une panne du disque ferait perdre les comptes, les bornes et le journal.".into()];
        }
        Reglage::Arrete => {
            return vec!["Sauvegardes planifiées arrêtées depuis la Console.".into()];
        }
        Reglage::Illisible => {
            return vec![
                "Plan de sauvegarde illisible : réglez-le à nouveau, page Serveur.".into(),
            ];
        }
        Reglage::Actif(p) => p,
    };
    let Some(e) = etat else {
        return v;
    };
    if !e.destinataire {
        v.push("Sauvegarde impossible : le certificat de la clé de sauvegarde n'est pas déposé sur le serveur.".into());
    } else if e.supports.is_empty() {
        v.push("Sauvegarde impossible : aucun support n'est préparé.".into());
    }
    if let Some(x) = &e.echec {
        v.push(format!(
            "Dernière sauvegarde en échec le {} : {}",
            crate::outils::date_utc(x.le),
            x.raison
        ));
    }
    match e.derniere_reussie() {
        Some(r) if r.le + plan.retard_max_s() < t => v.push(format!(
            "Aucune sauvegarde réussie depuis le {}.",
            crate::outils::date_utc(r.le)
        )),
        None if e.destinataire && !e.supports.is_empty() && e.echec.is_none() => {
            v.push("Aucune sauvegarde n'a encore réussi.".into());
        }
        _ => {}
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_strict() {
        let p = Plan::analyser("quotidien 02:30 14").unwrap();
        assert_eq!(p.calendrier(), "*-*-* 02:30:00");
        assert_eq!(p.ligne(), "quotidien 02:30 14");
        assert_eq!(
            Plan::analyser("dimanche 23:59 2").unwrap().calendrier(),
            "Sun *-*-* 23:59:00"
        );
        for x in [
            "",
            "aucun",
            "quotidien 24:00 14",
            "quotidien 2:30 14",
            "quotidien 02:60 14",
            "quotidien 02:30 1",
            "quotidien 02:30 366",
            "quotidien  02:30 14",
            "Mon 02:30 14",
            "quotidien 02:30 14 x",
            "quotidien 02:30\n14 3",
        ] {
            assert!(Plan::analyser(x).is_err(), "{x:?}");
        }
    }

    #[test]
    fn plan_demande_et_alertes() {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(d.path()).unwrap();
        assert_eq!(lire(&s).unwrap(), Reglage::Absent);
        let p = Plan::nouveau("quotidien", "02:30", 14).unwrap();
        regler(&s, Some(&p), "admin:a").unwrap();
        assert_eq!(lire(&s).unwrap(), Reglage::Actif(p.clone()));
        demander(&s, "web:a", 10_000).unwrap();
        assert!(demander(&s, "web:a", 10_000 + ECART_DEMANDES_S - 1).is_err());
        demander(&s, "web:a", 10_000 + ECART_DEMANDES_S).unwrap();

        let r = Reglage::Actif(p);
        let mut e = EtatServeur::default();
        assert_eq!(alertes(&r, Some(&e), 0).len(), 1);
        e.destinataire = true;
        e.supports = vec![Support {
            uuid: "u".into(),
            nom: "n".into(),
            derniere: Some(Reussite {
                le: 1000,
                fichier: "f".into(),
                octets: 1,
                support: "n".into(),
            }),
        }];
        assert!(alertes(&r, Some(&e), 1000 + 2 * 86400).is_empty());
        assert_eq!(alertes(&r, Some(&e), 1001 + 2 * 86400).len(), 1);
        e.echec = Some(Echec {
            le: 1,
            raison: "x".into(),
        });
        assert_eq!(alertes(&r, Some(&e), 1001 + 2 * 86400).len(), 2);
        ecrire_etat(&s, &serde_json::to_vec(&e).unwrap()).unwrap();
        assert_eq!(lire_etat(&s).unwrap().unwrap(), e);

        regler(&s, None, "admin:a").unwrap();
        assert_eq!(lire(&s).unwrap(), Reglage::Arrete);
        assert_eq!(alertes(&Reglage::Arrete, Some(&e), 0).len(), 1);
        for abime in [&b""[..], b"\xff\xfe", b"quotidien 02:30 14; id"] {
            std::fs::write(s.dossier().join("serveur/plan"), abime).unwrap();
            assert_eq!(lire(&s).unwrap(), Reglage::Illisible);
        }
        assert_eq!(alertes(&Reglage::Illisible, Some(&e), 0).len(), 1);
    }
}
