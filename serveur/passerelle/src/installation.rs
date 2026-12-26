//! Installation des bornes connectées par le réseau, en HTTPS Boot (v2.16.0,
//! `docs/suite/installation-reseau.md`). Éteinte par défaut : l'administrateur choisit l'amorçage.
//!
//! Même partage que le réseau des bornes : la Console écrit le réglage dans `serveur/installation.json`,
//! root le relit (`barbacane service installation`), l'applique et répond dans
//! `serveur/installation-etat.json`. L'image n'est servie que pendant une fenêtre courte, aux seules
//! adresses MAC choisies. Une MAC se copie : c'est un garde-fou, pas une authentification.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use serde::{Deserialize, Serialize};

use crate::outils::{date_utc, ecrire_atomique};
use crate::registre::Stockage;
use crate::reseau::normaliser_mac;
use crate::sauvegarde::{dossier, lire_fichier};

const FICHIER: &str = "installation.json";
const ETAT: &str = "installation-etat.json";
const VERROU: &str = "installation.verrou";
const TAILLE_MAX: u64 = 65536;
pub const MACS_MAX: usize = 20;
pub const HEURES_MAX: u64 = 8;
/// Téléchargements gardés dans l'état ; le journal d'audit les garde tous.
const TELECHARGEMENTS_MAX: usize = 20;
/// Une page « en cours d'application » au-delà : le serveur n'a pas répondu.
const REPONSE_S: u64 = 300;

/// Montré dans la Console et par la commande, au moment d'activer.
pub const RISQUE: &str = "Un serveur piraté, ou sa clé copiée, peut installer une fausse borne, et Secure Boot ne l'empêche pas.";

/// Posé par un administrateur : l'image est servie jusqu'à `fin`, à ces adresses MAC seulement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fenetre {
    pub fin: u64,
    pub macs: Vec<String>,
}

/// Réglage écrit par la Console, relu en entier par root.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub active: bool,
    /// Dernier changement demandé.
    #[serde(default)]
    pub regle_le: u64,
    #[serde(default)]
    pub fenetre: Option<Fenetre>,
}

impl Installation {
    pub fn valider(&self) -> Result<()> {
        if let Some(f) = &self.fenetre {
            if !self.active {
                bail!("fenêtre d'installation ouverte alors que l'option est désactivée");
            }
            controler_macs(&f.macs)?;
        }
        Ok(())
    }

    /// Fenêtre encore ouverte. Plus de huit heures devant elle : l'horloge a reculé, elle est tenue pour close.
    pub fn ouverte(&self, t: u64) -> Option<&Fenetre> {
        self.fenetre
            .as_ref()
            .filter(|f| self.active && f.fin > t && f.fin <= t + HEURES_MAX * 3600)
    }
}

fn controler_macs(macs: &[String]) -> Result<()> {
    if macs.is_empty() || macs.len() > MACS_MAX {
        bail!("de 1 à {MACS_MAX} adresses MAC par ouverture");
    }
    let mut vues = BTreeSet::new();
    for m in macs {
        if normaliser_mac(m).as_deref() != Some(m) || !vues.insert(m) {
            bail!("adresse MAC invalide ou en double : {m:?}");
        }
    }
    Ok(())
}

/// Réglage en place ; un fichier abîmé est une erreur, jamais un réglage par défaut.
pub fn lire(s: &Stockage) -> Result<Installation> {
    let Some(o) = lire_fichier(s, FICHIER, TAILLE_MAX)? else {
        return Ok(Installation::default());
    };
    let r: Installation =
        serde_json::from_slice(&o).context("réglage de l'installation par le réseau illisible")?;
    r.valider()
        .context("réglage de l'installation par le réseau illisible")?;
    Ok(r)
}

/// Une modification à la fois ; trace d'abord, puis écriture.
fn modifier(
    s: &Stockage,
    acteur: &str,
    t: u64,
    action: String,
    f: impl FnOnce(Result<Installation>) -> Result<Installation>,
) -> Result<()> {
    let v = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dossier(s)?.join(VERROU))?;
    v.lock()?;
    let avant = lire(s);
    let precedent = avant.as_ref().map_or(0, |r| r.regle_le);
    let mut r = f(avant)?;
    r.regle_le = t.max(precedent + 1);
    r.valider()?;
    s.auditer(acteur, Evenement::Administration { action })?;
    ecrire_atomique(&dossier(s)?.join(FICHIER), &serde_json::to_vec_pretty(&r)?)
}

/// `risque_lu` : la personne a coché, ou écrit, qu'elle a lu [`RISQUE`].
pub fn activer(s: &Stockage, risque_lu: bool, acteur: &str, t: u64) -> Result<()> {
    if !risque_lu {
        bail!("risque à accepter. {RISQUE}");
    }
    modifier(s, acteur, t, "installation-reseau:active".into(), |r| {
        Ok(Installation { active: true, ..r? })
    })
}

/// Ferme la fenêtre et retire l'option ; répare aussi un réglage illisible.
pub fn desactiver(s: &Stockage, acteur: &str, t: u64) -> Result<()> {
    modifier(s, acteur, t, "installation-reseau:desactive".into(), |_| {
        Ok(Installation::default())
    })
}

/// Ce qui peut être vérifié à la demande, puis de nouveau à l'application. Rend les MAC normalisées.
pub fn controler_ouverture(s: &Stockage, macs: &[String], heures: u64) -> Result<Vec<String>> {
    if !lire(s)?.active {
        bail!("l'installation par le réseau est désactivée");
    }
    if !(1..=HEURES_MAX).contains(&heures) {
        bail!("durée : de 1 à {HEURES_MAX} heures");
    }
    let macs: BTreeSet<String> = macs
        .iter()
        .map(|m| normaliser_mac(m).with_context(|| format!("adresse MAC invalide : {m}")))
        .collect::<Result<_>>()?;
    let macs: Vec<String> = macs.into_iter().collect();
    controler_macs(&macs)?;
    let r = crate::reseau::lire(s)?;
    if r.gere
        && let Some(m) = macs.iter().find(|m| r.borne(m).is_none())
    {
        bail!(
            "{m} n'est pas déclaré sur le réseau des bornes : il ne recevrait aucune adresse. Déclarez-le d'abord"
        );
    }
    Ok(macs)
}

pub fn ouvrir(s: &Stockage, macs: &[String], heures: u64, acteur: &str, t: u64) -> Result<()> {
    let macs = controler_ouverture(s, macs, heures)?;
    let mut action = format!(
        "installation-reseau:ouverte:{heures}h:{}",
        macs.iter().take(5).cloned().collect::<Vec<_>>().join("+")
    );
    if macs.len() > 5 {
        action.push_str(&format!("+{}", macs.len() - 5));
    }
    modifier(s, acteur, t, action, |r| {
        Ok(Installation {
            fenetre: Some(Fenetre {
                fin: t + heures * 3600,
                macs,
            }),
            ..r?
        })
    })
}

pub fn fermer(s: &Stockage, acteur: &str, t: u64) -> Result<()> {
    if lire(s)?.fenetre.is_none() {
        return Ok(());
    }
    modifier(s, acteur, t, "installation-reseau:fermee".into(), |r| {
        Ok(Installation {
            fenetre: None,
            ..r?
        })
    })
}

// ───────────────────────────── ce que root a constaté ─────────────────────────────

/// Vu par le serveur d'installation. `mac` : d'après la table ARP, si elle y est encore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Telechargement {
    pub le: u64,
    pub adresse: Ipv4Addr,
    #[serde(default)]
    pub mac: Option<String>,
    /// Faux : commencé seulement, ou coupé.
    pub complet: bool,
}

/// Écrit par root. Champs inconnus tolérés : un retour à une version précédente reste lisible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EtatInstallation {
    pub le: u64,
    /// À saisir dans le BIOS de chaque poste.
    pub url: String,
    /// Certificat à mettre dans le BIOS de chaque poste (PEM, public), son empreinte et sa fin.
    pub certificat: String,
    pub empreinte: String,
    /// L'image est servie en ce moment.
    pub ouverte: bool,
    /// Pourquoi le réglage demandé n'est pas en place.
    pub refus: Option<String>,
    pub telechargements: Vec<Telechargement>,
}

pub fn lire_etat(s: &Stockage) -> Result<Option<EtatInstallation>> {
    lire_fichier(s, ETAT, TAILLE_MAX)?
        .map(|o| {
            serde_json::from_slice(&o).context("état de l'installation par le réseau illisible")
        })
        .transpose()
}

/// Reçoit l'état écrit par root, avec les seuls téléchargements nouveaux ; les nouveautés vont au journal
/// chaîné, donc aussi à l'export Syslog.
pub fn ecrire_etat(s: &Stockage, json: &[u8]) -> Result<()> {
    let mut e: EtatInstallation =
        serde_json::from_slice(json).context("état de l'installation par le réseau illisible")?;
    // Un ancien état abîmé ne doit pas bloquer le nouveau.
    let avant = lire_etat(s).ok().flatten().unwrap_or_default();
    let acteur = crate::admin::acteur_local();
    let consigner = |action: String| s.auditer(&acteur, Evenement::Administration { action });
    if e.empreinte != avant.empreinte && !e.empreinte.is_empty() {
        consigner(format!(
            "installation-certificat-cree:{}",
            e.empreinte.chars().take(16).collect::<String>()
        ))?;
    }
    if e.ouverte != avant.ouverte {
        consigner(format!(
            "installation-serveur:{}",
            if e.ouverte { "en-service" } else { "arrete" }
        ))?;
    }
    if e.refus != avant.refus && e.refus.is_some() {
        consigner("installation-serveur:refuse".into())?;
    }
    for x in &mut e.telechargements {
        x.mac = x.mac.as_deref().and_then(normaliser_mac);
        consigner(format!(
            "installation-telechargement:{}:{}:{}",
            if x.complet { "complet" } else { "commence" },
            x.adresse,
            x.mac.as_deref().unwrap_or("-")
        ))?;
    }
    e.telechargements.reverse();
    e.telechargements.extend(avant.telechargements);
    e.telechargements.truncate(TELECHARGEMENTS_MAX);
    ecrire_atomique(&dossier(s)?.join(ETAT), &serde_json::to_vec(&e)?)
}

/// Certificat au format DER (`.cer`), le seul que lisent la plupart des BIOS.
pub fn certificat_der(e: &EtatInstallation) -> Result<Vec<u8>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    Ok(CertificateDer::from_pem_slice(e.certificat.as_bytes())
        .context("certificat d'installation pas encore créé")?
        .to_vec())
}

/// Alertes (Console, tableau de bord, `installation.etat`).
pub fn alertes(s: &Stockage, t: u64) -> Vec<String> {
    let (r, e) = match (lire(s), lire_etat(s)) {
        (Ok(r), Ok(e)) => (r, e.unwrap_or_default()),
        (Err(x), _) => {
            return vec![format!(
                "{x:#}. Désactivez l'installation par le réseau (page Serveur) pour le refaire."
            )];
        }
        (_, Err(x)) => return vec![format!("{x:#}")],
    };
    let mut v = Vec::new();
    if let Some(x) = e.refus.as_ref().filter(|_| r.active && r.regle_le <= e.le) {
        v.push(format!("Installation par le réseau impossible : {x}."));
    } else if r.active && r.regle_le > e.le && r.regle_le + REPONSE_S < t {
        v.push("Le serveur n'a pas appliqué le réglage de l'installation par le réseau.".into());
    }
    if e.ouverte
        && let Some(f) = r.ouverte(t)
    {
        v.push(format!(
            "Installation par le réseau ouverte jusqu'au {} pour {} poste{}. Fermez-la dès que les bornes sont installées.",
            date_utc(f.fin),
            f.macs.len(),
            if f.macs.len() > 1 { "s" } else { "" }
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0c:9d:92:00:00:01";

    fn banc() -> (tempfile::TempDir, Stockage) {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(d.path()).unwrap();
        (d, s)
    }
    fn macs(l: &[&str]) -> Vec<String> {
        l.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn eteinte_par_defaut_et_risque_exige() {
        let (_d, s) = banc();
        assert!(!lire(&s).unwrap().active);
        assert!(ouvrir(&s, &macs(&[A]), 1, "a", 10).is_err(), "désactivée");
        let e = activer(&s, false, "a", 10).unwrap_err().to_string();
        assert!(e.contains("fausse borne"), "{e}");
        assert!(!lire(&s).unwrap().active);
        activer(&s, true, "a", 10).unwrap();
        assert!(lire(&s).unwrap().active);
        assert!(lire(&s).unwrap().fenetre.is_none(), "rien d'ouvert");
    }

    #[test]
    fn fenetre_courte_et_bornee() {
        let (_d, s) = banc();
        activer(&s, true, "a", 10).unwrap();
        for h in [0, 9] {
            assert!(ouvrir(&s, &macs(&[A]), h, "a", 10).is_err());
        }
        assert!(ouvrir(&s, &[], 1, "a", 10).is_err());
        assert!(ouvrir(&s, &macs(&["x"]), 1, "a", 10).is_err());
        let l: Vec<String> = (0..21).map(|i| format!("02:00:00:00:00:{i:02x}")).collect();
        assert!(ouvrir(&s, &l, 1, "a", 10).is_err());
        ouvrir(&s, &macs(&["0C-9D-92-00-00-01", A]), 2, "a", 10).unwrap();
        let r = lire(&s).unwrap();
        assert_eq!(r.fenetre.as_ref().unwrap().macs, [A]);
        assert!(r.ouverte(7209).is_some());
        assert!(r.ouverte(7210).is_none(), "échue");
        let loin = Installation {
            fenetre: Some(Fenetre {
                fin: 40_000,
                macs: macs(&[A]),
            }),
            ..r
        };
        assert!(loin.ouverte(10).is_none(), "horloge reculée");
        fermer(&s, "a", 20).unwrap();
        assert!(lire(&s).unwrap().fenetre.is_none());
        ouvrir(&s, &macs(&[A]), 1, "a", 30).unwrap();
        desactiver(&s, "a", 40).unwrap();
        let r = lire(&s).unwrap();
        assert!(!r.active && r.fenetre.is_none());
    }

    #[test]
    fn mac_a_declarer_si_le_serveur_donne_les_adresses() {
        let (_d, s) = banc();
        activer(&s, true, "a", 10).unwrap();
        crate::reseau::ecrire_etat(&s, br#"{"le":1,"serveur":"10.20.0.5/24"}"#).unwrap();
        let p = crate::reseau::Plage::nouvelle("10.20.0.100", "5").unwrap();
        crate::reseau::regler(&s, Some(p), "a", 11).unwrap();
        let e = ouvrir(&s, &macs(&[A]), 1, "a", 12).unwrap_err().to_string();
        assert!(e.contains("pas déclaré"), "{e}");
        crate::reseau::autoriser(&s, &[(A.into(), String::new())], "a").unwrap();
        ouvrir(&s, &macs(&[A]), 1, "a", 12).unwrap();
    }

    #[test]
    fn reglage_abime_refuse_puis_repare() {
        let (_d, s) = banc();
        activer(&s, true, "a", 10).unwrap();
        for x in [
            "x",
            r#"{"active":true,"autre":1}"#,
            r#"{"active":false,"fenetre":{"fin":9,"macs":["0c:9d:92:00:00:01"]}}"#,
            r#"{"active":true,"fenetre":{"fin":9,"macs":["0c:9d:92:00:00:01 }"]}}"#,
        ] {
            std::fs::write(s.dossier().join("serveur/installation.json"), x).unwrap();
            assert!(lire(&s).is_err(), "{x}");
            assert!(activer(&s, true, "a", 11).is_err());
            assert_eq!(alertes(&s, 12).len(), 1);
        }
        desactiver(&s, "a", 13).unwrap();
        assert!(lire(&s).is_ok());
    }

    #[test]
    fn etat_et_telechargements() {
        let (_d, s) = banc();
        activer(&s, true, "a", 10).unwrap();
        ouvrir(&s, &macs(&[A]), 1, "a", 10).unwrap();
        for i in 0..25u64 {
            let e = EtatInstallation {
                le: 11 + i,
                ouverte: true,
                telechargements: vec![Telechargement {
                    le: 11 + i,
                    adresse: Ipv4Addr::new(10, 20, 0, 100),
                    mac: Some("pas une mac".into()),
                    complet: true,
                }],
                ..Default::default()
            };
            ecrire_etat(&s, &serde_json::to_vec(&e).unwrap()).unwrap();
        }
        let e = lire_etat(&s).unwrap().unwrap();
        assert_eq!(e.telechargements.len(), TELECHARGEMENTS_MAX);
        assert_eq!(
            (e.telechargements[0].le, &e.telechargements[0].mac),
            (35, &None)
        );
        let a = alertes(&s, 40);
        assert!(a.len() == 1 && a[0].contains("ouverte jusqu'au"), "{a:?}");
        assert!(alertes(&s, 4000).is_empty(), "fenêtre finie");
        assert!(certificat_der(&e).is_err());
    }
}
