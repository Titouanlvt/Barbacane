//! Relevé du système pour la supervision (v2.15.0, `docs/suite/checkmk.md`) : services, place des
//! disques, redémarrage attendu. Fait chaque minute hors conteneur, sous barbacane-svc, sans aucun
//! droit de root ; lu par la Console. Aucun nom de personne, de borne ou de fichier.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::modules::{self, Module};
use crate::outils::{ecrire_atomique, maintenant};
use crate::registre::Stockage;
use crate::syslog::lire_borne;

/// Un relevé par minute ; au-delà, il ne dit plus rien du présent.
pub const RELEVE_MAX_S: u64 = 300;
const EXPORT: &str = "export Syslog";
/// Unités qui doivent toujours tourner, et le nom montré.
const UNITES: [(&str, &str); 5] = [
    ("nftables.service", "pare-feu"),
    ("barbacane-cles.service", "service des clés"),
    ("barbacane-syslog.service", EXPORT),
    ("chrony.service", "heure"),
    ("auditd.service", "audit du système"),
];
/// Volumes de l'installation (`preseed-serveur.cfg`) ; un même volume n'est compté qu'une fois.
const VOLUMES: [&str; 6] = [
    "/",
    "/var",
    "/var/log",
    "/var/log/audit",
    "/home",
    "/var/lib/barbacane-serveur",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Volume {
    pub point: String,
    pub octets: u64,
    pub libres: u64,
}

impl Volume {
    /// Pourcentage occupé, arrondi au-dessus.
    pub fn occupe(&self) -> u64 {
        let pris = self.octets.saturating_sub(self.libres);
        (pris.saturating_mul(100))
            .div_ceil(self.octets.max(1))
            .min(100)
    }
}

/// Champs inconnus tolérés : un retour à une version précédente reste lisible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sante {
    pub le: u64,
    /// Services attendus qui ne tournent pas.
    pub arretes: Vec<String>,
    /// Unités du système en échec.
    pub echecs: u64,
    pub volumes: Vec<Volume>,
    pub redemarrer: bool,
}

fn systemctl(args: &[&str]) -> Result<String> {
    // `is-active` rend un code non nul dès qu'une unité est arrêtée : seule la sortie compte.
    let s = Command::new("/usr/bin/systemctl")
        .args(args)
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .output()
        .context("systemctl")?;
    Ok(String::from_utf8_lossy(&s.stdout).into_owned())
}

fn arretes(sortie: &str) -> Vec<String> {
    let mut etats = sortie.lines();
    UNITES
        .iter()
        .filter(|_| etats.next() != Some("active"))
        .map(|(_, nom)| (*nom).to_owned())
        .collect()
}

/// La Liaison bornes tourne dans la session systemd d'un autre compte : cherchée par son processus.
fn processus(nom: &str) -> Result<bool> {
    Ok(std::fs::read_dir("/proc")?
        .flatten()
        .filter(|e| e.file_name().as_encoded_bytes()[0].is_ascii_digit())
        .any(|e| std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim_end() == nom)))
}

fn volumes() -> Vec<Volume> {
    let mut vus = Vec::new();
    VOLUMES
        .iter()
        .filter_map(|p| {
            let dev = std::fs::metadata(p).ok()?.dev();
            if vus.contains(&dev) {
                return None;
            }
            vus.push(dev);
            let s = nix::sys::statvfs::statvfs(Path::new(p)).ok()?;
            let bloc = s.fragment_size() as u64;
            // Sans la réserve de root, comme `df`.
            let reserve = (s.blocks_free() as u64).saturating_sub(s.blocks_available() as u64);
            Some(Volume {
                point: (*p).into(),
                octets: (s.blocks() as u64).saturating_sub(reserve) * bloc,
                libres: s.blocks_available() as u64 * bloc,
            })
        })
        .collect()
}

pub fn relever(s: &Stockage) -> Result<Sante> {
    let mut args = vec!["is-active"];
    args.extend(UNITES.iter().map(|(u, _)| *u));
    let mut arretes = arretes(&systemctl(&args)?);
    // Module retiré : son service ne démarre plus, et c'est voulu.
    if !modules::actif(s, Module::Syslog) {
        arretes.retain(|n| n != EXPORT);
    }
    // Nom coupé à 15 caractères par le noyau.
    if !processus("barbacane-passe")? {
        arretes.push("Liaison bornes".into());
    }
    let echecs = systemctl(&["list-units", "--failed", "--plain", "--no-legend"])?;
    Ok(Sante {
        le: maintenant(),
        arretes,
        echecs: echecs.lines().filter(|l| !l.trim().is_empty()).count() as u64,
        volumes: volumes(),
        redemarrer: Path::new("/run/reboot-required").exists(),
    })
}

fn chemin(s: &Stockage) -> std::path::PathBuf {
    s.dossier().join("checkmk/sante.json")
}

/// Écrit le relevé ; le dossier existe dès que la supervision est réglée.
pub fn ecrire(s: &Stockage, x: &Sante) -> Result<()> {
    ecrire_atomique(&chemin(s), &serde_json::to_vec(x)?)
}

pub fn lire(s: &Stockage) -> Result<Option<Sante>> {
    lire_borne(&chemin(s), 16 * 1024)?
        .map(|o| serde_json::from_slice(&o).context("relevé du système illisible"))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_et_volumes() {
        assert!(arretes("active\nactive\nactive\nactive\nactive\n").is_empty());
        assert_eq!(
            arretes("active\nfailed\nactive\ninactive\nactive\n"),
            ["service des clés", "heure"]
        );
        assert_eq!(arretes("").len(), 5, "systemd muet : rien n'est dit actif");
        let v = |octets, libres| Volume {
            point: "/".into(),
            octets,
            libres,
        };
        assert_eq!(v(100, 25).occupe(), 75);
        assert_eq!(v(1000, 1).occupe(), 100);
        assert_eq!(v(0, 0).occupe(), 0);
        assert!(volumes().iter().any(|v| v.point == "/" && v.octets > 0));
        assert!(!processus("aucun-processus").unwrap());
    }
}
