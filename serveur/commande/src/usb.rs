//! Clés USB de transfert et supports de sauvegarde : montés le temps d'une action, jamais
//! exécutables, puis démontés. Un fichier s'écrit `usb:DOSSIER/FICHIER` ou en chemin absolu.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::outils::{incorrect, lancer, refus};

const FORMATS: &[&str] = &["vfat", "exfat", "ext4", "ntfs"];

#[derive(Debug, Clone, Deserialize)]
pub struct Bloc {
    pub path: String,
    #[serde(rename = "type")]
    pub genre: String,
    pub fstype: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub size: u64,
    pub tran: Option<String>,
    pub model: Option<String>,
    #[serde(default)]
    pub mountpoints: Vec<Option<String>>,
    #[serde(default)]
    pub children: Vec<Bloc>,
}

#[derive(Deserialize)]
struct Lsblk {
    blockdevices: Vec<Bloc>,
}

impl Bloc {
    fn descendants(&self) -> Vec<&Bloc> {
        let mut v = vec![self];
        for c in &self.children {
            v.extend(c.descendants());
        }
        v
    }

    pub fn monte(&self) -> bool {
        self.descendants()
            .iter()
            .any(|b| b.mountpoints.iter().flatten().next().is_some())
    }

    pub fn libelle(&self) -> String {
        let go = self.size as f64 / 1e9;
        [
            Some(self.path.clone()),
            Some(format!("{go:.1} Go").replace('.', ",")),
            self.model.clone(),
            self.label.clone(),
        ]
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("  ")
    }
}

/// Disques USB branchés (jamais le disque du serveur).
pub fn disques() -> Result<Vec<Bloc>> {
    let t = lancer(
        &[
            "lsblk",
            "--json",
            "--bytes",
            "--tree",
            "-o",
            "PATH,TYPE,FSTYPE,LABEL,UUID,SIZE,TRAN,MODEL,MOUNTPOINTS",
        ],
        None,
    )?;
    analyser(&t)
}

fn analyser(json: &str) -> Result<Vec<Bloc>> {
    let l: Lsblk = serde_json::from_str(json).context("lsblk")?;
    Ok(l.blockdevices
        .into_iter()
        .filter(|d| d.genre == "disk" && d.tran.as_deref() == Some("usb"))
        .collect())
}

/// Volumes lisibles des clés de transfert, hors supports de sauvegarde (`sauf` : leurs UUID).
pub fn volumes(disques: &[Bloc], sauf: &[String]) -> Vec<Bloc> {
    disques
        .iter()
        .flat_map(|d| d.descendants())
        .filter(|b| {
            b.fstype.as_deref().is_some_and(|f| FORMATS.contains(&f))
                && !b.uuid.as_ref().is_some_and(|u| sauf.contains(u))
        })
        .cloned()
        .collect()
}

/// Volume monté ; démonté quand il n'est plus tenu.
pub struct Montage(PathBuf);

impl Montage {
    pub fn nouveau(volume: &str, format: &str, ecriture: bool, nom: &str) -> Result<Montage> {
        let point = PathBuf::from(format!("/run/barbacane/{nom}-{}", std::process::id()));
        std::fs::create_dir_all(&point)?;
        let format = if format == "ntfs" { "ntfs3" } else { format };
        let mut options = String::from("nosuid,nodev,noexec,");
        options.push_str(if ecriture { "rw" } else { "ro" });
        if matches!(format, "vfat" | "exfat") {
            options.push_str(",umask=077");
        }
        let p = point.to_string_lossy();
        if let Err(e) = lancer(&["mount", "-t", format, "-o", &options, volume, &p], None) {
            let _ = std::fs::remove_dir(&point);
            return Err(e);
        }
        Ok(Montage(point))
    }

    pub fn point(&self) -> &Path {
        &self.0
    }

    /// Démontage contrôlé : à faire avant de dire à une personne de retirer la clé.
    pub fn fermer(self) -> Result<()> {
        lancer(&["umount", &self.0.to_string_lossy()], None).map(drop)
        // Drop retire ensuite le dossier (second démontage sans effet).
    }
}

impl Drop for Montage {
    fn drop(&mut self) {
        let p = self.0.to_string_lossy().into_owned();
        let _ = crate::outils::lire(&["umount", &p], None);
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Partie relative d'un chemin `usb:` : ni absolue, ni « .. ».
fn relatif(s: &str) -> Result<PathBuf> {
    let p = Path::new(s);
    if p.components().all(|c| matches!(c, Component::Normal(_))) {
        Ok(p.to_owned())
    } else {
        Err(incorrect(format!("chemin sur la clé invalide : {s}")))
    }
}

fn monter_cle(cle: Option<&str>, ecriture: bool) -> Result<Montage> {
    let sauf = crate::sauvegarde::Memoire::lire()?.uuids();
    let v = volumes(&disques()?, &sauf);
    let choisi = match (cle, v.as_slice()) {
        (_, []) => bail!("aucune clé USB lisible (FAT, exFAT, ext4 ou NTFS)"),
        (Some(c), _) => v
            .iter()
            .find(|b| b.path == c)
            .ok_or_else(|| refus(format!("{c} n'est pas un volume d'une clé USB")))?,
        (None, [un]) => un,
        (None, _) => {
            let l: Vec<String> = v.iter().map(Bloc::libelle).collect();
            return Err(incorrect(format!(
                "plusieurs clés USB, préciser --cle : {}",
                l.join(" ; ")
            )));
        }
    };
    let format = choisi.fstype.as_deref().unwrap_or_default();
    Montage::nouveau(&choisi.path, format, ecriture, "cle")
}

/// Fichier ou dossier d'entrée, lisible tant que la valeur est tenue.
pub struct Source {
    pub chemin: PathBuf,
    _montage: Option<Montage>,
}

/// Ouvre une source en lecture seule. Sur une clé, un lien vers l'extérieur est refusé.
pub fn source(chemin: &str, cle: Option<&str>) -> Result<Source> {
    let Some(r) = chemin.strip_prefix("usb:") else {
        if !chemin.starts_with('/') {
            return Err(incorrect(format!(
                "{chemin} : chemin absolu ou « usb:… » attendu"
            )));
        }
        let c = std::fs::canonicalize(chemin).with_context(|| chemin.to_owned())?;
        return Ok(Source {
            chemin: c,
            _montage: None,
        });
    };
    let r = relatif(r)?;
    let m = monter_cle(cle, false)?;
    let c = std::fs::canonicalize(m.point().join(&r)).map_err(|_| {
        incorrect(format!(
            "{} : introuvable sur la clé. À sa racine : {}",
            r.display(),
            racine(m.point())
        ))
    })?;
    if !c.starts_with(m.point()) {
        return Err(refus(format!("{} : lien hors de la clé", r.display())));
    }
    Ok(Source {
        chemin: c,
        _montage: Some(m),
    })
}

/// Vingt premiers noms à la racine de la clé, pour corriger une faute de frappe.
fn racine(point: &Path) -> String {
    let mut n: Vec<String> = std::fs::read_dir(point)
        .into_iter()
        .flatten()
        .flatten()
        .map(|f| f.file_name().to_string_lossy().escape_debug().to_string())
        .filter(|n| n != "lost+found" && !n.starts_with('.'))
        .collect();
    n.sort();
    n.truncate(20);
    if n.is_empty() {
        "rien".into()
    } else {
        n.join(", ")
    }
}

/// Petit fichier texte (certificat, clé publique, configuration).
pub fn texte(chemin: &str, cle: Option<&str>, max: u64) -> Result<String> {
    let s = source(chemin, cle)?;
    lire_borne(&s.chemin, max)
}

pub fn lire_borne(chemin: &Path, max: u64) -> Result<String> {
    if !std::fs::metadata(chemin)
        .with_context(|| format!("{}", chemin.display()))?
        .is_file()
    {
        return Err(incorrect(format!("{} : fichier attendu", chemin.display())));
    }
    let mut o = String::new();
    std::fs::File::open(chemin)?
        .take(max + 1)
        .read_to_string(&mut o)
        .with_context(|| format!("{} : texte attendu", chemin.display()))?;
    if o.len() as u64 > max {
        bail!("{} : trop long", chemin.display());
    }
    Ok(o)
}

/// Dossier de destination, créé si besoin.
pub struct Destination {
    pub chemin: PathBuf,
    montage: Option<Montage>,
}

pub fn destination(dossier: &str, cle: Option<&str>) -> Result<Destination> {
    let (chemin, montage) = match dossier.strip_prefix("usb:") {
        Some(r) => {
            let r = relatif(r)?;
            let m = monter_cle(cle, true)?;
            (m.point().join(r), Some(m))
        }
        None if dossier.starts_with('/') => (PathBuf::from(dossier), None),
        None => {
            return Err(incorrect(format!(
                "{dossier} : chemin absolu ou « usb:… » attendu"
            )));
        }
    };
    std::fs::create_dir_all(&chemin).with_context(|| format!("{}", chemin.display()))?;
    if let Some(m) = &montage
        && !std::fs::canonicalize(&chemin)?.starts_with(m.point())
    {
        return Err(refus("lien hors de la clé"));
    }
    Ok(Destination { chemin, montage })
}

impl Destination {
    /// Tout est écrit sur la clé, qui peut être retirée.
    pub fn fermer(self) -> Result<()> {
        // SAFETY : sync n'a ni argument ni échec.
        unsafe { libc::sync() };
        self.montage.map_or(Ok(()), Montage::fermer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LSBLK: &str = r#"{"blockdevices":[
      {"path":"/dev/sda","type":"disk","fstype":null,"label":null,"uuid":null,"size":64000000000,"tran":"sata","model":"D","mountpoints":[null],
       "children":[{"path":"/dev/sda1","type":"part","fstype":"vfat","label":null,"uuid":"A","size":1,"tran":null,"model":null,"mountpoints":["/boot/efi"]}]},
      {"path":"/dev/sdb","type":"disk","fstype":null,"label":null,"uuid":null,"size":16000000000,"tran":"usb","model":"Cruzer ","mountpoints":[null],
       "children":[{"path":"/dev/sdb1","type":"part","fstype":"vfat","label":"CLE","uuid":"B","size":2,"tran":null,"model":null,"mountpoints":[null]}]},
      {"path":"/dev/sdc","type":"disk","fstype":"ext4","label":"BARBACANE-SAUV","uuid":"C","size":3,"tran":"usb","model":null,"mountpoints":[null]},
      {"path":"/dev/sr0","type":"rom","fstype":"iso9660","label":null,"uuid":"R","size":3,"tran":"usb","model":null,"mountpoints":[null]}]}"#;

    #[test]
    fn seules_les_cles_usb() {
        let d = analyser(LSBLK).unwrap();
        assert_eq!(d.len(), 2);
        let v = volumes(&d, &["C".into()]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].path, "/dev/sdb1");
        assert_eq!(d[0].libelle(), "/dev/sdb  16,0 Go  Cruzer");
        assert!(!d[0].monte());
    }

    #[test]
    fn chemins_sur_la_cle() {
        assert!(relatif("a/b.pem").is_ok());
        assert!(relatif("").is_ok(), "racine de la clé");
        for x in ["../x", "/etc", "a/../../b"] {
            assert!(relatif(x).is_err(), "{x}");
        }
        assert!(source("relatif.pem", None).is_err());
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, "abc").unwrap();
        let f = f.to_str().unwrap();
        assert_eq!(texte(f, None, 3).unwrap(), "abc");
        assert!(texte(f, None, 2).is_err());
        assert!(texte(d.path().to_str().unwrap(), None, 9).is_err());
    }
}
