//! Paquet de mise à jour du serveur (`*.bms`, tar.zst) et sa signature (`*.bms.minisig`).
//!
//! ```text
//! manifest.json      voir [`Manifeste`]
//! fichiers.tar       fichiers du serveur (le même que dans l'ISO d'installation)
//! debs/*.deb         (facultatif) paquets Debian
//! iso-bornes/*       (facultatif) ISO des bornes et SHA256SUMS
//! cles/maj-serveur.pub  (facultatif) nouvelle clé publique de signature
//! ```
//! Rien n'est lu dans le paquet avant la vérification de la signature du fichier entier, faite sur
//! la copie que le serveur conserve (pas sur le support, qui pourrait changer entre-temps).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Usage inscrit au manifeste et au commentaire signé : un paquet de borne (`barbacane-maj`) ou un
/// plancher ne peut pas passer pour un paquet du serveur, même signé par erreur avec cette clé.
pub const USAGE: &str = "barbacane-maj-serveur";
pub const TAILLE_MAX: u64 = 8 << 30;
const DECOMPRESSE_MAX: u64 = 12 << 30;
const SIGNATURE_MAX: u64 = 1024;
const MANIFESTE_MAX: u64 = 1 << 20;

/// Version du logiciel « a.b.c ».
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Logiciel(pub u32, pub u32, pub u32);

impl std::str::FromStr for Logiciel {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let v: Vec<u32> = s
            .trim()
            .split('.')
            .map(|x| {
                if x.is_empty() || !x.bytes().all(|c| c.is_ascii_digit()) {
                    bail!("version « {s} » (a.b.c attendu)");
                }
                Ok(x.parse()?)
            })
            .collect::<Result<_>>()?;
        match v[..] {
            [a, b, c] => Ok(Logiciel(a, b, c)),
            _ => bail!("version « {s} » (a.b.c attendu)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifeste {
    pub format: u32,
    pub usage: String,
    /// Numéro croissant (AAAAMMJJHHMM), le même que dans le commentaire signé.
    pub version: u64,
    /// Version du logiciel installé par le paquet (« 2.7.0 »).
    pub logiciel: String,
    /// Identifiant de construction (étiquette des images de conteneurs, « suite-… »).
    pub identifiant: String,
    /// Plus ancienne version depuis laquelle ce paquet s'installe.
    pub depuis_min: String,
    /// Plus ancienne version capable de lire les données écrites par ce paquet : un retour vers
    /// elle garde les données (révocations, comptes, journal) ; en deçà, elles sont restaurées.
    pub donnees_lisibles_depuis: String,
    pub date: String,
    pub fichiers: BTreeMap<String, String>,
}

/// Paquet vérifié : copie signée, contenu extrait.
#[derive(Debug)]
pub struct Paquet {
    pub manifeste: Manifeste,
    pub dossier: PathBuf,
}

fn cle(chemin: &Path) -> Result<minisign_verify::PublicKey> {
    if !chemin.is_file() {
        bail!(
            "clé publique des mises à jour du serveur absente ({}) : « barbacane-maj-serveur cle FICHIER.pub »",
            chemin.display()
        );
    }
    minisign_verify::PublicKey::from_file(chemin)
        .map_err(|e| anyhow::anyhow!("clé publique illisible ({}) : {e}", chemin.display()))
}

pub fn signature_de(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".minisig");
    s.into()
}

/// Copie `source` dans `copie` en vérifiant la signature des octets copiés ; rend la version signée.
pub fn copier_verifie(source: &Path, cle_pub: &Path, copie: &Path) -> Result<u64> {
    let cle = cle(cle_pub)?;
    let mut texte = String::new();
    File::open(signature_de(source))
        .with_context(|| format!("signature {} absente", signature_de(source).display()))?
        .take(SIGNATURE_MAX + 1)
        .read_to_string(&mut texte)
        .context("signature illisible")?;
    if texte.len() as u64 > SIGNATURE_MAX {
        bail!("signature illisible (trop longue)");
    }
    let sig = minisign_verify::Signature::decode(&texte)
        .map_err(|e| anyhow::anyhow!("signature illisible : {e}"))?;
    let mut v = cle
        .verify_stream(&sig)
        .map_err(|_| anyhow::anyhow!("signature invalide : autre clé de signature"))?;
    let mut f = File::open(source).with_context(|| source.display().to_string())?;
    if !f.metadata()?.is_file() {
        bail!("{} : fichier ordinaire attendu", source.display());
    }
    let mut c = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(copie)
        .with_context(|| copie.display().to_string())?;
    let mut tampon = vec![0u8; 1 << 16];
    let mut taille = 0u64;
    loop {
        let n = f.read(&mut tampon)?;
        if n == 0 {
            break;
        }
        taille += n as u64;
        if taille > TAILLE_MAX {
            bail!("paquet trop gros");
        }
        v.update(&tampon[..n]);
        c.write_all(&tampon[..n])?;
    }
    c.sync_all()?;
    v.finalize()
        .map_err(|_| anyhow::anyhow!("signature invalide : paquet modifié ou abîmé"))?;
    // Lu seulement après la vérification, qui couvre aussi le commentaire de confiance.
    sig.trusted_comment()
        .strip_prefix(USAGE)
        .and_then(|r| r.strip_prefix(" version "))
        .filter(|n| (1..=19).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
        .context("ce paquet signé n'est pas une mise à jour du serveur")
}

fn sha256(p: &Path) -> Result<String> {
    let mut f = File::open(p)?;
    let mut h = Sha256::new();
    let mut tampon = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut tampon)?;
        if n == 0 {
            break;
        }
        h.update(&tampon[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Nom relatif sans « . », « .. » ni racine.
fn relatif(p: &Path) -> Result<PathBuf> {
    let mut r = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(x) => r.push(x),
            Component::CurDir => {}
            _ => bail!("chemin interdit dans le paquet : {}", p.display()),
        }
    }
    Ok(r)
}

fn nom_simple(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('.')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+~%:-".contains(&c))
}

/// Emplacements admis dans un paquet.
fn emplacement_admis(r: &str) -> bool {
    match r.split_once('/') {
        None => matches!(r, "manifest.json" | "fichiers.tar"),
        Some(("debs", n)) => nom_simple(n) && n.ends_with(".deb"),
        Some(("iso-bornes", n)) => nom_simple(n) && (n.ends_with(".iso") || n == "SHA256SUMS"),
        Some(("cles", n)) => n == "maj-serveur.pub",
        _ => false,
    }
}

/// Extrait le paquet (déjà authentifié) dans `dst` et contrôle le manifeste, fichier par fichier.
pub fn extraire(copie: &Path, dst: &Path, version_signee: u64) -> Result<Paquet> {
    let flux = zstd::Decoder::new(File::open(copie)?)?.take(DECOMPRESSE_MAX);
    let mut ar = tar::Archive::new(flux);
    for e in ar.entries()? {
        let mut e = e.context("archive illisible")?;
        let r = relatif(&e.path()?)?;
        match e.header().entry_type() {
            tar::EntryType::Directory => continue,
            tar::EntryType::Regular => {}
            t => bail!(
                "type d'entrée interdit dans le paquet ({t:?}) : {}",
                r.display()
            ),
        }
        let nom = r.to_str().context("nom de fichier non UTF-8")?;
        if !emplacement_admis(nom) {
            bail!("fichier inattendu dans le paquet : {nom}");
        }
        let cible = dst.join(&r);
        std::fs::create_dir_all(cible.parent().context("parent")?)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cible)
            .with_context(|| format!("extraction de {nom}"))?;
        std::io::copy(&mut e, &mut f).with_context(|| format!("extraction de {nom}"))?;
    }
    let chemin = dst.join("manifest.json");
    if std::fs::metadata(&chemin)
        .context("manifest.json absent")?
        .len()
        > MANIFESTE_MAX
    {
        bail!("manifest.json trop gros");
    }
    let m: Manifeste =
        serde_json::from_slice(&std::fs::read(&chemin)?).context("manifest.json invalide")?;
    if m.format != 1 || m.usage != USAGE {
        bail!(
            "format ou usage de paquet non pris en charge ({}, {})",
            m.format,
            m.usage
        );
    }
    if m.version != version_signee {
        bail!(
            "version du manifeste ({}) différente de la version signée ({version_signee})",
            m.version
        );
    }
    if !nom_simple(&m.identifiant) || m.identifiant.len() > 64 || m.identifiant.contains(':') {
        bail!("identifiant de construction invalide");
    }
    for v in [&m.logiciel, &m.depuis_min, &m.donnees_lisibles_depuis] {
        v.parse::<Logiciel>()?;
    }
    if !m.fichiers.contains_key("fichiers.tar") {
        bail!("fichiers.tar absent du manifeste");
    }
    for (r, attendu) in &m.fichiers {
        if !emplacement_admis(r) || r == "manifest.json" {
            bail!("fichier inattendu au manifeste : {r}");
        }
        let p = dst.join(r);
        if !p.is_file() {
            bail!("fichier annoncé absent : {r}");
        }
        if &sha256(&p)? != attendu {
            bail!("empreinte incorrecte : {r}");
        }
    }
    for d in ["", "debs", "iso-bornes", "cles"] {
        let Ok(rd) = std::fs::read_dir(dst.join(d)) else {
            continue;
        };
        for e in rd {
            let e = e?;
            if e.file_type()?.is_dir() {
                continue;
            }
            let nom = e.file_name().to_string_lossy().into_owned();
            let r = if d.is_empty() {
                nom
            } else {
                format!("{d}/{nom}")
            };
            if r != "manifest.json" && !m.fichiers.contains_key(&r) {
                bail!("fichier non listé au manifeste : {r}");
            }
        }
    }
    Ok(Paquet {
        manifeste: m,
        dossier: dst.to_path_buf(),
    })
}

/// Fichiers du serveur (`fichiers.tar`) : seulement là où l'ISO en pose, ni lien ni bit setuid.
pub fn liste_fichiers(tar_fichiers: &Path) -> Result<Vec<String>> {
    const ADMIS: [&str; 3] = ["etc/", "usr/local/", "usr/share/barbacane-serveur/"];
    let mut ar = tar::Archive::new(File::open(tar_fichiers)?);
    let mut liste = Vec::new();
    for e in ar.entries()? {
        let e = e?;
        let r = relatif(&e.path()?)?;
        match e.header().entry_type() {
            tar::EntryType::Directory => continue,
            tar::EntryType::Regular => {}
            t => bail!("fichiers.tar : type interdit ({t:?}) : {}", r.display()),
        }
        if e.header().mode()? & 0o7022 != 0 {
            bail!("fichiers.tar : droits interdits : {}", r.display());
        }
        let nom = r.to_str().context("nom non UTF-8")?.to_string();
        if nom.contains('\n') || !ADMIS.iter().any(|a| nom.starts_with(a)) {
            bail!("fichiers.tar : emplacement interdit : {nom}");
        }
        liste.push(nom);
    }
    if liste.is_empty() {
        bail!("fichiers.tar vide");
    }
    liste.sort();
    Ok(liste)
}
