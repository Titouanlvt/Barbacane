//! Paquets de mise à jour hors ligne `*.bcu` (tar.zst) signés par minisign
//! (`*.bcu.minisig`).
//!
//! Contenu du paquet :
//! ```text
//! manifest.json   {"format":1 ou 2,"version":N,"date":"…","files":{"chemin":"sha256",…}}
//! clamav/*.cvd|cld|cud   signatures ClamAV
//! yara/*.yar|yara        règles YARA
//! listes/images-officielles.sha256  images officielles (ISO, IMG, WIM) reconnues sans extraction
//! listes/fichiers-autorises.sha256  fichiers copiés sans analyse, par empreinte exacte
//! debs/*.deb             paquets Debian (OS, usbsas, Barbacane)
//! cles/maj.pub           (facultatif) nouvelle clé publique de signature
//! ```
//! Format 2 (v2.12.0) : paquets Debian calculés depuis l'ISO, sans connaître la borne ; elle ne met à
//! jour que ce qu'elle a déjà. Une borne plus ancienne, qui installerait tout, refuse ce format.
//! Ordre : signature du fichier entier → version strictement supérieure à la
//! version installée (anti-retour arrière) → extraction → empreintes du
//! manifeste → application (sauvegarde puis remplacement ; restauration si
//! une étape échoue).

use crate::Ctx;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub version: u64,
    pub date: String,
    pub files: BTreeMap<String, String>,
}

pub struct Outcome {
    pub version: u64,
    pub report: String,
    pub reboot: bool,
}

/// Trouve le paquet le plus récent (nom) et sa signature dans `dir`.
pub fn find(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "bcu"))
        .collect();
    found.sort();
    let pkg = found
        .pop()
        .context("aucun paquet *.bcu trouvé sur la clé")?;
    let sig = PathBuf::from(format!("{}.minisig", pkg.display()));
    if !sig.is_file() {
        bail!(
            "signature {} absente",
            sig.file_name().unwrap_or_default().to_string_lossy()
        );
    }
    Ok((pkg, sig))
}

/// Vérifie la signature minisign du fichier entier (en flux).
pub fn verify_signature(pubkey: &Path, pkg: &Path, sig: &Path) -> Result<()> {
    let pk = minisign_verify::PublicKey::from_file(pubkey)
        .map_err(|e| anyhow::anyhow!("clé publique : {e}"))?;
    let sig = minisign_verify::Signature::from_file(sig)
        .map_err(|e| anyhow::anyhow!("signature illisible : {e}"))?;
    let mut v = pk
        .verify_stream(&sig)
        .map_err(|_| anyhow::anyhow!("signature invalide (clé de signature inconnue)"))?;
    let mut f = std::fs::File::open(pkg)?;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        v.update(&buf[..n]);
    }
    v.finalize()
        .map_err(|_| anyhow::anyhow!("signature invalide : paquet modifié ou corrompu"))
}

fn sha256(p: &Path) -> Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Extrait le paquet (déjà authentifié) et contrôle le manifeste.
pub fn unpack(pkg: &Path, dst: &Path) -> Result<Manifest> {
    let dec = zstd::Decoder::new(std::fs::File::open(pkg)?)?;
    let mut ar = tar::Archive::new(dec);
    ar.set_preserve_permissions(false);
    ar.set_unpack_xattrs(false);
    for e in ar.entries()? {
        let mut e = e?;
        let path = e.path()?.into_owned();
        if path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            bail!("chemin interdit dans le paquet : {}", path.display());
        }
        match e.header().entry_type() {
            tar::EntryType::Regular | tar::EntryType::Directory => {
                e.unpack_in(dst)?;
            }
            t => bail!(
                "type d'entrée interdit dans le paquet ({t:?}) : {}",
                path.display()
            ),
        }
    }
    let m: Manifest = serde_json::from_slice(
        &std::fs::read(dst.join("manifest.json")).context("manifest.json absent")?,
    )
    .context("manifest.json invalide")?;
    if !(1..=2).contains(&m.format) {
        bail!("format de paquet {} non pris en charge", m.format);
    }
    for (rel, want) in &m.files {
        let p = dst.join(rel);
        if !p.is_file() {
            bail!("fichier annoncé absent : {rel}");
        }
        if &sha256(&p)? != want {
            bail!("empreinte incorrecte : {rel}");
        }
    }
    // Rien d'autre que le manifeste et les fichiers listés.
    for dir in ["clamav", "yara", "listes", "debs", "cles"] {
        if let Ok(rd) = std::fs::read_dir(dst.join(dir)) {
            for e in rd {
                let rel = format!("{dir}/{}", e?.file_name().to_string_lossy());
                if !m.files.contains_key(&rel) {
                    bail!("fichier non listé dans le manifeste : {rel}");
                }
            }
        }
    }
    Ok(m)
}

fn files_in(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    v.retain(|p| {
        p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.contains(&e))
    });
    v.sort();
    v
}

/// Copie `src` vers `dir` en gardant une sauvegarde du contenu actuel dans `backup`.
fn replace_dir(files: &[PathBuf], dir: &Path, backup: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let _ = std::fs::remove_dir_all(backup);
    std::fs::create_dir_all(backup)?;
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_file() {
            std::fs::copy(&p, backup.join(p.file_name().unwrap()))?;
        }
    }
    for f in files {
        let tmp = dir.join(format!(".{}.tmp", f.file_name().unwrap().to_string_lossy()));
        std::fs::copy(f, &tmp)?;
        std::fs::rename(&tmp, dir.join(f.file_name().unwrap()))?;
    }
    Ok(())
}

fn restore_dir(dir: &Path, backup: &Path) -> Result<()> {
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_file() && !backup.join(p.file_name().unwrap()).exists() {
            std::fs::remove_file(&p)?;
        }
    }
    for e in std::fs::read_dir(backup)? {
        let p = e?.path();
        std::fs::copy(&p, dir.join(p.file_name().unwrap()))?;
    }
    Ok(())
}

/// Installation hors ligne : uniquement les paquets fournis, aucune source réseau (listes de
/// sources vidées). Pas de « --no-download » : avec des .deb locaux qui MONTENT de version, apt
/// échoue alors (« Internal Error, Pathname to install is not absolute », reproduit au lab le 18/11).
///
/// apt tourne dans une unité systemd À PART (`systemd-run --wait`), pas sous admind :
/// - admind est confiné (`ProtectKernelModules=yes` masque /usr/lib/modules) ; un
///   `update-initramfs` déclenché par un paquet y produisait un initramfs SANS pilotes de disque,
///   et la borne ne redémarrait plus (lab 18/11) ;
/// - un script de paquet qui arrête ou redémarre admind ne tue plus apt en pleine installation.
///
/// `present_seulement` (format 2) : met à jour les paquets déjà installés et ajoute leurs nouvelles
/// dépendances, rien d'autre.
pub(crate) fn apt_install_argv(debs: &[PathBuf], present_seulement: bool) -> Vec<String> {
    let mut argv: Vec<String> = [
        "systemd-run",
        "--wait",
        "--pipe",
        "--collect",
        "--quiet",
        "--unit=barbacane-maj-paquets",
        "--setenv=DEBIAN_FRONTEND=noninteractive",
        "apt-get",
        "install",
        "-y",
        // Fichiers de configuration modifiés sur la borne (ex. /etc/usbsas/config.toml) : garder
        // la version locale, sans question (dpkg échouait sans terminal, v2.0.3).
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        "Dir::Etc::SourceList=/dev/null",
        "-o",
        "Dir::Etc::SourceParts=/dev/null",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if present_seulement {
        argv.extend(["--only-upgrade", "--no-install-recommends"].map(String::from));
    }
    argv.extend(debs.iter().map(|d| d.display().to_string()));
    argv
}

/// Seuls paquets nouveaux qu'une borne accepte d'ajouter : barbacane-badge et ce qu'il demande.
const PAQUETS_BADGE: &str = include_str!("../../../systeme/badge/paquets.txt");

/// Composants du badge, si le paquet les apporte tous.
pub(crate) fn debs_badge(debs: &[PathBuf]) -> Option<Vec<PathBuf>> {
    std::iter::once("barbacane-badge")
        .chain(PAQUETS_BADGE.lines().filter(|l| !l.starts_with('#')))
        .map(|nom| {
            debs.iter()
                .find(|d| {
                    d.file_name()
                        .and_then(|f| f.to_str())
                        .and_then(|f| f.split_once('_'))
                        .is_some_and(|(n, _)| n == nom)
                })
                .cloned()
        })
        .collect()
}

fn installer(ctx: &Ctx, debs: &[PathBuf], present_seulement: bool) -> Result<()> {
    let argv = apt_install_argv(debs, present_seulement);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    if let Err(e) = ctx.run(&argv) {
        // Même raison que pour apt : hors du confinement d'admind (initramfs).
        let _ = ctx.run(&[
            "systemd-run",
            "--wait",
            "--pipe",
            "--collect",
            "--quiet",
            "--unit=barbacane-maj-dpkg",
            "dpkg",
            "--configure",
            "-a",
        ]);
        return Err(e);
    }
    Ok(())
}

pub fn apply(ctx: &Ctx) -> Result<Outcome> {
    apply_from(ctx, &ctx.conf.import_dir, None)
}

/// Même chaîne que pour une clé USB, depuis `dir`. `attendue` (paquet relayé par le serveur) :
/// la version du manifeste (signé) doit être exactement celle annoncée.
pub fn apply_from(ctx: &Ctx, dir: &Path, attendue: Option<u64>) -> Result<Outcome> {
    let c = &ctx.conf;
    let (pkg, sig) = find(dir)?;
    verify_signature(&c.update_pubkey, &pkg, &sig)?;
    let work = tempfile::Builder::new()
        .prefix("maj-")
        .tempdir_in(&c.state_dir)?;
    let m = unpack(&pkg, work.path())?;
    if let Some(v) = attendue
        && m.version != v
    {
        bail!(
            "paquet version {} refusé : le serveur annonçait la version {v}",
            m.version
        );
    }
    let current = ctx.update_version();
    if m.version <= current {
        bail!(
            "paquet version {} refusé : version installée {current} (retour arrière interdit)",
            m.version
        );
    }
    let mut report = format!(
        "Paquet de mise à jour version {} du {}\n",
        m.version, m.date
    );
    let backup = c.state_dir.join("sauvegarde");
    let clam = files_in(
        &work.path().join("clamav"),
        &["cvd", "cld", "cud", "ign2", "ftm"],
    );
    let yara = files_in(&work.path().join("yara"), &["yar", "yara"]);
    let debs = files_in(&work.path().join("debs"), &["deb"]);
    let listes = files_in(&work.path().join("listes"), &["sha256"]);

    let mut done_clam = false;
    let mut done_yara = false;
    let mut done_listes = false;
    let res: Result<()> = (|| {
        if !clam.is_empty() {
            replace_dir(&clam, &c.clamav_dir, &backup.join("clamav"))?;
            done_clam = true;
            ctx.run(&["systemctl", "restart", "clamav-daemon"])?;
            report += &format!("- signatures ClamAV : {} fichier(s)\n", clam.len());
        }
        if !yara.is_empty() {
            replace_dir(&yara, &c.yara_dir, &backup.join("yara"))?;
            done_yara = true;
            // Les règles livrées remplacent toutes les autres : une règle fautive doit pouvoir partir.
            for p in files_in(&c.yara_dir, &["yar", "yara"]) {
                if !yara.iter().any(|f| f.file_name() == p.file_name()) {
                    std::fs::remove_file(&p)?;
                }
            }
            report += &format!(
                "- règles YARA : {} fichier(s) (remplacent les précédentes)\n",
                yara.len()
            );
        }
        if !listes.is_empty() {
            for l in &listes {
                verifier_liste(l)?;
            }
            replace_dir(&listes, &c.listes_dir, &backup.join("listes"))?;
            done_listes = true;
            for l in &listes {
                let n = compter_lignes(l);
                report += &if est_liste_fichiers(l) {
                    format!(
                        "- fichiers autorisés sans analyse : {n} (remplace la liste précédente)\n"
                    )
                } else {
                    format!("- liste d'images officielles : {n} image(s)\n")
                };
            }
        }
        if done_clam || done_yara || done_listes {
            ctx.run(&["systemctl", "restart", "barbacane-analyzer"])?;
        }
        Ok(())
    })();
    if let Err(e) = res {
        // Retour arrière des signatures et règles.
        if done_clam {
            let _ = restore_dir(&c.clamav_dir, &backup.join("clamav"));
        }
        if done_yara {
            let _ = restore_dir(&c.yara_dir, &backup.join("yara"));
        }
        if done_listes {
            let _ = restore_dir(&c.listes_dir, &backup.join("listes"));
        }
        let _ = ctx.run(&["systemctl", "restart", "clamav-daemon"]);
        let _ = ctx.run(&["systemctl", "restart", "barbacane-analyzer"]);
        bail!("échec de l'application, signatures et règles restaurées : {e:#}");
    }
    let mut reboot = false;
    if !debs.is_empty() {
        if let Err(e) = installer(ctx, &debs, m.format == 2) {
            bail!(
                "échec de l'installation des paquets Debian ({e:#}). Signatures et règles déjà appliquées ; \
                 version du paquet non enregistrée : réappliquez un paquet corrigé."
            );
        }
        report += &format!("- paquets Debian : {} fourni(s), appliqué(s)\n", debs.len());
        // À part : un badge impossible à installer ne fait jamais échouer la mise à jour.
        if ctx.borne_autonome().is_ok()
            && !ctx.badge_installe()
            && let Some(badge) = debs_badge(&debs)
        {
            report += &match installer(ctx, &badge, false) {
                Ok(()) => "- lecture des badges : composants ajoutés, option décochée\n".into(),
                Err(e) => format!("- lecture des badges NON ajoutée : {e:#}\n"),
            };
        }
        reboot = true;
    }
    // Rotation de la clé de signature : la nouvelle clé publique arrive signée par l'ancienne.
    let newkey = work.path().join("cles/maj.pub");
    if newkey.is_file() {
        minisign_verify::PublicKey::from_file(&newkey)
            .map_err(|e| anyhow::anyhow!("nouvelle clé publique invalide : {e}"))?;
        let tmp = c.update_pubkey.with_extension("pub.tmp");
        std::fs::copy(&newkey, &tmp)?;
        std::fs::rename(&tmp, &c.update_pubkey)?;
        report += "- clé de signature des mises à jour remplacée\n";
    }
    ctx.set_update_version(m.version)?;
    let _ = std::fs::remove_file(&pkg);
    let _ = std::fs::remove_file(&sig);
    if reboot {
        report += "Redémarrage nécessaire pour terminer la mise à jour.\n";
    }
    Ok(Outcome {
        version: m.version,
        report,
        reboot,
    })
}

fn est_liste_fichiers(p: &Path) -> bool {
    p.file_name()
        .is_some_and(|n| n == "fichiers-autorises.sha256")
}

/// Liste signée (images officielles, fichiers autorisés) : une ligne « <sha256 hexadécimal> [<taille>] <nom> » par image, rien d'autre.
fn verifier_liste(p: &Path) -> Result<()> {
    let texte = std::fs::read_to_string(p).with_context(|| format!("{}", p.display()))?;
    for (i, l) in texte.lines().enumerate() {
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        let (h, nom) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) || nom.trim().is_empty() {
            bail!(
                "{}, ligne {} invalide",
                if est_liste_fichiers(p) {
                    "liste des fichiers autorisés"
                } else {
                    "liste d'images officielles"
                },
                i + 1
            );
        }
    }
    Ok(())
}

pub(crate) fn compter_lignes(p: &Path) -> usize {
    std::fs::read_to_string(p)
        .map(|t| {
            t.lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                .count()
        })
        .unwrap_or(0)
}
