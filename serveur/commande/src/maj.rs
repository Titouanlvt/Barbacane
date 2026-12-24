//! Mise à jour du serveur demandée depuis la Console. Tout ce qui vient de la Console est recopié
//! dans un dossier de root avant d'être contrôlé : elle ne peut plus le changer ensuite.

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use barbacane_passerelle::maj_serveur::{EtatMaj, Paquet, Resultat, SIGNATURE_MAX, TAILLE_MAX};
use barbacane_passerelle::outils::{ecrire_atomique, maintenant};
use serde_json::{Value, json};

use crate::outils::{DONNEES, REGISTRE, lancer, lire, registre};

const COPIE: &str = "/var/cache/barbacane-serveur";
const OUTIL: &str = "barbacane-maj-serveur";

fn chemin() -> PathBuf {
    Path::new(DONNEES).join("maj-console.json")
}

pub fn memoire() -> EtatMaj {
    std::fs::read(chemin())
        .ok()
        .and_then(|o| serde_json::from_slice(&o).ok())
        .unwrap_or_default()
}

fn ecrire(e: &EtatMaj) -> Result<()> {
    ecrire_atomique(&chemin(), &serde_json::to_vec_pretty(e)?)?;
    crate::etat::publier().map(drop)
}

/// Recopie un fichier déposé par la Console, sans suivre de lien.
fn recopier(nom: &str, max: u64) -> Result<PathBuf> {
    let origine = Path::new(REGISTRE).join("serveur/depot").join(nom);
    let source = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&origine)
        .with_context(|| format!("dépôt {nom}"))?;
    if !source.metadata()?.is_file() {
        bail!("dépôt {nom} : fichier attendu");
    }
    let cible = Path::new(COPIE).join(nom);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&cible)?;
    if std::io::copy(&mut source.take(max + 1), &mut f)? > max {
        bail!("dépôt {nom} : trop gros");
    }
    f.flush()?;
    f.sync_all()?;
    Ok(cible)
}

fn sha256(f: &Path) -> Result<String> {
    let t = lancer(&["sha256sum", "--", &f.to_string_lossy()], None)?;
    Ok(t.get(..64).context("sha256sum")?.to_owned())
}

/// Champs du compte rendu de `barbacane-maj-serveur manifeste`.
fn manifeste(paquet: &Path) -> Result<Paquet> {
    let t = lancer(&[OUTIL, "manifeste", &paquet.to_string_lossy()], None)?;
    let v: Value = serde_json::from_str(t.trim()).context("compte rendu du paquet illisible")?;
    Ok(Paquet {
        sha256: sha256(paquet)?,
        logiciel: v["logiciel"].as_str().unwrap_or_default().into(),
        version: v["version"].as_u64().unwrap_or_default(),
        date: v["date"].as_str().unwrap_or_default().into(),
        octets: std::fs::metadata(paquet)?.len(),
    })
}

/// (root) Un paquet vient d'être déposé : copie, contrôle de la signature, compte rendu.
pub fn controler_depot() -> Result<Value> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(COPIE)?;
    let mut e = memoire();
    if e.en_cours {
        bail!("une mise à jour est en cours");
    }
    let r = recopier("paquet.bms.minisig", SIGNATURE_MAX)
        .and_then(|_| recopier("paquet.bms", TAILLE_MAX))
        .and_then(|p| manifeste(&p));
    // Contenu déposé par la Console : inutile après la copie, réussie ou non.
    for f in ["paquet.bms", "paquet.bms.minisig"] {
        let f = format!("{REGISTRE}/serveur/depot/{f}");
        let _ = lire(
            &["runuser", "-u", "barbacane-svc", "--", "rm", "-f", &f],
            None,
        );
    }
    (e.paquet, e.refus) = match r {
        Ok(p) => (Some(p), None),
        Err(x) => {
            effacer_copie();
            (None, Some(x.to_string()))
        }
    };
    registre(&[
        "noter",
        if e.paquet.is_some() {
            "maj-serveur-paquet-verifie"
        } else {
            "maj-serveur-paquet-refuse"
        },
    ])?;
    ecrire(&e)?;
    Ok(json!(e))
}

fn effacer_copie() {
    for f in ["paquet.bms", "paquet.bms.minisig"] {
        let _ = std::fs::remove_file(Path::new(COPIE).join(f));
    }
}

/// (root) Applique le paquet demandé par deux administrateurs, s'il est toujours le même.
pub fn appliquer_demande() -> Result<Value> {
    let demande = registre(&["maj-serveur-demande"])?;
    let Some(h) = demande["sha256"].as_str() else {
        return Ok(json!({"demande": null}));
    };
    let mut e = memoire();
    let paquet = e
        .paquet
        .clone()
        .filter(|p| p.sha256 == h)
        .context("la demande ne vise pas le paquet vérifié")?;
    let copie = Path::new(COPIE).join("paquet.bms");
    if sha256(&copie)? != h {
        bail!("le paquet a changé depuis sa vérification");
    }
    e.en_cours = true;
    e.resultat = None;
    ecrire(&e)?;
    let s = lire(&[OUTIL, "appliquer", &copie.to_string_lossy()], None);
    let (reussie, texte) = match s {
        Ok(s) if s.code == 0 => (true, s.texte),
        Ok(s) => (
            false,
            if s.erreur.is_empty() {
                s.texte
            } else {
                s.erreur
            },
        ),
        Err(x) => (false, x.to_string()),
    };
    eprintln!("{texte}");
    e.en_cours = false;
    e.paquet = None;
    e.resultat = Some(Resultat {
        le: maintenant(),
        logiciel: paquet.logiciel,
        reussie,
        redemarrer: reussie && texte.contains("REDÉMARRER"),
        detail: if reussie {
            String::new()
        } else {
            texte
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("échec sans message")
                .chars()
                .take(400)
                .collect()
        },
    });
    effacer_copie();
    ecrire(&e)?;
    if !reussie {
        bail!("mise à jour en échec, version précédente gardée");
    }
    Ok(json!(e))
}

/// (root, au démarrage) Une mise à jour coupée par une panne de courant a été annulée par
/// `barbacane-maj-serveur reprendre` : la Console ne doit pas la croire encore en cours.
pub fn reprendre() -> Result<()> {
    let mut e = memoire();
    if !e.en_cours {
        return Ok(());
    }
    let logiciel = e.paquet.take().map(|p| p.logiciel).unwrap_or_default();
    let installe = std::fs::read_to_string("/usr/share/barbacane-serveur/logiciel")
        .map(|s| s.trim() == logiciel)
        .unwrap_or(false);
    e.en_cours = false;
    e.resultat = Some(Resultat {
        le: maintenant(),
        logiciel,
        reussie: installe,
        redemarrer: false,
        detail: if installe {
            String::new()
        } else {
            "interrompue par un arrêt du serveur, version précédente remise en place".into()
        },
    });
    effacer_copie();
    ecrire(&e)
}
