//! Clé inconnue vue par l'analyseur : noms et contenus choisis par le fuzzer, envoyés dans un tar
//! comme le fait usbsas, analysés, préparés pour la clé de sortie, puis mis dans le rapport.
//!
//! Entrée : octet 0 = code de sortie de 7-Zip ; puis des fichiers séparés par l'octet 0xFF, chacun
//! `nom NUL contenu`. Le premier contenu sert aussi de messages de 7-Zip.
//!
//! En plus des paniques, la cible vérifie que :
//! - un fichier infecté ou non analysable n'est jamais préparé pour la sortie, un fichier sain l'est ;
//! - rien n'est écrit hors du dossier de préparation, aucun nom de sortie n'en écrase un autre ;
//! - un nom de fichier n'ajoute aucune ligne au rapport ;
//! - 7-Zip en erreur sur autre chose qu'un lien ignoré : l'archive n'est jamais acceptée.

use crate::{av, config, extract, job, report, scan, stage};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

pub const GRAINES: &[&[u8]] = &[
    b"\x02a.txt\0ERROR: Dangerous link path was ignored : a/b : ../c\n\xffdir/B.txt\0Vx\xffdir/b.TXT\0ok",
    b"\x02a\0ERROR: Dangerous link via another link was ignored : c : b\n\xffb\0x",
    b"\x02a\0ERROR: Unsupported Method : x\n\xff../b\0x",
    b"\x00A/x\0PK\x03\x04zip\xffa/X\0y\xffa\0z\xffx (2)\0E",
    b"\x02x\n  [OK] y\0V\xff\xe2\x80\xae.exe\0MZ",
];

const LIENS: [&str; 2] = [
    "ERROR: Dangerous link path was ignored : ",
    "ERROR: Dangerous link via another link was ignored : ",
];

pub fn run(data: &[u8]) {
    let Some((&code, reste)) = data.split_first() else {
        return;
    };
    let fichiers: Vec<(&[u8], &[u8])> = reste
        .split(|b| *b == 0xFF)
        .take(32)
        .filter_map(|f| {
            let i = f.iter().position(|b| *b == 0)?;
            // usbsas n'envoie que des noms UTF-8 valides
            std::str::from_utf8(&f[..i]).ok()?;
            Some((&f[..i], &f[i + 1..]))
        })
        .collect();
    if let Some((_, messages)) = fichiers.first() {
        sept_zip(code.into(), &String::from_utf8_lossy(messages));
    }
    transfert(&fichiers);
}

fn sept_zip(code: i32, messages: &str) {
    let r = extract::interpreter(Some(code), messages);
    if matches!(r, Ok(extract::Outcome::Ok)) && code != 0 {
        assert_eq!(code, 2);
        assert!(
            messages
                .lines()
                .all(|l| !l.contains("ERROR") || LIENS.iter().any(|d| l.starts_with(d))),
            "erreur de 7-Zip acceptée"
        );
    }
}

fn transfert(fichiers: &[(&[u8], &[u8])]) {
    let racine = tempfile::tempdir_in("/dev/shm").unwrap();
    let tar_path = racine.path().join("bundle.tar");
    let mut b = tar::Builder::new(std::fs::File::create(&tar_path).unwrap());
    // Même écriture que `usbsas-files2tar` (`TarWriter::newfile`), qui refuse aussi « .. »
    let fichiers: Vec<_> = fichiers
        .iter()
        .filter(|(nom, contenu)| {
            let nom = std::str::from_utf8(nom).unwrap().trim_start_matches('/');
            let mut composants = Path::new(nom).components();
            if composants.clone().any(|c| c == Component::ParentDir)
                || !composants.any(|c| matches!(c, Component::Normal(_)))
            {
                return false;
            }
            let mut h = tar::Header::new_ustar();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(contenu.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(0);
            b.append_data(&mut h, Path::new(&format!("data/{nom}")), *contenu)
                .is_ok()
        })
        .collect();
    b.finish().unwrap();
    drop(b);

    let work = tempfile::Builder::new().tempdir_in(racine.path()).unwrap();
    let job = job::Job::new("essai", work);
    let entrees = scan::Scanner {
        engines: &av::Engines,
        // Aucun 7-Zip : toute archive reconnue doit être refusée
        extractor: &extract::Extractor {
            seven_zip: PathBuf::from("/inexistant"),
            bwrap: None,
            timeout: Duration::from_secs(1),
            memory: 1 << 30,
        },
        limits: &config::Limits::default(),
        job: &job,
        work: job.work.path().to_path_buf(),
        import: None,
        officielles: Default::default(),
        autorises: Default::default(),
        second: None,
    }
    .run(&tar_path)
    .expect("tar valide");
    assert_eq!(
        entrees.len(),
        fichiers.len(),
        "fichiers non analysés : {:?}",
        entrees.iter().map(|e| &e.path).collect::<Vec<_>>()
    );

    let mut sains = 0;
    for (e, (_, contenu)) in entrees.iter().zip(&fichiers) {
        let refuse =
            matches!(contenu.first(), Some(b'V' | b'E')) || extract::sniff(&e.local).is_some();
        assert_eq!(e.output.is_none(), refuse, "verdict de {:?}", e.path);
        sains += usize::from(!refuse);
    }
    let n = entrees.len();
    let mut s = job.lock();
    s.entries = entrees;
    s.status = job::Status::Scanned;
    let texte = report::text(&job, &s, "clé d'essai");
    let lignes = |debut: &str| texte.lines().filter(|l| l.starts_with(debut)).count();
    assert_eq!(lignes("  [OK]"), sains, "ligne ajoutée au rapport");
    assert_eq!(lignes("  [REFUSÉ]"), n - sains, "ligne ajoutée au rapport");
    let html = report::html(&job, &s, "clé d'essai");
    assert_eq!(html.matches("<tr><td>").count(), n, "HTML injecté");
    report::usbsas(&job, &s);
    report::detailed(&job, &s);
    drop(s);

    let sortie = racine.path().join("sortie");
    let Ok(plan) = stage::plan(&job, "clé d'essai") else {
        return; // chemin dangereux : tout le transfert est refusé
    };
    let mut vus = HashSet::new();
    for (rel, _) in &plan {
        assert!(rel.components().all(|c| matches!(c, Component::Normal(_))));
        assert!(
            vus.insert(rel.to_string_lossy().to_lowercase()),
            "nom de sortie en double : {rel:?}"
        );
    }
    if let Ok(ecrits) = stage::stage(&sortie, &job, "clé d'essai") {
        assert_eq!(ecrits, sains);
        assert_eq!(compter(&sortie), sains + 2, "fichiers écrasés");
    }
}

fn compter(d: &Path) -> usize {
    std::fs::read_dir(d)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                compter(&e.path())
            } else {
                1
            }
        })
        .sum()
}

#[cfg(test)]
mod tests {
    #[test]
    fn graines() {
        for g in super::GRAINES {
            super::run(g);
        }
    }
}
