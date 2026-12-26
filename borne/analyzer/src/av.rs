//! Moteurs d'analyse : ClamAV (clamd, INSTREAM) et YARA (yara-x).

use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

/// Résultat d'un moteur sur un fichier.
pub enum Detection {
    Clean,
    Found {
        engine: &'static str,
        name: String,
    },
    /// Une limite de ClamAV l'a arrêté avant la fin : ni sain, ni menace. Porte la raison du refus.
    Incomplet(String),
}

/// « Heuristics.Limits.Exceeded.MaxRecursion » est une limite de `clamd.conf`, pas une signature de virus.
fn limite_clamav(nom: &str) -> Option<String> {
    let limite = nom.strip_prefix("Heuristics.Limits.Exceeded")?;
    let limite = limite.trim_start_matches('.');
    let cause = match limite {
        "MaxRecursion" => "trop d'éléments imbriqués les uns dans les autres",
        "MaxScanTime" => "analyse trop longue",
        "MaxFiles" => "trop de fichiers à l'intérieur",
        "MaxFileSize" | "MaxScanSize" => "contenu trop volumineux",
        _ => "limite de l'antivirus atteinte",
    };
    Some(format!(
        "fichier impossible à analyser entièrement : {cause} (ClamAV, {limite})"
    ))
}

/// Taille au-delà de laquelle ClamAV refuse d'analyser un fichier (2 Gio - 1).
pub const CLAMAV_TAILLE_MAX: u64 = (2 << 30) - 1;

pub struct Engines {
    clamd_socket: PathBuf,
    yara: Option<yara_x::Rules>,
}

impl Engines {
    pub fn new(clamd_socket: PathBuf, yara_dir: Option<&Path>) -> Result<Self> {
        let yara = match yara_dir {
            // Le dossier existe toujours ; vide, il ne fait pas un moteur de plus.
            Some(dir) if dir.is_dir() => Some(compile_yara(dir)?).filter(|r| r.iter().len() > 0),
            _ => None,
        };
        Ok(Engines { clamd_socket, yara })
    }

    /// Version ClamAV : (moteur, version base, date base).
    pub fn clamav_version(&self) -> Result<(String, String, String)> {
        let rep = self.clamd(b"zVERSION\0", None)?;
        let mut it = rep.split('/');
        Ok((
            it.next().unwrap_or_default().to_string(),
            it.next().unwrap_or_default().to_string(),
            it.next().unwrap_or_default().to_string(),
        ))
    }

    /// Règles YARA chargées ; 0 : YARA ne passe pas.
    pub fn yara_rules(&self) -> usize {
        self.yara.as_ref().map_or(0, |r| r.iter().len())
    }

    /// Analyse un fichier. Toute erreur de moteur remonte : l'appelant refuse le fichier.
    pub fn scan(&self, path: &Path) -> Result<Detection> {
        // ClamAV n'analyse pas un fichier de 2 Gio ou plus (limite du moteur) : clamd coupait la
        // connexion (« Broken pipe »). Les conteneurs (ISO, WIM, archives) sont ouverts avant
        // d'arriver ici ; un fichier simple de cette taille est refusé avec une raison claire.
        let taille = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if taille >= CLAMAV_TAILLE_MAX {
            bail!(
                "fichier trop volumineux pour l'antivirus (2 Go maximum par fichier, hors archives)"
            );
        }
        let rep = self.clamd(b"zINSTREAM\0", Some(path))?;
        // Réponse : "stream: OK" ou "stream: <signature> FOUND" ou "... ERROR"
        let rep = rep.strip_prefix("stream: ").unwrap_or(&rep);
        let nom = rep.strip_suffix(" FOUND");
        let incomplet = nom.and_then(limite_clamav);
        if let Some(name) = nom
            && incomplet.is_none()
        {
            return Ok(Detection::Found {
                engine: "ClamAV",
                name: name.to_string(),
            });
        }
        if rep != "OK" && incomplet.is_none() {
            bail!("clamd : {rep}");
        }
        if let Some(rules) = &self.yara {
            let mut scanner = yara_x::Scanner::new(rules);
            let results = scanner.scan_file(path).context("yara")?;
            if let Some(rule) = results.matching_rules().next() {
                return Ok(Detection::Found {
                    engine: "YARA",
                    name: rule.identifier().to_string(),
                });
            }
        }
        Ok(incomplet.map_or(Detection::Clean, Detection::Incomplet))
    }

    fn clamd(&self, cmd: &[u8], stream: Option<&Path>) -> Result<String> {
        let mut sock = UnixStream::connect(&self.clamd_socket)
            .with_context(|| format!("connexion à clamd ({})", self.clamd_socket.display()))?;
        sock.write_all(cmd)?;
        if let Some(path) = stream {
            let mut f = File::open(path)?;
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                sock.write_all(&(n as u32).to_be_bytes())?;
                sock.write_all(&buf[..n])?;
            }
            sock.write_all(&0u32.to_be_bytes())?;
        }
        let mut rep = Vec::new();
        sock.read_to_end(&mut rep)?;
        Ok(String::from_utf8_lossy(&rep)
            .trim_end_matches(['\0', '\n'])
            .to_string())
    }
}

fn compile_yara(dir: &Path) -> Result<yara_x::Rules> {
    let mut compiler = yara_x::Compiler::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yar" | "yara")))
        .collect();
    entries.sort();
    let mut ok = 0;
    for p in entries {
        let src = match std::fs::read_to_string(&p) {
            Ok(s) => s,
            Err(e) => {
                log::warn!("règles YARA {} ignorées : {e}", p.display());
                continue;
            }
        };
        // Un espace de noms par fichier : une règle invalide n'écarte que son fichier.
        compiler.new_namespace(&p.file_stem().unwrap_or_default().to_string_lossy());
        match compiler.add_source(src.as_str()) {
            Ok(_) => ok += 1,
            Err(e) => log::warn!("règles YARA {} ignorées : {e}", p.display()),
        }
    }
    log::info!("{ok} fichier(s) de règles YARA chargé(s)");
    Ok(compiler.build())
}

#[cfg(test)]
mod tests {
    use super::Detection;

    /// Résultat de `scan` quand clamd répond `reponse`, avec une règle YARA qui reconnaît « VIRUS ».
    fn avis(reponse: &'static str, contenu: &str) -> anyhow::Result<Detection> {
        use std::io::{Read, Write};
        let d = tempfile::tempdir().unwrap();
        let regle = "rule r { strings: $x = \"VIRUS\" condition: $x }";
        std::fs::write(d.path().join("r.yar"), regle).unwrap();
        std::fs::write(d.path().join("f"), contenu).unwrap();
        let sock = d.path().join("s");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let clamd = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut recu = Vec::new();
            let mut b = [0; 512];
            while !recu.ends_with(&[0; 4]) {
                let n = c.read(&mut b).unwrap();
                recu.extend_from_slice(&b[..n]);
            }
            c.write_all(reponse.as_bytes()).unwrap();
        });
        let r = super::Engines::new(sock, Some(d.path())).unwrap();
        let r = r.scan(&d.path().join("f"));
        clamd.join().unwrap();
        r
    }

    #[test]
    fn limite_de_clamav_n_est_pas_une_menace() {
        let limite = "stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND\0";
        let Ok(Detection::Incomplet(r)) = avis(limite, "sain") else {
            panic!("une limite doit refuser le fichier sans le dire infecté");
        };
        assert!(r.contains("impossible à analyser entièrement") && r.contains("MaxRecursion"));
        // YARA passe quand même : une vraie menace reste annoncée comme telle.
        assert!(matches!(
            avis(limite, "VIRUS"),
            Ok(Detection::Found { engine: "YARA", .. })
        ));
        for vraie in [
            "stream: Eicar-Test FOUND\0",
            "stream: Heuristics.Phishing.Email FOUND\0",
        ] {
            assert!(matches!(
                avis(vraie, "x"),
                Ok(Detection::Found {
                    engine: "ClamAV",
                    ..
                })
            ));
        }
        assert!(avis("INSTREAM size limit exceeded. ERROR\0", "x").is_err());
        assert!(matches!(avis("stream: OK\0", "x"), Ok(Detection::Clean)));
    }

    #[test]
    fn sans_regle_yara_n_est_pas_annonce() {
        let d = tempfile::tempdir().unwrap();
        let regles = || {
            super::Engines::new("/x".into(), Some(d.path()))
                .unwrap()
                .yara_rules()
        };
        assert_eq!(regles(), 0, "dossier vide, comme sur une borne neuve");
        std::fs::write(d.path().join("a.yar"), "// rien\n").unwrap();
        std::fs::write(d.path().join("b.yar"), "rule b { invalide }").unwrap();
        assert_eq!(regles(), 0);
        std::fs::write(d.path().join("c.yar"), "rule c { condition: false }").unwrap();
        assert_eq!(regles(), 1);
    }

    #[test]
    fn regle_invalide_ignoree() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("a.yar"),
            "rule a { strings: $x = \"ABC\" condition: $x }",
        )
        .unwrap();
        std::fs::write(
            d.path().join("b.yar"),
            "rule b { condition: filename == \"x\" }",
        )
        .unwrap();
        let rules = super::compile_yara(d.path()).unwrap();
        let mut sc = yara_x::Scanner::new(&rules);
        assert_eq!(sc.scan(b"xxABCxx").unwrap().matching_rules().count(), 1);
    }
}
