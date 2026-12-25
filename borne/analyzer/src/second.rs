//! Deuxième antivirus, au choix de l'organisme : tout moteur Linux qui analyse un dossier en ligne
//! de commande et répond par son code de sortie. Aucun n'est livré avec Barbacane.
//!
//! Il passe après ClamAV et YARA, sur les fichiers qu'ils ont jugés sains. Le lancer une fois par
//! fichier serait trop lent : il reçoit des dossiers de liens physiques, sous des noms internes, et un
//! dossier qui n'est pas entièrement sain est coupé en deux jusqu'au fichier en cause.
//!
//! Tout doute refuse : code inconnu, délai dépassé, moteur absent, ou fichier d'essai non détecté.

use crate::extract::lire_borne;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Fichiers par lancement : assez pour amortir le démarrage du moteur, assez peu pour que
/// l'avancement affiché bouge.
const LOT: usize = 1000;
const MESSAGES_MAX: u64 = 1 << 20;

/// Réglages (`/etc/barbacane/second-moteur.toml`), posés par le paquet qui apporte le moteur.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conf {
    /// Nom affiché à l'écran et dans les rapports
    pub nom: String,
    /// Programme et options ; le dossier à analyser est ajouté à la fin
    pub commande: Vec<String>,
    /// Codes de sortie « aucune menace »
    pub codes_sains: Vec<i32>,
    /// Codes de sortie « menace trouvée » ; tout autre code : analyse impossible, fichier refusé
    pub codes_menace: Vec<i32>,
    /// Commande dont la première ligne donne la version (facultatif, pour les rapports)
    #[serde(default)]
    pub version: Vec<String>,
    /// Durée maximale pour tout un transfert (secondes)
    #[serde(default = "delai_defaut")]
    pub delai: u64,
}

fn delai_defaut() -> u64 {
    4 * 3600
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Avis {
    Sain,
    Menace,
    Impossible(String),
}

pub struct Second {
    pub conf: Conf,
    /// Bac à sable (système en lecture seule) ; `None` : tests uniquement
    pub bwrap: Option<PathBuf>,
}

impl Second {
    /// Fichier absent : pas de deuxième moteur. Fichier illisible ou incohérent : erreur, l'analyseur
    /// ne démarre pas (jamais d'analyse amputée en silence).
    pub fn charger(p: Option<&Path>, bwrap: Option<PathBuf>) -> Result<Option<Self>> {
        let Some(p) = p else { return Ok(None) };
        let texte = match std::fs::read_to_string(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            r => r.with_context(|| format!("{}", p.display()))?,
        };
        let conf: Conf = toml::from_str(&texte).with_context(|| format!("{}", p.display()))?;
        if conf.nom.trim().is_empty()
            || conf.nom.chars().count() > 40
            || conf.nom.chars().any(char::is_control)
        {
            bail!("{} : nom vide, trop long ou invalide", p.display());
        }
        if !conf.commande.first().is_some_and(|c| c.starts_with('/')) {
            bail!(
                "{} : commande attendue avec son chemin complet",
                p.display()
            );
        }
        if conf.codes_sains.is_empty()
            || conf.codes_menace.is_empty()
            || conf
                .codes_sains
                .iter()
                .any(|c| conf.codes_menace.contains(c))
        {
            bail!(
                "{} : codes_sains et codes_menace doivent être remplis et distincts",
                p.display()
            );
        }
        Ok(Some(Second { conf, bwrap }))
    }

    /// Première ligne de la commande de version ; vide si elle n'est pas réglée ou échoue.
    pub fn version(&self) -> String {
        if self.conf.version.is_empty() {
            return String::new();
        }
        match self.lancer(
            &self.conf.version,
            None,
            Instant::now() + Duration::from_secs(30),
        ) {
            Ok((_, sortie)) => sortie
                .lines()
                .next()
                .unwrap_or_default()
                .trim()
                .chars()
                .take(80)
                .collect(),
            Err(e) => {
                log::warn!("version de {} : {e:#}", self.conf.nom);
                String::new()
            }
        }
    }

    /// Avis sur chaque fichier, dans l'ordre. Erreur si le moteur ne reconnaît pas le fichier d'essai
    /// EICAR (licence expirée, signatures absentes, service arrêté) : rien ne passe.
    /// `travail` : même volume que les fichiers ; `avance` : fichiers traités jusqu'ici.
    pub fn examiner(
        &self,
        travail: &Path,
        fichiers: &[&Path],
        avance: impl Fn(usize),
    ) -> Result<Vec<Avis>> {
        let fin = Instant::now() + Duration::from_secs(self.conf.delai);
        let essai = travail.join("essai-second-moteur");
        // En deux morceaux : ce programme ne doit pas être pris lui-même pour le fichier d'essai.
        std::fs::write(
            &essai,
            [
                r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR",
                "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            ]
            .concat(),
        )?;
        let avis = self.lot(travail, &[&essai], fin);
        let _ = std::fs::remove_file(&essai);
        if avis != Avis::Menace {
            bail!(
                "deuxième antivirus ({}) hors service : fichier d'essai non détecté{}",
                self.conf.nom,
                match avis {
                    Avis::Impossible(e) => format!(" ({e})"),
                    _ => String::new(),
                }
            );
        }
        let mut avis = Vec::with_capacity(fichiers.len());
        for lot in fichiers.chunks(LOT) {
            self.trancher(travail, lot, fin, &mut avis);
            avance(avis.len());
        }
        Ok(avis)
    }

    /// Un lancement si le lot est sain ; sinon, coupé en deux jusqu'aux fichiers en cause.
    fn trancher(&self, travail: &Path, lot: &[&Path], fin: Instant, avis: &mut Vec<Avis>) {
        match self.lot(travail, lot, fin) {
            Avis::Sain => avis.extend(lot.iter().map(|_| Avis::Sain)),
            a if lot.len() == 1 => avis.push(a),
            _ => {
                let (a, b) = lot.split_at(lot.len() / 2);
                self.trancher(travail, a, fin, avis);
                self.trancher(travail, b, fin, avis);
            }
        }
    }

    fn lot(&self, travail: &Path, fichiers: &[&Path], fin: Instant) -> Avis {
        let code = (|| {
            let dossier = tempfile::Builder::new()
                .prefix("lot-")
                .tempdir_in(travail)?;
            for (i, f) in fichiers.iter().enumerate() {
                std::fs::hard_link(f, dossier.path().join(i.to_string()))?;
            }
            anyhow::Ok(
                self.lancer(&self.conf.commande, Some(dossier.path()), fin)?
                    .0,
            )
        })();
        match code {
            Ok(Some(c)) if self.conf.codes_sains.contains(&c) => Avis::Sain,
            Ok(Some(c)) if self.conf.codes_menace.contains(&c) => Avis::Menace,
            Ok(Some(c)) => Avis::Impossible(format!("code {c}")),
            Ok(None) => Avis::Impossible("moteur interrompu".into()),
            Err(e) => Avis::Impossible(format!("{e:#}")),
        }
    }

    /// Lance `argv` (suivi de `dossier`) ; rend le code de sortie et la sortie standard.
    fn lancer(
        &self,
        argv: &[String],
        dossier: Option<&Path>,
        fin: Instant,
    ) -> Result<(Option<i32>, String)> {
        if Instant::now() >= fin {
            bail!("délai dépassé");
        }
        let mut cmd = match &self.bwrap {
            Some(bwrap) => {
                // Système visible mais en lecture seule : un moteur piégé par un fichier ne peut
                // toucher ni aux fichiers à copier ni au rapport. Le réseau n'est pas isolé, car
                // beaucoup de moteurs parlent à leur service local ; systemd le limite à la boucle locale.
                let mut c = Command::new(bwrap);
                c.args(["--die-with-parent", "--new-session", "--cap-drop", "ALL"])
                    .args(["--ro-bind", "/", "/", "--dev", "/dev", "--tmpfs", "/tmp"]);
                if let Some(d) = dossier {
                    c.arg("--ro-bind").arg(d).arg(d);
                }
                c.arg("--").args(argv);
                c
            }
            None => {
                let mut c = Command::new(&argv[0]);
                c.args(&argv[1..]);
                c
            }
        };
        let mut enfant = cmd
            .args(dossier)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("lancement impossible")?;
        let (so, se) = (enfant.stdout.take().unwrap(), enfant.stderr.take().unwrap());
        let t_out = std::thread::spawn(move || lire_borne(so, MESSAGES_MAX));
        let t_err = std::thread::spawn(move || lire_borne(se, MESSAGES_MAX));
        let statut = loop {
            if let Some(st) = enfant.try_wait()? {
                break st;
            }
            if Instant::now() >= fin {
                // Sans attendre les fils de lecture : un processus resté derrière garderait la sortie.
                let _ = enfant.kill();
                let _ = enfant.wait();
                bail!("délai dépassé");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let sortie = t_out.join().map(|r| r.0).unwrap_or_default();
        let erreurs = t_err.join().map(|r| r.0).unwrap_or_default();
        // bwrap sort en code 1, que bien des moteurs emploient pour « menace ».
        if let Some(l) = erreurs.lines().find(|l| l.starts_with("bwrap:")) {
            bail!("bac à sable indisponible ({l})");
        }
        Ok((statut.code(), sortie))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Faux moteur : 1 si un fichier contient EICAR ou VIRUS2, 10 s'il contient ILLISIBLE, sinon 0.
    fn moteur(d: &Path, script: &str, delai: u64) -> Second {
        let p = d.join("moteur.sh");
        std::fs::write(
            &p,
            format!("#!/bin/sh\necho x >> {}/appels\n{script}\n", d.display()),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        Second {
            conf: Conf {
                nom: "Essai".into(),
                commande: vec![p.display().to_string()],
                codes_sains: vec![0],
                codes_menace: vec![1],
                version: Vec::new(),
                delai,
            },
            bwrap: None,
        }
    }
    const SCRIPT: &str =
        "grep -rqE 'EICAR|VIRUS2' \"$1\" && exit 1\ngrep -rq ILLISIBLE \"$1\" && exit 10\nexit 0";

    fn fichiers(d: &Path, n: usize, contenu: impl Fn(usize) -> &'static str) -> Vec<PathBuf> {
        (0..n)
            .map(|i| {
                let p = d.join(format!("f{i}"));
                std::fs::write(&p, contenu(i)).unwrap();
                p
            })
            .collect()
    }

    #[test]
    fn trouve_les_fichiers_en_cause_en_peu_de_lancements() {
        let t = tempfile::tempdir().unwrap();
        let s = moteur(t.path(), SCRIPT, 60);
        let f = fichiers(t.path(), 100, |i| match i {
            37 => "VIRUS2",
            80 => "ILLISIBLE",
            _ => "ok",
        });
        let refs: Vec<&Path> = f.iter().map(PathBuf::as_path).collect();
        let avis = s.examiner(t.path(), &refs, |_| ()).unwrap();
        assert_eq!(avis.len(), 100);
        for (i, a) in avis.iter().enumerate() {
            let attendu = match i {
                37 => Avis::Menace,
                80 => Avis::Impossible("code 10".into()),
                _ => Avis::Sain,
            };
            assert_eq!(*a, attendu, "fichier {i}");
        }
        let appels = std::fs::read_to_string(t.path().join("appels")).unwrap();
        assert!(appels.lines().count() < 40, "{}", appels.lines().count());
    }

    #[test]
    fn moteur_aveugle_absent_ou_bloque() {
        let t = tempfile::tempdir().unwrap();
        // Répond « sain » à tout, même au fichier d'essai (licence expirée…)
        let e = moteur(t.path(), "exit 0", 60)
            .examiner(t.path(), &[], |_| ())
            .unwrap_err();
        assert!(e.to_string().contains("hors service"), "{e}");
        let mut s = moteur(t.path(), SCRIPT, 60);
        s.conf.commande = vec!["/inexistant".into()];
        assert!(s.examiner(t.path(), &[], |_| ()).is_err());
        // Se bloque après le fichier d'essai : refusé au bout du délai
        let s = moteur(
            t.path(),
            "grep -rq EICAR \"$1\" && exit 1\nexec sleep 60",
            2,
        );
        let f = fichiers(t.path(), 3, |_| "ok");
        let refs: Vec<&Path> = f.iter().map(PathBuf::as_path).collect();
        let debut = Instant::now();
        let avis = s.examiner(t.path(), &refs, |_| ()).unwrap();
        assert!(debut.elapsed() < Duration::from_secs(20));
        assert_eq!(avis, vec![Avis::Impossible("délai dépassé".into()); 3]);
    }

    #[test]
    fn reglages() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("second-moteur.toml");
        assert!(Second::charger(Some(&p), None).unwrap().is_none());
        let bon = "nom = \"X\"\ncommande = [\"/bin/x\"]\ncodes_sains = [0]\ncodes_menace = [1]\n";
        std::fs::write(&p, bon).unwrap();
        assert_eq!(
            Second::charger(Some(&p), None).unwrap().unwrap().conf.delai,
            delai_defaut()
        );
        for (avant, apres) in [
            ("\"X\"", "\" \""),
            ("/bin/x", "x"),
            ("[1]", "[]"),
            ("[1]", "[0]"),
            ("nom", "surnom"),
        ] {
            std::fs::write(&p, bon.replace(avant, apres)).unwrap();
            assert!(Second::charger(Some(&p), None).is_err(), "{apres}");
        }
    }
}
