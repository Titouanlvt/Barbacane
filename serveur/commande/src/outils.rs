//! Commandes du système, registre (sous barbacane-svc), saisies réservées à une personne.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde_json::Value;

pub const CONF: &str = "/etc/barbacane-serveur";
pub const DONNEES: &str = "/var/lib/barbacane-serveur";
pub const SVC: &str = "barbacane-svc";
pub const MAISON: &str = "/var/lib/barbacane-serveur/svc";
pub const REGISTRE: &str = "/var/lib/barbacane-serveur/svc/etat/registre";
pub const SERVICES: &str = "/usr/share/barbacane-serveur/maj-services.sh";
pub const WEB: &str = "/usr/local/lib/barbacane-serveur/barbacane-web";
pub const INTEGRITE: &str = "/usr/local/sbin/barbacane-integrite";
const CLI: &str = "/usr/local/lib/barbacane-serveur/barbacane-registre";

/// Fin sans résultat, avec un code de retour précis.
#[derive(Debug)]
pub struct Arret(pub String, pub u8);

impl std::fmt::Display for Arret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Arret {}

pub fn incorrect(m: impl Into<String>) -> anyhow::Error {
    Arret(m.into(), 2).into()
}
pub fn refus(m: impl Into<String>) -> anyhow::Error {
    Arret(m.into(), 3).into()
}
pub fn occupe(m: impl Into<String>) -> anyhow::Error {
    Arret(m.into(), 4).into()
}

/// Sortie d'une commande terminée.
pub struct Sortie {
    pub code: i32,
    pub texte: String,
    pub erreur: String,
}

fn commande(args: &[&str]) -> Command {
    let mut c = Command::new(args[0]);
    c.args(&args[1..])
        .current_dir("/")
        .env("LC_ALL", "C.UTF-8")
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin");
    c
}

/// Lance et attend, quel que soit le code. `entree` est donnée sur l'entrée standard.
pub fn lire(args: &[&str], entree: Option<&[u8]>) -> Result<Sortie> {
    let mut p = commande(args)
        .stdin(if entree.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| args[0].to_owned())?;
    if let (Some(mut e), Some(o)) = (p.stdin.take(), entree) {
        // Une commande qui n'a pas besoin de toute l'entrée peut la fermer avant la fin.
        let _ = e.write_all(o);
    }
    let s = p.wait_with_output()?;
    Ok(Sortie {
        code: s.status.code().unwrap_or(-1),
        texte: String::from_utf8_lossy(&s.stdout).into_owned(),
        erreur: String::from_utf8_lossy(&s.stderr).trim().to_owned(),
    })
}

/// Lance ; tout autre code que 0 est une erreur, avec ce que la commande a dit.
pub fn lancer(args: &[&str], entree: Option<&[u8]>) -> Result<String> {
    let s = lire(args, entree)?;
    if s.code != 0 {
        bail!("{}", raison(args[0], &s));
    }
    Ok(s.texte)
}

fn raison(nom: &str, s: &Sortie) -> String {
    let nom = nom.rsplit('/').next().unwrap_or(nom);
    let t = if s.erreur.is_empty() {
        s.texte.trim()
    } else {
        &s.erreur
    };
    let lignes: Vec<&str> = t.lines().rev().take(5).collect();
    let t = lignes.into_iter().rev().collect::<Vec<_>>().join("\n");
    if t.starts_with(nom) {
        t
    } else {
        format!("{nom} (code {}) : {t}", s.code)
    }
}

/// Lance une opération longue : son déroulement va sur la sortie d'erreur.
pub fn suivre(args: &[&str]) -> Result<()> {
    let erreur = std::io::stderr().as_raw_fd();
    // SAFETY : duplique un descripteur ouvert ; le résultat est contrôlé puis possédé.
    let copie = unsafe {
        let d = libc::dup(erreur);
        if d < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        <Stdio as std::os::fd::FromRawFd>::from_raw_fd(d)
    };
    let s = commande(args).stdin(Stdio::null()).stdout(copie).status()?;
    if !s.success() {
        bail!(
            "{} a échoué (code {}), détail ci-dessus",
            args[0].rsplit('/').next().unwrap_or(args[0]),
            s.code().unwrap_or(-1)
        );
    }
    Ok(())
}

/// `barbacane-registre --json …` sous le compte des services ; le journal d'audit retient la
/// personne connectée (identité de connexion du noyau).
pub fn registre(args: &[&str]) -> Result<Value> {
    registre_entree(args, None)
}

pub fn registre_entree(args: &[&str], entree: Option<&[u8]>) -> Result<Value> {
    let conf = format!("{MAISON}/registre.conf");
    let mut v = vec!["runuser", "-u", SVC, "--", CLI, "--json", &conf];
    v.extend(args);
    let s = lire(&v, entree)?;
    // 3 : registre lu, au moins une borne en alerte.
    if s.code != 0 && s.code != 3 {
        let m = s.erreur.lines().last().unwrap_or("échec sans message");
        bail!("{}", m.strip_prefix("barbacane-registre : ").unwrap_or(m));
    }
    serde_json::from_str(s.texte.trim()).context("réponse du registre illisible")
}

/// Fichier `CLE='valeur'` écrit par l'installation.
pub fn reglages() -> Result<BTreeMap<String, String>> {
    let f = format!("{CONF}/serveur.conf");
    let t = std::fs::read_to_string(&f)
        .map_err(|_| refus("pas un serveur Barbacane (serveur.conf absent)"))?;
    Ok(analyser_reglages(&t))
}

fn analyser_reglages(t: &str) -> BTreeMap<String, String> {
    t.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.into(), v.trim_matches('\'').into()))
        .collect()
}

/// Source d'heure du réseau d'administration, ou « aucune » : chrony et pare-feu.
pub fn source_heure(s: &str) -> Result<()> {
    lancer(&["bash", SERVICES, "source-heure", s], None)?;
    registre(&["noter", &format!("source-heure:{s}")]).map(drop)
}

// ───────────────────────────── une personne devant la console ─────────────────────────────

fn terminal() -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| refus("action réservée à une personne, dans un terminal"))
}

/// Exige un terminal avant de commencer une action dont le résultat est un secret.
pub fn exiger_terminal() -> Result<()> {
    terminal().map(drop)
}

/// Affiche un secret au terminal seulement : ni sortie standard, ni JSON, ni journal.
pub fn montrer(texte: &str) -> Result<()> {
    let mut f = terminal()?;
    writeln!(f, "{texte}")?;
    Ok(())
}

/// Une ligne tapée au terminal, sans écho si `cache`.
fn ligne_terminal(invite: &str, cache: bool) -> Result<String> {
    let mut f = terminal()?;
    write!(f, "{invite}")?;
    f.flush()?;
    let fd = f.as_raw_fd();
    let mut avant = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY : fd ouvert ci-dessus ; `avant` n'est lu que si tcgetattr l'a rempli.
    let avant = unsafe {
        if libc::tcgetattr(fd, avant.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        avant.assume_init()
    };
    if cache {
        let mut sans = avant;
        sans.c_lflag &= !libc::ECHO;
        // SAFETY : même descripteur, structure initialisée.
        unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &sans) };
    }
    let mut ligne = Vec::new();
    let mut o = [0u8; 1];
    let lu = loop {
        match f.read(&mut o) {
            Ok(0) => break Err(incorrect("saisie interrompue")),
            Ok(_) if o[0] == b'\n' => break Ok(()),
            Ok(_) if ligne.len() < 4096 => ligne.push(o[0]),
            Ok(_) => {}
            Err(e) => break Err(e.into()),
        }
    };
    if cache {
        // SAFETY : même descripteur, réglages lus plus haut.
        unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &avant) };
        let _ = writeln!(f);
    }
    lu?;
    Ok(String::from_utf8_lossy(&ligne).trim().to_owned())
}

pub fn demander(invite: &str) -> Result<String> {
    ligne_terminal(invite, false)
}

/// Secret : première ligne de l'entrée standard, ou saisie sans écho au terminal.
pub fn secret(invite: &str, minimum: usize, deux_fois: bool) -> Result<String> {
    let v = if std::io::stdin().is_terminal() {
        let v = ligne_terminal(&format!("{invite} : "), true)?;
        if deux_fois && ligne_terminal("Encore une fois : ", true)? != v {
            return Err(incorrect("les deux saisies ne sont pas identiques"));
        }
        v
    } else {
        let mut l = String::new();
        std::io::stdin().read_line(&mut l)?;
        l.trim_end_matches(['\r', '\n']).to_owned()
    };
    if v.chars().count() < minimum {
        return Err(incorrect(format!(
            "{invite} : {minimum} caractère(s) au moins"
        )));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reglages_et_erreurs() {
        let r = analyser_reglages("# x\nIP_ADMIN='10.0.3.15/24'\nSOURCE_HEURE=''\n");
        assert_eq!(r["IP_ADMIN"], "10.0.3.15/24");
        assert_eq!(r["SOURCE_HEURE"], "");
        assert_eq!(lancer(&["cat"], Some(b"abc")).unwrap(), "abc");
        let e = lancer(&["sh", "-c", "echo non >&2; exit 5"], None).unwrap_err();
        assert_eq!(e.to_string(), "sh (code 5) : non");
        assert_eq!(refus("x").downcast_ref::<Arret>().unwrap().1, 3);
    }
}
