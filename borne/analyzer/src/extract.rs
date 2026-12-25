//! Extraction des conteneurs avec 7-Zip, dans un bac à sable bubblewrap
//! (aucun réseau, aucun accès au système de fichiers hors entrée/sortie,
//! limites mémoire, taille de fichier et durée).

use anyhow::{Result, bail};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// Reconnaît un conteneur à ses octets magiques (jamais à l'extension).
pub fn sniff(path: &Path) -> Option<&'static str> {
    let mut head = vec![0u8; 0x8006];
    let n = std::fs::File::open(path)
        .and_then(|mut f| read_full(&mut f, &mut head))
        .ok()?;
    let h = &head[..n];
    let at = |off: usize, magic: &[u8]| {
        h.len() >= off + magic.len() && &h[off..off + magic.len()] == magic
    };
    Some(match () {
        _ if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") => "zip",
        _ if at(0, b"7z\xBC\xAF\x27\x1C") => "7z",
        _ if at(0, b"Rar!\x1A\x07") => "rar",
        _ if at(0, b"\x1F\x8B") => "gzip",
        _ if at(0, b"BZh") => "bzip2",
        _ if at(0, b"\xFD7zXZ\x00") => "xz",
        _ if at(0, b"\x28\xB5\x2F\xFD") => "zstd",
        _ if at(0, b"\x1F\x9D") => "Z",
        _ if at(0, b"\x5D\x00\x00") => "lzma",
        _ if at(0, b"MSCF") => "cab",
        _ if at(0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") => "ole",
        _ if at(0, b"KDMV") || at(0, b"# Disk DescriptorFile") => "vmdk",
        _ if at(0, b"conectix") => "vhd",
        _ if at(0, b"vhdxfile") => "vhdx",
        _ if at(0, b"QFI\xFB") => "qcow",
        _ if at(0x40, b"\x7F\x10\xDA\xBE") => "vdi",
        _ if at(0, b"MSWIM\x00") => "wim",
        _ if at(0, b"070707") || at(0, b"070701") || at(0, b"070702") || at(0, b"\xC7\x71") => {
            "cpio"
        }
        _ if at(0, b"\x60\xEA") => "arj",
        _ if at(2, b"-lh") => "lzh",
        _ if at(0, b"ITSF") => "chm",
        _ if at(0, b"xar!") => "xar",
        _ if at(0, b"\xED\xAB\xEE\xDB") => "rpm",
        _ if at(0, b"!<arch>\n") => "ar",
        _ if at(0, b"hsqs") => "squashfs",
        _ if at(257, b"ustar") => "tar",
        _ if at(512, b"EFI PART") => "gpt",
        _ if at(3, b"NTFS    ") => "ntfs",
        _ if at(0x36, b"FAT1") || at(0x52, b"FAT32") => "fat",
        _ if at(0x438, b"\x53\xEF") => "ext",
        _ if at(0x8001, b"CD001") || at(0x8001, b"BEA01") => "iso",
        _ => return None,
    })
}

fn read_full(f: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

pub struct Extractor {
    pub seven_zip: PathBuf,
    pub bwrap: Option<PathBuf>,
    pub timeout: Duration,
    pub memory: u64,
}

/// Contenu annoncé par 7-Zip avant extraction.
#[derive(Debug, Default)]
pub struct Listing {
    pub encrypted: bool,
    pub entries: u64,
    pub unpacked_size: u64,
    /// Chemins absolus ou remontant d'un niveau (traversée de répertoire)
    pub dangerous_names: bool,
    /// Zip ou 7z : chaque entrée qui a un contenu, dans l'ordre (voir [`Extractor::liens`])
    pub contenus: Vec<Contenu>,
}

/// Entrée d'un zip ou d'un 7z ; un dossier n'y figure que s'il annonce des données.
#[derive(Debug, Default, PartialEq)]
pub struct Contenu {
    pub chemin: String,
    pub taille: u64,
    /// Lien symbolique ou dossier : 7-Zip n'écrit pas ses données
    pub lien: bool,
}

/// À partir de cette taille, 7-Zip écrit un « lien symbolique » comme un fichier ordinaire, analysé
/// comme tel (`k_LinkDataSize_LIMIT`).
const LIEN_MAX: u64 = 1 << 12;

/// Contenus annoncés par `7z l -slt`. Vide si l'archive n'est ni un zip ni un 7z, seuls formats où un
/// lien est une entrée ordinaire avec une marque que d'autres outils ignorent.
/// Première valeur gardée pour chaque champ : un commentaire (toujours en dernier) peut en imiter.
fn contenus(sortie: &str) -> Vec<Contenu> {
    let mut lignes = sortie.lines();
    if !matches!(
        lignes.by_ref().find_map(|l| l.strip_prefix("Type = ")),
        Some("zip" | "7z")
    ) {
        return Vec::new();
    }
    let mut v: Vec<(Contenu, bool)> = Vec::new();
    let (mut taille, mut attributs) = (false, false);
    for l in lignes.skip_while(|l| !l.starts_with("----------")) {
        if let Some(p) = l.strip_prefix("Path = ") {
            let c = Contenu {
                chemin: p.to_string(),
                ..Default::default()
            };
            v.push((c, false));
            (taille, attributs) = (false, false);
            continue;
        }
        let Some((c, dossier)) = v.last_mut() else {
            continue;
        };
        if let Some(t) = l.strip_prefix("Size = ")
            && !taille
        {
            c.taille = t.trim().parse().unwrap_or(0);
            taille = true;
        } else if let Some(a) = l.strip_prefix("Attributes = ")
            && !attributs
        {
            // « A lrwxrwxrwx », « RD drwxr-xr-x », «  -rw-r--r-- »
            *dossier = a.split_whitespace().next().is_some_and(|m| m.contains('D'));
            c.lien = *dossier || a.split_whitespace().any(|m| m.starts_with('l'));
            attributs = true;
        }
    }
    v.retain(|(c, dossier)| !dossier || c.taille > 0);
    v.into_iter().map(|(c, _)| c).collect()
}

/// Garde de `r` le contenu des liens de moins de [`LIEN_MAX`] octets. Erreur si `r` n'est pas
/// exactement la suite des contenus annoncés : on ne saurait plus lequel est un lien. C'est aussi le
/// cas d'un dossier portant des données, que 7-Zip omet : l'archive est refusée.
fn lire_liens(mut r: impl Read, contenus: &[Contenu]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut v = Vec::new();
    let mut total = 0;
    for c in contenus {
        let mut e = r.by_ref().take(c.taille);
        if c.lien && c.taille > 0 && c.taille < LIEN_MAX {
            total += c.taille;
            if total > MESSAGES_MAX {
                bail!("trop de liens symboliques");
            }
            let mut b = Vec::new();
            e.read_to_end(&mut b)?;
            v.push((c.chemin.clone(), b));
        } else {
            std::io::copy(&mut e, &mut std::io::sink())?;
        }
        if e.limit() != 0 {
            bail!("données cachées dans un lien ou un dossier");
        }
    }
    if r.read(&mut [0])? != 0 {
        bail!("données cachées dans un lien ou un dossier");
    }
    Ok(v)
}

/// Lignes « ERROR: Dangerous link … was ignored : CHEMIN : CIBLE » de 7-Zip ([`LIENS_IGNORES`]).
fn liens_ignores(sortie: &str) -> Vec<(String, String)> {
    sortie
        .lines()
        .filter_map(|l| LIENS_IGNORES.iter().find_map(|d| l.strip_prefix(d)))
        .filter_map(|reste| reste.rsplit_once(" : "))
        .map(|(p, t)| (p.trim().to_string(), t.trim().to_string()))
        .collect()
}

/// Vrai si le lien `chemin` → `cible` reste à l'intérieur de l'archive (cible relative qui ne
/// remonte jamais au-dessus de la racine). Faux pour une cible absolue ou sortante.
pub fn lien_interne(chemin: &str, cible: &str) -> bool {
    if cible.starts_with('/') || cible.contains('\\') || cible.contains(':') {
        return false;
    }
    let mut niveau: i64 = chemin
        .trim_start_matches("./")
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .count() as i64
        - 1;
    for c in cible.split('/') {
        match c {
            "" | "." => (),
            ".." => {
                niveau -= 1;
                if niveau < 0 {
                    return false;
                }
            }
            _ => niveau += 1,
        }
    }
    true
}

#[derive(Debug)]
pub enum Outcome {
    Ok,
    /// Mot de passe absent ou incorrect
    WrongPassword,
    /// Format non reconnu ou archive corrompue
    Failed(String),
}

impl Extractor {
    /// Vérifie au démarrage que le bac à sable fonctionne (7-Zip lancé dans bubblewrap sur un
    /// fichier vide) : une erreur ici signifie que toutes les archives seraient refusées.
    pub fn self_test(&self) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let f = dir.path().join("autotest.bin");
        std::fs::write(&f, b"")?;
        let out = tempfile::tempdir()?;
        self.run(&f, out.path(), "l", None, 1 << 20).map(|_| ())
    }

    /// Liste le conteneur (détection du chiffrement, nombre et taille annoncés).
    pub fn list(&self, archive: &Path, password: Option<&str>) -> Result<(Outcome, Listing)> {
        let out = tempfile::tempdir()?;
        let (outcome, stdout) = self.run(archive, out.path(), "l", password, u64::MAX)?;
        let mut listing = Listing {
            contenus: contenus(&stdout),
            ..Default::default()
        };
        let mut in_entries = false;
        for line in stdout.lines() {
            if line.starts_with("----------") {
                in_entries = true;
                continue;
            }
            if !in_entries {
                continue;
            }
            if let Some(p) = line.strip_prefix("Path = ") {
                listing.entries += 1;
                listing.dangerous_names |= dangerous(p);
            } else if let Some(s) = line.strip_prefix("Size = ") {
                listing.unpacked_size = listing
                    .unpacked_size
                    .saturating_add(s.trim().parse().unwrap_or(0));
            } else if line == "Encrypted = +" {
                listing.encrypted = true;
            }
        }
        if matches!(outcome, Outcome::WrongPassword) {
            listing.encrypted = true;
        }
        Ok((outcome, listing))
    }

    /// Extrait le conteneur dans `out`. `max_file_size` borne chaque fichier écrit.
    pub fn extract(
        &self,
        archive: &Path,
        out: &Path,
        password: Option<&str>,
        max_file_size: u64,
    ) -> Result<Outcome> {
        Ok(self.run(archive, out, "x", password, max_file_size)?.0)
    }

    /// Contenu brut des liens symboliques d'un zip ou d'un 7z (chemin affiché, octets).
    ///
    /// Un tel lien est une entrée ordinaire portant une marque : 7-Zip en fait un lien, coupé au
    /// premier octet nul, mais un outil qui ignore la marque écrit un fichier avec tout le contenu.
    /// Il est donc relu ici pour être analysé. Toute l'archive est relue (`-so`), plutôt que les liens
    /// désignés par leur nom : 7-Zip affiche certains noms transformés, un autre fichier pourrait
    /// être lu à la place.
    pub fn liens(
        &self,
        archive: &Path,
        password: Option<&str>,
        listing: Listing,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        if !listing.contenus.iter().any(|c| c.lien) {
            return Ok(Vec::new());
        }
        let out = tempfile::tempdir()?;
        let (code, liens, stderr) =
            self.lancer(archive, out.path(), "so", password, u64::MAX, move |so| {
                lire_liens(so, &listing.contenus)
            })?;
        let liens = liens.unwrap_or_else(|| bail!("données cachées dans un lien ou un dossier"))?;
        match interpreter(code, &stderr)? {
            Outcome::Ok => Ok(liens),
            _ => bail!("données cachées dans un lien ou un dossier"),
        }
    }

    fn run(
        &self,
        archive: &Path,
        out: &Path,
        verb: &str,
        password: Option<&str>,
        fsize: u64,
    ) -> Result<(Outcome, String)> {
        let (code, stdout, stderr) = self.lancer(archive, out, verb, password, fsize, |so| {
            lire_borne(so, MESSAGES_MAX)
        })?;
        let Some((stdout, false)) = stdout else {
            bail!("trop de messages à l'extraction");
        };
        Ok((interpreter(code, &format!("{stdout}\n{stderr}"))?, stdout))
    }

    /// Lance 7-Zip ; sa sortie standard est confiée à `lire` (`None` : fil de lecture en échec).
    /// Rend aussi le code de sortie et les messages d'erreur.
    fn lancer<T: Send + 'static>(
        &self,
        archive: &Path,
        out: &Path,
        verb: &str,
        password: Option<&str>,
        fsize: u64,
        lire: impl FnOnce(ChildStdout) -> T + Send + 'static,
    ) -> Result<(Option<i32>, Option<T>, String)> {
        let name = sanitize_basename(archive);
        let inner = format!("/in/{name}");
        // Toujours fournir -p : 7-Zip ne doit jamais attendre une saisie.
        // shortcut: le mot de passe est visible dans /proc/<pid>/cmdline pour l'utilisateur de l'analyseur, acceptable sur borne mono-utilisateur ; passer par un fichier -p@ si mode serveur multi-locataires
        let pw = format!("-p{}", password.unwrap_or(""));
        let args7: Vec<&str> = match verb {
            "l" => vec!["l", "-slt", "-bd", "-y", &pw, &inner],
            "so" => vec!["x", "-so", "-bd", "-y", &pw, &inner],
            _ => vec!["x", "-bd", "-y", &pw, "-o/out", &inner],
        };
        let mut cmd = match &self.bwrap {
            Some(bwrap) => {
                let mut c = Command::new(bwrap);
                c.args([
                    "--unshare-all",
                    "--die-with-parent",
                    "--new-session",
                    "--cap-drop",
                    "ALL",
                    "--clearenv",
                    "--setenv",
                    "PATH",
                    "/usr/bin",
                    "--setenv",
                    "LANG",
                    "C.UTF-8",
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--symlink",
                    "usr/lib",
                    "/lib",
                    "--symlink",
                    "usr/lib64",
                    "/lib64",
                    "--symlink",
                    "usr/bin",
                    "/bin",
                    // Pas de /proc : inutile à 7-Zip, et ProtectKernelTunables/ProtectKernelLogs du
                    // service interdisent d'en monter un neuf (bwrap échouait sur la borne).
                    "--dev",
                    "/dev",
                    "--tmpfs",
                    "/tmp",
                ]);
                c.arg("--ro-bind").arg(archive).arg(&inner);
                c.arg("--bind")
                    .arg(out)
                    .arg("/out")
                    .args(["--chdir", "/out", "--"]);
                c.arg(&self.seven_zip).args(&args7);
                c
            }
            None => {
                // Tests sans bac à sable : on remplace les chemins internes.
                let mut c = Command::new(&self.seven_zip);
                let outarg = format!("-o{}", out.display());
                for a in &args7 {
                    match *a {
                        x if x == inner => c.arg(archive),
                        "-o/out" => c.arg(&outarg),
                        x => c.arg(x),
                    };
                }
                c
            }
        };
        let (memory, cpu) = (self.memory, self.timeout.as_secs() + 1);
        unsafe {
            cmd.pre_exec(move || {
                set_rlimit(libc::RLIMIT_AS, memory)?;
                set_rlimit(libc::RLIMIT_FSIZE, fsize)?;
                set_rlimit(libc::RLIMIT_CPU, cpu)?;
                set_rlimit(libc::RLIMIT_CORE, 0)?;
                Ok(())
            });
        }
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Lecture des sorties dans des fils dédiés pour ne pas bloquer 7-Zip.
        let so = child.stdout.take().unwrap();
        let se = child.stderr.take().unwrap();
        let t_out = std::thread::spawn(move || lire(so));
        let t_err = std::thread::spawn(move || lire_borne(se, MESSAGES_MAX));
        let start = Instant::now();
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if start.elapsed() > self.timeout {
                let _ = child.kill();
                let _ = child.wait();
                bail!("délai d'extraction dépassé");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let sortie = t_out.join().ok();
        // Fil de lecture en échec : sortie inconnue, comme une sortie coupée.
        let (stderr, coupe) = t_err.join().unwrap_or_else(|_| (String::new(), true));
        // Une erreur noyée derrière des milliers de messages sans danger ne doit pas passer inaperçue.
        if coupe {
            bail!("trop de messages à l'extraction");
        }
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            bail!(match sig {
                libc::SIGXFSZ => "taille maximale décompressée dépassée".to_string(),
                libc::SIGXCPU => "délai d'extraction dépassé".to_string(),
                s => format!("extraction interrompue (signal {s})"),
            });
        }
        // Échec du bac à sable lui-même (et non de 7-Zip) : jamais présenté comme une archive corrompue.
        if let Some(l) = stderr.lines().find(|l| l.starts_with("bwrap:")) {
            bail!("bac à sable indisponible ({l})");
        }
        Ok((status.code(), sortie, stderr))
    }
}

/// Débuts des seules lignes d'erreur sans danger (voir [`interpreter`]). Toujours comparés au DÉBUT
/// de la ligne : la suite contient des noms choisis par l'auteur de l'archive. Le second concerne un
/// lien vers un autre lien, courant dans les paquets Debian. Un vrai fichier placé derrière un lien
/// donne « Cannot open output file » : refusé.
const LIENS_IGNORES: [&str; 2] = [
    "ERROR: Dangerous link path was ignored : ",
    "ERROR: Dangerous link via another link was ignored : ",
];

/// Taille maximale des messages de 7-Zip.
const MESSAGES_MAX: u64 = 16 << 20;

/// Lit au plus `max` octets ; vrai si la sortie a été coupée (la suite est inconnue).
pub(crate) fn lire_borne(r: impl Read, max: u64) -> (String, bool) {
    let mut v = Vec::new();
    let _ = r.take(max + 1).read_to_end(&mut v);
    let coupe = v.len() as u64 > max;
    (String::from_utf8_lossy(&v).into_owned(), coupe)
}

/// Verdict de 7-Zip d'après son code de sortie et ses messages.
///
/// Liens symboliques que 7-Zip ignore en les jugeant « dangereux » (toute remontée « ../ »,
/// même vers un autre dossier de l'archive) : il sort alors en code 2. Les paquets Debian
/// et les micrologiciels en sont pleins. Ces liens ne sont jamais créés (7-Zip les ignore) ni
/// suivis : sans danger pour la borne, et sans données à analyser ; l'archive conservée les garde
/// tels quels. Toute autre erreur : une partie de l'archive n'a pas été lue, elle est refusée.
pub fn interpreter(code: Option<i32>, all: &str) -> Result<Outcome> {
    let mut erreurs = all.lines().filter(|l| l.contains("ERROR")).peekable();
    let seulement_liens = code == Some(2)
        && erreurs.peek().is_some()
        && erreurs.all(|l| LIENS_IGNORES.iter().any(|d| l.starts_with(d)));
    if seulement_liens {
        let liens = liens_ignores(all);
        let sortants = liens.iter().filter(|(p, t)| !lien_interne(p, t)).count();
        log::info!(
            "{} lien(s) symbolique(s) ignoré(s) à l'extraction, dont {sortants} vers l'extérieur",
            liens.len()
        );
    }
    Ok(
        if all.contains("Wrong password") || all.contains("Can not open encrypted archive") {
            Outcome::WrongPassword
        } else if code == Some(0) || seulement_liens {
            Outcome::Ok
        } else if all.contains("ERROR") && all.contains("Can not open the file as archive")
            || all.contains("Cannot open the file as archive")
        {
            Outcome::Failed("format non reconnu".into())
        } else if all.contains("Data Error")
            || all.contains("CRC Failed")
            || all.contains("Headers Error")
        {
            Outcome::Failed("archive corrompue".into())
        } else if all.contains("Can't allocate") || code == Some(8) {
            bail!("mémoire maximale d'extraction dépassée")
        } else {
            Outcome::Failed(format!("erreur 7-Zip (code {code:?})"))
        },
    )
}

fn dangerous(p: &str) -> bool {
    p.starts_with(['/', '\\'])
        || p.as_bytes().get(1) == Some(&b':')
        || p.split(['/', '\\']).any(|c| c == "..")
}

fn set_rlimit(res: libc::__rlimit_resource_t, val: u64) -> std::io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: val,
        rlim_max: val,
    };
    if unsafe { libc::setrlimit(res, &lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Nom de base sûr pour l'argument bwrap / 7-Zip (7-Zip s'en sert pour nommer
/// le contenu des flux gz/bz2/xz).
fn sanitize_basename(p: &Path) -> String {
    let n: String = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_control() || c == '/' { '_' } else { c })
        .take(200)
        .collect();
    if n.is_empty() || n.starts_with('-') || n == "." || n == ".." {
        format!("archive{n}")
    } else {
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liens_internes_et_sortants() {
        assert!(lien_interne(
            "./usr/lib/firmware/radeon/a.bin",
            "../amdgpu/a.bin"
        ));
        assert!(lien_interne("lib/libx.so", "libx.so.1"));
        assert!(!lien_interne("a/b", "../../etc/passwd"));
        assert!(!lien_interne("x", "/etc/passwd"));
        assert!(!lien_interne("x", "../y"));
        assert_eq!(
            liens_ignores("ERROR: Dangerous link path was ignored : ./a/b.bin : ../c/b.bin\n"),
            vec![("./a/b.bin".to_string(), "../c/b.bin".to_string())]
        );
    }

    #[test]
    fn liens_releves_dans_le_listage() {
        let l = "Path = a.zip\nType = zip\nComment = z\nType = tar\n\n----------\n\
                 Path = d\nFolder = +\nSize = 0\nAttributes = RD drwxr-xr-x\n\n\
                 Path = x\nSize = 3\nAttributes =  lrwxrwxrwx\nComment = a\nSize = 0\nAttributes = -\n\n\
                 Path = y\nSize = 2\nAttributes = A -rw-r--r--\n";
        let c = contenus(l);
        let attendu = [("x", 3, true), ("y", 2, false)].map(|(p, taille, lien)| Contenu {
            chemin: p.into(),
            taille,
            lien,
        });
        assert_eq!(c, attendu);
        assert!(contenus(&l.replacen("zip\n", "tar\n", 2)).is_empty());
        assert_eq!(
            lire_liens(&b"MZ\0ok"[..], &c).unwrap(),
            [("x".to_string(), b"MZ\0".to_vec())]
        );
        let d = contenus(&l.replacen("Size = 0", "Size = 5", 1));
        assert!(d.len() == 3 && lire_liens(&b"MZ\0ok"[..], &d).is_err());
        // Plus ou moins d'octets qu'annoncé
        assert!(lire_liens(&b"MZ\0o"[..], &c).is_err() && lire_liens(&b"MZ\0okk"[..], &c).is_err());
    }

    #[test]
    fn messages_coupes_signales() {
        assert_eq!(lire_borne(&b"abcd"[..], 4), ("abcd".into(), false));
        assert!(lire_borne(&b"abcde"[..], 4).1);
    }

    #[test]
    fn seules_les_erreurs_de_lien_sont_tolerees() {
        let ok = |s: &str| matches!(interpreter(Some(2), s), Ok(Outcome::Ok));
        let lien = "ERROR: Dangerous link path was ignored : a/b : ../c\n";
        let vers_lien = "ERROR: Dangerous link via another link was ignored : ./c.gz : b.gz\n";
        assert!(ok(lien) && ok(vers_lien) && ok(&format!("{lien}{vers_lien}")));
        assert!(!ok(""));
        for erreur in [
            "ERROR: Unsupported Method : x",
            "ERROR: Unsupported Method : Dangerous link",
            "ERROR: CRC Failed : Dangerous link path was ignored : a : b",
            "ERROR: Cannot open output file : errno=20 : Not a directory : l/f.txt",
        ] {
            assert!(!ok(erreur) && !ok(&format!("{lien}{erreur}\n")), "{erreur}");
        }
    }

    #[test]
    fn basename() {
        assert_eq!(sanitize_basename(Path::new("/a/b.zip")), "b.zip");
        assert_eq!(sanitize_basename(Path::new("/a/-rf")), "archive-rf");
        assert_eq!(sanitize_basename(Path::new("/a/x\ny")), "x_y");
        assert!(
            dangerous("../a")
                && dangerous("a/../b")
                && dangerous("/a")
                && dangerous("C:\\a")
                && dangerous("a\\..\\b")
        );
        assert!(!dangerous("a/b..c/d") && !dangerous("été.txt"));
    }
}
