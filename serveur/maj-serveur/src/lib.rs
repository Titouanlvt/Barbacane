//! Mises à jour signées du serveur (v2.7.0, `docs/suite/maj-serveur.md`).
//!
//! `appliquer` : vérification complète, arrêt des services, sauvegarde, installation, contrôle.
//! Au moindre échec après l'arrêt des services, l'état d'avant est restauré. Une coupure de courant
//! laisse `en-cours.json` : `reprendre`, lancé au démarrage, revient alors en arrière.
//! `revenir` : retour demandé par l'administrateur vers la version précédente.
//!
//! Les actions propres au système (services, paquets Debian, configuration) sont dans
//! `/usr/share/barbacane-serveur/maj-services.sh`, installé avec les fichiers du serveur : c'est
//! le script de la version en place qui arrête, celui de la version installée qui configure.

pub mod paquet;

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use paquet::{Logiciel, Manifeste};

const TRAVAIL: &str = "var/lib/barbacane-serveur/maj-serveur";
const CLE: &str = "etc/barbacane-serveur/cle-maj-serveur.pub";
const CLE_BORNES: &str = "var/lib/barbacane-serveur/svc/etat/registre/maj/cle-bornes.pub";
const PARTAGE: &str = "usr/share/barbacane-serveur";
const LISTE: &str = "usr/share/barbacane-serveur/fichiers.liste";
const ISO: &str = "var/lib/barbacane-serveur/iso-bornes";
/// Première version qui sait se mettre à jour ainsi (serveur sans fichier `logiciel`).
const LOGICIEL_INCONNU: &str = "2.6.0";

/// Configuration réécrite par une mise à jour : sauvegardée puis restaurée avec le logiciel. Les
/// certificats et comptes déposés par l'administrateur n'y sont pas : un retour ne les touche pas.
const CONFIGURATION: [&str; 11] = [
    "etc/barbacane-serveur/version",
    "etc/barbacane-serveur/serveur.conf",
    CLE,
    "etc/barbacane-cles/cles.conf",
    "etc/nftables.conf",
    "etc/chrony/chrony.conf",
    "etc/systemd/network",
    "etc/default/grub.d",
    "var/lib/barbacane-serveur/svc/pki/passerelle.conf",
    "var/lib/barbacane-serveur/svc/web/web.conf",
    "var/lib/barbacane-serveur/svc/registre.conf",
];
/// Unités des conteneurs, restaurées en miroir (une unité ajoutée par la version quittée partirait
/// sinon encore au démarrage).
const UNITES: [&str; 2] = [
    "var/lib/barbacane-serveur/svc/.config",
    "var/lib/barbacane-serveur/bornes/.config",
];
/// Données : registre des bornes, comptes, journal d'audit, quarantaine ; magasin des clés (TPM).
const DONNEES: [&str; 2] = [
    "var/lib/barbacane-serveur/svc/etat",
    "var/lib/barbacane-cles",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Precedente {
    pub version: u64,
    pub logiciel: String,
    /// Nom du dossier de sauvegarde, dans le dossier de travail.
    pub dossier: String,
    /// Les données actuelles sont lisibles par la version précédente.
    pub donnees_lisibles: bool,
    /// Fichiers ajoutés par la mise à jour (retirés au retour).
    pub ajoutes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Etat {
    pub format: u32,
    /// 0 : installé depuis l'ISO, aucune mise à jour.
    pub version: u64,
    pub logiciel: String,
    pub appliquee_le: u64,
    pub precedente: Option<Precedente>,
}

/// Opération commencée : de quoi revenir en arrière après une coupure.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnCours {
    format: u32,
    version: u64,
    logiciel: String,
    /// État à remettre une fois le retour terminé.
    avant: Etat,
    retour: Precedente,
}

/// Retour arrière : les données sont-elles restaurées avec le logiciel ?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    Appliquee { version: u64, redemarrer: bool },
}

pub struct Serveur {
    racine: PathBuf,
}

fn maintenant() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn info(m: &str) {
    println!("maj-serveur : {m}");
}

/// Remplace `chemin` d'un coup, sur le disque.
fn ecrire(chemin: &Path, octets: &[u8], mode: u32) -> Result<()> {
    let mut tmp = chemin.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| tmp.display().to_string())?;
    f.write_all(octets)?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    f.sync_all()?;
    std::fs::rename(&tmp, chemin)?;
    synchroniser(chemin.parent().context("parent")?)
}

fn synchroniser(dossier: &Path) -> Result<()> {
    File::open(dossier)?.sync_all().map_err(Into::into)
}

fn retirer(p: &Path) -> Result<()> {
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| p.display().to_string()),
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(p).with_context(|| p.display().to_string()),
        Ok(_) => std::fs::remove_file(p).with_context(|| p.display().to_string()),
    }
}

fn taille(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return 0;
    };
    if !m.is_dir() {
        return m.len();
    }
    std::fs::read_dir(p).map_or(0, |d| d.flatten().map(|e| taille(&e.path())).sum())
}

fn libre(p: &Path) -> Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes())?;
    let mut s = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY : `c` est une chaîne C valide et `s` un statvfs à zéro, écrit par l'appel.
    let s = unsafe {
        if libc::statvfs(c.as_ptr(), s.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error()).context("espace libre");
        }
        s.assume_init()
    };
    #[allow(clippy::unnecessary_cast)] // types différents selon l'architecture
    Ok(s.f_bavail as u64 * s.f_frsize as u64)
}

impl Serveur {
    pub fn new(racine: impl Into<PathBuf>) -> Serveur {
        Serveur {
            racine: racine.into(),
        }
    }

    fn p(&self, r: &str) -> PathBuf {
        self.racine.join(r)
    }

    fn travail(&self) -> PathBuf {
        self.p(TRAVAIL)
    }

    /// Dossier de travail et verrou : une seule opération à la fois.
    fn verrou(&self) -> Result<File> {
        let t = self.travail();
        DirBuilder::new().recursive(true).mode(0o700).create(&t)?;
        std::fs::set_permissions(&t, std::fs::Permissions::from_mode(0o700))?;
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(t.join("verrou"))?;
        f.try_lock()
            .map_err(|_| anyhow::anyhow!("une autre mise à jour est en cours"))?;
        Ok(f)
    }

    pub fn etat(&self) -> Result<Etat> {
        match std::fs::read(self.travail().join("etat.json")) {
            Ok(o) => {
                let e: Etat = serde_json::from_slice(&o).context("etat.json illisible")?;
                if e.format != 1 {
                    bail!("etat.json : format {} non géré", e.format);
                }
                Ok(e)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Etat {
                format: 1,
                version: 0,
                logiciel: std::fs::read_to_string(self.p(PARTAGE).join("logiciel"))
                    .map_or(LOGICIEL_INCONNU.into(), |s| s.trim().to_string()),
                appliquee_le: 0,
                precedente: None,
            }),
            Err(e) => Err(e).context("etat.json"),
        }
    }

    fn en_cours(&self) -> Result<Option<EnCours>> {
        match std::fs::read(self.travail().join("en-cours.json")) {
            Ok(o) => Ok(Some(
                serde_json::from_slice(&o).context("en-cours.json illisible")?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("en-cours.json"),
        }
    }

    pub fn interrompue(&self) -> Result<bool> {
        Ok(self.en_cours()?.is_some())
    }

    fn refuser_si_interrompue(&self) -> Result<()> {
        if self.interrompue()? {
            bail!(
                "une opération a été interrompue : lancer d'abord « barbacane-maj-serveur reprendre »"
            );
        }
        Ok(())
    }

    /// Action du script du serveur (celui qui est en place au moment de l'appel).
    fn action(&self, args: &[&str]) -> Result<()> {
        let script = self.p(PARTAGE).join("maj-services.sh");
        let s = Command::new("/bin/bash")
            .arg(&script)
            .args(args)
            .env("RACINE", &self.racine)
            .stdin(Stdio::null())
            .status()
            .with_context(|| script.display().to_string())?;
        if !s.success() {
            bail!("étape « {} » : {s}", args.join(" "));
        }
        Ok(())
    }

    fn tar(&self, args: &[&std::ffi::OsStr]) -> Result<()> {
        let s = Command::new("tar")
            .args(args)
            .env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null())
            .status()
            .context("tar")?;
        if !s.success() {
            bail!("tar : {s}");
        }
        Ok(())
    }

    /// Archive `chemins` (relatifs à la racine ; les absents sont ignorés), droits compris.
    fn archiver(&self, archive: &Path, chemins: &[String]) -> Result<()> {
        let presents: Vec<&String> = chemins
            .iter()
            .filter(|c| std::fs::symlink_metadata(self.p(c)).is_ok())
            .collect();
        let liste = archive.with_extension("liste");
        let mut texte = Vec::new();
        for c in &presents {
            texte.extend_from_slice(c.as_bytes());
            texte.push(0);
        }
        ecrire(&liste, &texte, 0o600)?;
        let _ = std::fs::remove_file(archive);
        self.tar(&[
            "--create".as_ref(),
            "--file".as_ref(),
            archive.as_os_str(),
            "--directory".as_ref(),
            self.racine.as_os_str(),
            "--numeric-owner".as_ref(),
            "--acls".as_ref(),
            "--xattrs".as_ref(),
            "--null".as_ref(),
            "--files-from".as_ref(),
            liste.as_os_str(),
        ])?;
        std::fs::set_permissions(archive, std::fs::Permissions::from_mode(0o600))?;
        File::open(archive)?.sync_all()?;
        synchroniser(archive.parent().context("parent")?)
    }

    fn desarchiver(&self, archive: &Path) -> Result<()> {
        self.tar(&[
            "--extract".as_ref(),
            "--preserve-permissions".as_ref(),
            "--file".as_ref(),
            archive.as_os_str(),
            "--directory".as_ref(),
            self.racine.as_os_str(),
            "--numeric-owner".as_ref(),
            "--no-overwrite-dir".as_ref(),
            "--acls".as_ref(),
            "--xattrs".as_ref(),
        ])
    }

    /// Première clé publique des mises à jour du serveur. Ensuite, elle ne change que par un paquet
    /// signé avec l'ancienne.
    pub fn deposer_cle(&self, fichier: &Path) -> Result<()> {
        let _v = self.verrou()?;
        if self.p(CLE).exists() {
            bail!("une clé est déjà en place : elle ne se remplace que par un paquet signé");
        }
        self.controler_cle(fichier)?;
        ecrire(&self.p(CLE), &std::fs::read(fichier)?, 0o644)
    }

    /// Clé minisign lisible, distincte de celle des bornes (séparation des usages).
    fn controler_cle(&self, fichier: &Path) -> Result<()> {
        if std::fs::metadata(fichier)?.len() > 1024 {
            bail!("clé publique minisign attendue");
        }
        minisign_verify::PublicKey::from_file(fichier)
            .map_err(|e| anyhow::anyhow!("clé publique minisign attendue : {e}"))?;
        let utile = |p: &Path| -> Option<String> {
            let t = std::fs::read_to_string(p).ok()?;
            t.lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with("untrusted comment"))
                .map(str::to_string)
        };
        if utile(fichier).is_some() && utile(fichier) == utile(&self.p(CLE_BORNES)) {
            bail!("cette clé est celle des mises à jour des bornes : le serveur a la sienne");
        }
        Ok(())
    }

    /// Vérifie et extrait `source` ; rien n'est changé sur le serveur.
    fn preparer(&self, source: &Path) -> Result<(paquet::Paquet, Vec<String>)> {
        let travail = self.travail().join("travail");
        retirer(&travail)?;
        DirBuilder::new().mode(0o700).create(&travail)?;
        let t = std::fs::metadata(source)
            .with_context(|| source.display().to_string())?
            .len();
        if t > paquet::TAILLE_MAX {
            bail!("paquet trop gros");
        }
        // Copie, contenu décompressé (déjà très compressé : images et .deb) et marge.
        let besoin = t.saturating_mul(4) + (256 << 20);
        if libre(&travail)? < besoin {
            bail!("espace insuffisant : {} Mio nécessaires", besoin >> 20);
        }
        let copie = travail.join("paquet.bms");
        let version = paquet::copier_verifie(source, &self.p(CLE), &copie)?;
        let contenu = travail.join("contenu");
        DirBuilder::new().mode(0o700).create(&contenu)?;
        let p = paquet::extraire(&copie, &contenu, version)?;
        std::fs::remove_file(&copie)?;
        let fichiers = paquet::liste_fichiers(&contenu.join("fichiers.tar"))?;
        for requis in ["maj-services.sh", "logiciel", "fichiers.liste"] {
            if !fichiers.contains(&format!("{PARTAGE}/{requis}")) {
                bail!("fichiers.tar : {PARTAGE}/{requis} absent");
            }
        }
        let nouvelle = contenu.join("cles/maj-serveur.pub");
        if nouvelle.exists() {
            self.controler_cle(&nouvelle)?;
        }
        self.admissible(&p.manifeste)?;
        Ok((p, fichiers))
    }

    /// Anti-retour : version strictement croissante, et logiciel de départ assez récent.
    fn admissible(&self, m: &Manifeste) -> Result<()> {
        let etat = self.etat()?;
        if m.version <= etat.version {
            bail!(
                "paquet version {} refusé : version installée {} (retour arrière : « revenir »)",
                m.version,
                etat.version
            );
        }
        let actuel: Logiciel = etat.logiciel.parse()?;
        if m.logiciel.parse::<Logiciel>()? < actuel {
            bail!(
                "logiciel {} refusé : {} installé",
                m.logiciel,
                etat.logiciel
            );
        }
        if actuel < m.depuis_min.parse::<Logiciel>()? {
            bail!(
                "ce paquet s'installe à partir de la {} ({} installée) : passer d'abord par une version intermédiaire",
                m.depuis_min,
                etat.logiciel
            );
        }
        Ok(())
    }

    pub fn verifier(&self, source: &Path) -> Result<Manifeste> {
        let _v = self.verrou()?;
        self.refuser_si_interrompue()?;
        let r = self.preparer(source).map(|(p, _)| p.manifeste);
        retirer(&self.travail().join("travail"))?;
        r
    }

    pub fn appliquer(&self, source: &Path) -> Result<Issue> {
        let _v = self.verrou()?;
        self.refuser_si_interrompue()?;
        info("vérification du paquet (signature, version, empreintes)");
        let prepare = self.preparer(source);
        let (p, fichiers) = match prepare {
            Ok(x) => x,
            Err(e) => {
                retirer(&self.travail().join("travail"))?;
                return Err(e);
            }
        };
        let m = p.manifeste.clone();
        let avant = self.etat()?;
        info(&format!(
            "paquet authentique : {} (version {}, du {}), depuis la {}",
            m.logiciel, m.version, m.date, avant.logiciel
        ));

        // Tout ce qui peut être refusé l'est avant l'arrêt des services.
        let anciens: Vec<String> = std::fs::read_to_string(self.p(LISTE))
            .map(|t| t.lines().map(str::to_string).collect())
            .unwrap_or_default();
        // Fichiers posés par la version en place et absents de la nouvelle : retirés (un binaire
        // abandonné ne reste pas). Mêmes emplacements admis que dans un paquet.
        let obsoletes: Vec<String> = anciens
            .into_iter()
            .filter(|f| {
                fichiers.binary_search(f).is_err()
                    && !f.contains("..")
                    && (f.starts_with("etc/")
                        || f.starts_with("usr/local/")
                        || f.starts_with("usr/share/barbacane-serveur/"))
            })
            .collect();
        let ajoutes: Vec<String> = fichiers
            .iter()
            .filter(|f| std::fs::symlink_metadata(self.p(f)).is_err())
            .cloned()
            .collect();
        let mut logiciel: Vec<String> = fichiers.iter().chain(&obsoletes).cloned().collect();
        logiciel.extend(CONFIGURATION.iter().map(|s| s.to_string()));
        logiciel.extend(UNITES.iter().map(|s| s.to_string()));
        logiciel.sort();
        logiciel.dedup();
        let donnees: Vec<String> = DONNEES.iter().map(|s| s.to_string()).collect();
        let besoin: u64 = logiciel
            .iter()
            .chain(&donnees)
            .map(|c| taille(&self.p(c)))
            .sum::<u64>()
            + (256 << 20);
        if libre(&self.travail())? < besoin {
            retirer(&self.travail().join("travail"))?;
            bail!(
                "espace insuffisant pour la sauvegarde : {} Mio nécessaires",
                besoin >> 20
            );
        }

        info("arrêt des services");
        let dossier = format!("avant-{}", m.version);
        let sauve = self.travail().join(&dossier);
        let commence = (|| -> Result<EnCours> {
            self.action(&["arreter"])?;
            info("sauvegarde du logiciel, de la configuration et des données");
            retirer(&sauve)?;
            DirBuilder::new().mode(0o700).create(&sauve)?;
            self.archiver(&sauve.join("logiciel.tar"), &logiciel)?;
            self.archiver(&sauve.join("donnees.tar"), &donnees)?;
            let e = EnCours {
                format: 1,
                version: m.version,
                logiciel: m.logiciel.clone(),
                retour: Precedente {
                    version: avant.version,
                    logiciel: avant.logiciel.clone(),
                    dossier: dossier.clone(),
                    donnees_lisibles: avant.logiciel.parse::<Logiciel>()?
                        >= m.donnees_lisibles_depuis.parse::<Logiciel>()?,
                    ajoutes: ajoutes.clone(),
                },
                avant: avant.clone(),
            };
            ecrire(
                &self.travail().join("en-cours.json"),
                &serde_json::to_vec_pretty(&e)?,
                0o600,
            )?;
            Ok(e)
        })();
        let en_cours = match commence {
            Ok(e) => e,
            Err(e) => {
                // Rien n'a été modifié : il suffit de relancer les services.
                let _ = retirer(&sauve);
                let _ = retirer(&self.travail().join("travail"));
                self.action(&["demarrer"])
                    .context("services non relancés après un échec de la sauvegarde")?;
                return Err(e.context("mise à jour abandonnée, rien n'a été modifié"));
            }
        };

        let resultat = self.installer(&p, &obsoletes, &sauve);
        if let Err(e) = resultat {
            info(&format!("ÉCHEC : {e:#}"));
            info("retour automatique à la version précédente");
            self.restaurer(&en_cours).with_context(|| {
                format!("mise à jour en échec ({e:#}) ET retour arrière en échec : relancer « reprendre »")
            })?;
            self.consigner("echec-retour-automatique", &m.logiciel, m.version);
            bail!(
                "mise à jour en échec, version {} restaurée : {e:#}",
                avant.logiciel
            );
        }

        let etat = Etat {
            format: 1,
            version: m.version,
            logiciel: m.logiciel.clone(),
            appliquee_le: maintenant(),
            precedente: Some(en_cours.retour),
        };
        self.valider(&etat)?;
        self.consigner("appliquee", &m.logiciel, m.version);
        // Une seule version précédente gardée.
        for e in std::fs::read_dir(self.travail())?.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if (n.starts_with("avant-") || n.starts_with("apres-")) && n != dossier {
                retirer(&e.path())?;
            }
        }
        retirer(&self.travail().join("travail"))?;
        Ok(Issue::Appliquee {
            version: m.version,
            redemarrer: self.racine.join("run/reboot-required").exists(),
        })
    }

    /// Point de non-retour : état écrit PUIS opération close. Une coupure entre les deux revient en
    /// arrière au démarrage (`en-cours.json` l'emporte), jamais dans un état mêlé.
    fn valider(&self, etat: &Etat) -> Result<()> {
        let t = self.travail();
        ecrire(
            &t.join("etat.json"),
            &serde_json::to_vec_pretty(etat)?,
            0o600,
        )?;
        std::fs::remove_file(t.join("en-cours.json"))?;
        synchroniser(&t)
    }

    fn consigner(&self, resultat: &str, logiciel: &str, version: u64) {
        if let Err(e) = self.action(&["consigner", resultat, logiciel, &version.to_string()]) {
            eprintln!("maj-serveur : ATTENTION : journal d'audit non complété : {e:#}");
        }
    }

    fn installer(&self, p: &paquet::Paquet, obsoletes: &[String], sauve: &Path) -> Result<()> {
        let c = &p.dossier;
        if c.join("debs").is_dir() {
            info("paquets Debian");
            self.action(&["paquets", c.join("debs").to_str().context("chemin")?])?;
        }
        info("fichiers du serveur");
        self.desarchiver(&c.join("fichiers.tar"))?;
        for f in obsoletes {
            retirer(&self.p(f))?;
        }
        if c.join("iso-bornes").is_dir() {
            info("ISO des bornes");
            let (d, garde) = (self.p(ISO), sauve.join("iso-bornes"));
            if d.exists() {
                std::fs::rename(&d, &garde)?;
            }
            let neuf = c.join("iso-bornes");
            for e in std::fs::read_dir(&neuf)? {
                std::fs::set_permissions(e?.path(), std::fs::Permissions::from_mode(0o444))?;
            }
            std::fs::set_permissions(&neuf, std::fs::Permissions::from_mode(0o755))?;
            std::fs::rename(&neuf, &d)?;
        }
        info("configuration");
        self.action(&["configurer", &p.manifeste.identifiant])?;
        let nouvelle = c.join("cles/maj-serveur.pub");
        if nouvelle.is_file() {
            info("nouvelle clé de signature des mises à jour du serveur");
            ecrire(&self.p(CLE), &std::fs::read(&nouvelle)?, 0o644)?;
        }
        info("démarrage des services");
        self.action(&["demarrer"])?;
        info("contrôle du serveur");
        self.action(&["controler"])
    }

    /// Remet la version précédente. Rejouable : une coupure pendant le retour se reprend.
    fn restaurer(&self, e: &EnCours) -> Result<()> {
        let sauve = self.travail().join(&e.retour.dossier);
        for a in ["logiciel.tar", "donnees.tar"] {
            if !sauve.join(a).is_file() {
                bail!("sauvegarde absente : {}", sauve.join(a).display());
            }
        }
        // Le script en place peut être celui d'une version à moitié installée.
        if let Err(x) = self.action(&["arreter"]) {
            info(&format!("arrêt des services : {x:#}"));
        }
        for f in &e.retour.ajoutes {
            retirer(&self.p(f))?;
        }
        for u in UNITES {
            retirer(&self.p(u))?;
        }
        self.desarchiver(&sauve.join("logiciel.tar"))?;
        if sauve.join("iso-bornes").exists() {
            retirer(&self.p(ISO))?;
            std::fs::rename(sauve.join("iso-bornes"), self.p(ISO))?;
        }
        if !e.retour.donnees_lisibles {
            info("données restaurées (écrites dans un format inconnu de cette version)");
            let apres = self.travail().join(format!("apres-{}", e.version));
            // Gardées à part une seule fois : un retour repris ne doit pas les écraser.
            if !apres.join("donnees.tar").is_file() {
                retirer(&apres)?;
                DirBuilder::new().mode(0o700).create(&apres)?;
                let partiel = apres.join("partiel.tar");
                let chemins: Vec<String> = DONNEES.iter().map(|s| s.to_string()).collect();
                self.archiver(&partiel, &chemins)?;
                std::fs::rename(&partiel, apres.join("donnees.tar"))?;
                synchroniser(&apres)?;
            }
            for d in DONNEES {
                retirer(&self.p(d))?;
            }
            self.desarchiver(&sauve.join("donnees.tar"))?;
        }
        self.action(&["demarrer"])?;
        self.action(&["controler"])?;
        self.valider(&e.avant)?;
        retirer(&sauve)?; // sauvegarde consommée
        retirer(&self.travail().join("travail"))
    }

    /// Au démarrage du serveur, après une coupure pendant une opération.
    pub fn reprendre(&self) -> Result<bool> {
        let _v = self.verrou()?;
        let Some(e) = self.en_cours()? else {
            return Ok(false);
        };
        info(&format!(
            "opération interrompue (version {}) : retour à la {}",
            e.version, e.avant.logiciel
        ));
        self.restaurer(&e)?;
        self.consigner("interrompue-retour", &e.logiciel, e.version);
        Ok(true)
    }

    /// Retour demandé vers la version précédente. `perdre_donnees` : accepté par l'administrateur
    /// quand la version précédente ne sait pas lire les données actuelles.
    pub fn revenir(&self, perdre_donnees: bool) -> Result<String> {
        let _v = self.verrou()?;
        self.refuser_si_interrompue()?;
        let etat = self.etat()?;
        let Some(prec) = etat.precedente.clone() else {
            bail!("aucune version précédente conservée");
        };
        if !prec.donnees_lisibles && !perdre_donnees {
            bail!(
                "la {} ne sait pas lire les données actuelles : revenir remet celles du jour de la \
                 mise à jour (bornes enrôlées ou RÉVOQUÉES, comptes et journal postérieurs à refaire). \
                 Pour l'accepter : « revenir --confirmer --restaurer-donnees »",
                prec.logiciel
            );
        }
        let e = EnCours {
            format: 1,
            version: etat.version,
            logiciel: etat.logiciel.clone(),
            avant: Etat {
                format: 1,
                version: prec.version,
                logiciel: prec.logiciel.clone(),
                appliquee_le: maintenant(),
                precedente: None,
            },
            retour: prec.clone(),
        };
        ecrire(
            &self.travail().join("en-cours.json"),
            &serde_json::to_vec_pretty(&e)?,
            0o600,
        )?;
        self.restaurer(&e)
            .context("retour arrière interrompu : relancer « reprendre »")?;
        self.consigner("retour-demande", &prec.logiciel, prec.version);
        Ok(prec.logiciel)
    }
}
