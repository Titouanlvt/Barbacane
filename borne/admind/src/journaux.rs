//! Conservation des journaux et des rapports, exports suivis et alertes (v2.12.0).
//!
//! Règle : rien n'est supprimé par ancienneté tant qu'un export confirmé ne l'a pas emporté. La
//! purge n'a donc lieu qu'à la confirmation d'un export. Seule la taille maximale du journal
//! système peut encore effacer des entrées : une alerte s'affiche avant.

use crate::{Ctx, now};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Durées proposées (années).
pub const DUREES: [u64; 3] = [1, 3, 5];
const GO: u64 = 1 << 30;
/// Place laissée libre sur le disque après la préparation d'un export.
const MARGE: u64 = GO;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Conservation {
    pub annees: u64,
}

impl Default for Conservation {
    fn default() -> Self {
        Conservation { annees: 1 }
    }
}

/// Ce qui a déjà quitté la borne. Un rapport est reconnu à son nom ET à sa date de modification :
/// complété après un export, il est exporté de nouveau.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Exports {
    /// Dernière entrée du journal système exportée (curseur journald)
    curseur: Option<String>,
    /// Horodatage Unix du dernier export confirmé
    date: Option<i64>,
    rapports: BTreeMap<String, i64>,
    /// Dernier export confirmé : son numéro, et l'empreinte de son manifeste (chaînage)
    numero: u64,
    manifeste: Option<String>,
}

const EXPORTS: &str = "exports.json";
/// Export préparé, en attente de la confirmation d'écriture sur la clé.
const PREPARE: &str = "export-prepare.json";
pub const CONSERVATION: &str = "conservation.json";

/// Date de modification (ns) d'un fichier ordinaire ; `None` pour tout le reste. Le dossier des
/// rapports appartient à l'analyseur : ses liens ne sont jamais suivis.
fn date_fichier(p: &Path) -> Option<i64> {
    let m = std::fs::symlink_metadata(p).ok()?;
    m.is_file()
        .then(|| m.mtime().saturating_mul(1_000_000_000) + m.mtime_nsec())
}

/// Ouvre un fichier ordinaire sans suivre de lien (dossier écrit par l'analyseur).
pub fn ouvrir_sans_lien(p: &Path) -> Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    if !f.metadata()?.is_file() {
        bail!("{} n'est pas un fichier ordinaire", p.display());
    }
    Ok(f)
}

/// (taille totale, espace libre) du système de fichiers de `p`.
pub fn espace(p: &Path) -> Option<(u64, u64)> {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY : chemin terminé par NUL, structure de sortie initialisée.
    (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0).then(|| {
        (
            st.f_blocks as u64 * st.f_frsize as u64,
            st.f_bavail as u64 * st.f_frsize as u64,
        )
    })
}

/// Taille d'une arborescence (journal système : un dossier par machine).
fn taille(d: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(d) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => taille(&e.path()),
            Ok(m) => m.blocks() * 512,
            Err(_) => 0,
        })
        .sum()
}

/// Taille que le journal peut vraiment atteindre : journald laisse aussi 15 % du disque libre
/// (4 Gio au plus).
fn limite_journal(annees: u64, octets: u64, total: u64, libre: u64) -> u64 {
    let garde = (total * 15 / 100).min(4 * GO);
    (annees * GO).min(octets + libre.saturating_sub(garde))
}

/// Alerte à afficher. `non_exporte` : part (0 à 100) de la période couverte par le journal qui n'a
/// pas encore été exportée.
fn alerte(octets: u64, limite: u64, non_exporte: u64, total: u64, libre: u64) -> Option<String> {
    let plein = octets * 100 / limite.max(1);
    if plein >= 80 && non_exporte >= 50 {
        return Some(format!(
            "Journal plein à {} % : exportez les journaux, sinon les plus anciens seront effacés",
            plein.min(100)
        ));
    }
    if libre < (total / 20).min(2 * GO) {
        return Some(
            "Disque presque plein : exportez les journaux, sinon de nouveaux rapports pourraient manquer"
                .into(),
        );
    }
    None
}

impl Ctx {
    pub fn conservation(&self) -> u64 {
        self.read_json::<Conservation>(CONSERVATION).annees
    }

    /// Réglage de journald, réécrit au démarrage d'admind et à chaque changement de durée. Le nom
    /// passe après `barbacane.conf`. Aucune suppression par ancienneté ni par nombre de fichiers.
    pub fn appliquer_journald(&self) -> Result<()> {
        let texte = format!(
            "# Écrit par barbacane-admind (durée de conservation : {0} an(s)).\n[Journal]\nSystemMaxUse={0}G\nSystemMaxFiles=100000\nMaxRetentionSec=0\n",
            self.conservation()
        );
        let p = &self.conf.journald_conf;
        if std::fs::read_to_string(p).is_ok_and(|t| t == texte) {
            return Ok(());
        }
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, texte)?;
        std::fs::rename(tmp, p)?;
        self.run(&["systemctl", "restart", "systemd-journald"])?;
        Ok(())
    }

    /// Change la durée, après contrôle de la place : 1 Go de journal par an, autant de rapports.
    pub fn set_conservation(&self, annees: u64) -> Result<()> {
        if !DUREES.contains(&annees) {
            bail!("durée de conservation : 1, 3 ou 5 ans");
        }
        let minimum = self.profil().minimum_annees();
        if annees < minimum {
            bail!(
                "le profil « {} » demande {minimum} ans au moins",
                self.profil().nom()
            );
        }
        let ancienne = self.conservation();
        if annees > ancienne {
            let (_, libre) = espace(&self.conf.state_dir).context("espace disque inconnu")?;
            let besoin = (2 * annees * GO).saturating_sub(taille(&self.conf.journal_dir));
            if libre < besoin {
                bail!(
                    "place insuffisante pour {annees} ans : {} Go nécessaires, {} Go libres",
                    besoin.div_ceil(GO),
                    libre / GO
                );
            }
        }
        self.write_json(CONSERVATION, &Conservation { annees })?;
        self.appliquer_journald()?;
        log::info!("conservation des journaux et rapports : {annees} an(s) (avant : {ancienne})");
        Ok(())
    }

    /// Rapports présents : nom → date de modification. Un nom inhabituel (saut de ligne…) pourrait
    /// tromper la lecture du manifeste signé : ignoré, comme les liens.
    fn rapports(&self) -> BTreeMap<String, i64> {
        std::fs::read_dir(&self.conf.reports_dir)
            .map(|rd| {
                rd.flatten()
                    // `status` n'attend pas la fin d'une écriture
                    .filter(|e| {
                        !e.file_name()
                            .as_encoded_bytes()
                            .starts_with(crate::traces::TEMPORAIRE.as_bytes())
                    })
                    .filter_map(|e| {
                        Some((e.file_name().into_string().ok()?, date_fichier(&e.path())?))
                    })
                    .filter(|(n, _)| {
                        n.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn etat_journaux(&self) -> Value {
        let ex: Exports = self.read_json(EXPORTS);
        let rapports = self.rapports();
        let a_exporter = rapports
            .iter()
            .filter(|(n, d)| ex.rapports.get(*n) != Some(*d))
            .count();
        let (total, libre) = espace(&self.conf.reports_dir).unwrap_or((0, 0));
        let octets = taille(&self.conf.journal_dir);
        let limite = limite_journal(self.conservation(), octets, total, libre);
        // Plus ancienne entrée : utile seulement quand le journal se remplit.
        let non_exporte = if octets * 100 / limite.max(1) < 80 {
            0
        } else {
            let debut = self
                .run(&[
                    "journalctl",
                    "-q",
                    "--no-pager",
                    "--lines=+1",
                    "-o",
                    "short-unix",
                ])
                .ok()
                .and_then(|s| s.split('.').next()?.trim().parse::<i64>().ok());
            match (ex.date, debut) {
                (Some(e), Some(d)) => {
                    ((now() - e.max(d)).max(0) * 100 / (now() - d).max(1)).clamp(0, 100) as u64
                }
                _ => 100,
            }
        };
        json!({
            "annees": self.conservation(),
            "minimum": self.profil().minimum_annees(),
            "journal_octets": octets,
            "journal_max": limite,
            "dernier_export": ex.date,
            "dernier_numero": ex.numero,
            "rapports_a_exporter": a_exporter,
            "alerte": alerte(octets, limite, non_exporte, total, libre),
        })
    }

    /// Prépare l'export dans le dossier lu par usbsas : tout ce qui n'a pas encore été exporté, ou
    /// tout (`complet`). Rien n'est marqué exporté avant [`Self::confirmer_export`].
    pub fn prepare_export(&self, complet: bool) -> Result<Value> {
        crate::vider_dossier(&self.conf.export_dir)?;
        let r = self.remplir_export(complet);
        if r.is_err() {
            // Disque plein par exemple : ne pas garder un export partiel.
            let _ = crate::vider_dossier(&self.conf.export_dir);
            let _ = std::fs::remove_file(self.path(PREPARE));
        }
        r
    }

    fn remplir_export(&self, complet: bool) -> Result<Value> {
        let dir = &self.conf.export_dir;
        let ex: Exports = self.read_json(EXPORTS);
        let presents = self.rapports();
        let choisis: Vec<&String> = presents
            .iter()
            .filter(|(n, d)| complet || ex.rapports.get(*n) != Some(*d))
            .map(|(n, _)| n)
            .collect();
        // Place : copie des rapports, et journal en texte (moins gros que ses fichiers).
        let besoin = taille(&self.conf.journal_dir)
            + choisis
                .iter()
                .filter_map(|n| std::fs::symlink_metadata(self.conf.reports_dir.join(n)).ok())
                .map(|m| m.len())
                .sum::<u64>();
        if let Some((_, libre)) = espace(dir)
            && libre < besoin + MARGE
        {
            bail!(
                "place insuffisante pour préparer l'export : {} Go nécessaires, {} Go libres",
                (besoin + MARGE).div_ceil(GO),
                libre / GO
            );
        }
        let stamp = jiff::ZonedDateTime::now()
            .strftime("%Y%m%d-%H%M%S")
            .to_string();
        let out = dir.join(format!("barbacane-export-{stamp}"));
        let rapports = out.join("rapports");
        std::fs::create_dir_all(&rapports)?;
        let mut copies = BTreeMap::new();
        for n in choisis {
            let mut f = ouvrir_sans_lien(&self.conf.reports_dir.join(n))?;
            let m = f.metadata()?;
            std::io::copy(&mut f, &mut std::fs::File::create(rapports.join(n))?)?;
            copies.insert(
                n.clone(),
                m.mtime().saturating_mul(1_000_000_000) + m.mtime_nsec(),
            );
        }
        // Heure reculée depuis le dernier export : l'ordre du journal n'est plus sûr, tout reprendre.
        let depuis = ex
            .curseur
            .clone()
            .filter(|_| !complet && ex.date.is_some_and(|d| d <= now()));
        let (curseur, continu) = self.exporter_journal(&out, depuis.as_deref())?;
        let n = copies.len();
        let numero = ex.numero + 1;
        let resume = json!({
            "numero": numero,
            "complet": complet,
            "rapports": n,
            "journal_depuis": if depuis.is_some() { json!(ex.date) } else { Value::Null },
            "journal_continu": continu,
        });
        let mut etat = self.status();
        etat["export"] = resume;
        std::fs::write(out.join("etat.json"), serde_json::to_vec_pretty(&etat)?)?;
        std::fs::write(out.join("comparaison.md"), self.comparaison_md(&etat))?;
        // État des paquets Debian : inventaire de la borne (plus nécessaire pour les mises à jour).
        if !self.conf.dry_run {
            let _ = std::fs::copy("/var/lib/dpkg/status", out.join("dpkg-status"));
        }
        let manifeste = self.signer_export(&out, numero, ex.manifeste.as_deref())?;
        // Lisible par usbsas (source « dossier local »).
        let _ = self.run(&["chmod", "-R", "a+rX", &dir.display().to_string()]);
        self.write_json(
            PREPARE,
            &Exports {
                curseur,
                date: Some(now()),
                rapports: copies,
                numero,
                manifeste: Some(manifeste),
            },
        )?;
        let mut m = format!("{n} rapport(s) et le journal prêts");
        if !continu {
            m += " ; des entrées du journal ont été effacées avant d'avoir été exportées";
            log::warn!("export : entrées du journal effacées avant d'avoir été exportées");
        }
        Ok(json!({"message": m}))
    }

    /// Écrit `journal.txt` en flux. Renvoie le nouveau curseur, et `false` si l'entrée où le dernier
    /// export s'est arrêté n'existe plus (journal plein : il manque des entrées).
    fn exporter_journal(&self, out: &Path, depuis: Option<&str>) -> Result<(Option<String>, bool)> {
        let texte = out.join("journal.txt");
        if self.conf.dry_run {
            std::fs::write(texte, "(journal non disponible en mode test)\n")?;
            return Ok((depuis.map(str::to_string), true));
        }
        let mut continu = true;
        if let Some(c) = depuis {
            let premiere = self.run(&[
                "journalctl",
                "-q",
                "--no-pager",
                "-o",
                "export",
                "--output-fields=PRIORITY",
                &format!("--cursor={c}"),
                "--lines=+1",
            ])?;
            continu = premiere.lines().next() == Some(&format!("__CURSOR={c}"));
        }
        let fc = self.path(".curseur");
        std::fs::write(&fc, depuis.unwrap_or_default())?;
        let r = std::process::Command::new("journalctl")
            .args(["-q", "--no-pager", "-o", "short-iso"])
            .arg(format!("--cursor-file={}", fc.display()))
            .stdout(std::fs::File::create(texte)?)
            .stderr(std::process::Stdio::piped())
            .output()?;
        let c = std::fs::read_to_string(&fc).unwrap_or_default();
        let _ = std::fs::remove_file(&fc);
        if !r.status.success() {
            bail!("journal : {}", String::from_utf8_lossy(&r.stderr).trim());
        }
        let c = c.trim();
        Ok(((!c.is_empty()).then(|| c.to_string()), continu))
    }

    /// L'export a été écrit et relu sur la clé : il est inscrit, puis ce qui a dépassé la durée de
    /// conservation ET a été exporté est supprimé.
    pub fn confirmer_export(&self, cle: &Value) -> Result<String> {
        if !self.path(PREPARE).exists() {
            bail!("aucun export préparé");
        }
        let p: Exports = self.read_json(PREPARE);
        let mut ex: Exports = self.read_json(EXPORTS);
        ex.curseur = p.curseur.or(ex.curseur);
        ex.date = p.date;
        ex.numero = p.numero;
        ex.manifeste = p.manifeste;
        ex.rapports.extend(p.rapports);
        let presents = self.rapports();
        ex.rapports.retain(|n, _| presents.contains_key(n));
        self.write_json(EXPORTS, &ex)?;
        std::fs::remove_file(self.path(PREPARE))?;
        crate::vider_dossier(&self.conf.export_dir)?;

        let annees = self.conservation();
        let limite = (now() - annees as i64 * 366 * 86400).saturating_mul(1_000_000_000);
        let mut purges = 0;
        for (n, d) in presents.iter().filter(|(_, d)| **d < limite) {
            if ex.rapports.get(n) == Some(d)
                && std::fs::remove_file(self.conf.reports_dir.join(n)).is_ok()
            {
                purges += 1;
            }
        }
        // Un fichier de journal couvre un mois au plus : un mois de marge, pour ne rien effacer trop tôt.
        self.run(&[
            "journalctl",
            "-q",
            &format!("--vacuum-time={}d", annees * 366 + 31),
        ])?;
        log::info!(
            "export {} des journaux confirmé, clé {} ; {purges} rapport(s) de plus de {annees} an(s), déjà exporté(s), supprimé(s)",
            ex.numero,
            crate::traces::support_lisible(cle)
        );
        Ok("Journaux et rapports exportés. Vous pouvez retirer la clé.".into())
    }

    /// Après un changement d'heure, le prochain export reprend tout le journal (l'ordre des entrées
    /// n'est plus garanti par leur date).
    pub fn oublier_curseur(&self) -> Result<()> {
        let mut ex: Exports = self.read_json(EXPORTS);
        ex.curseur = None;
        self.write_json(EXPORTS, &ex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alertes() {
        let t = 100 * GO;
        // Peu rempli, ou plein mais déjà exporté : rien.
        assert_eq!(alerte(GO / 2, GO, 100, t, 50 * GO), None);
        assert_eq!(alerte(GO, GO, 10, t, 50 * GO), None);
        assert!(
            alerte(GO * 9 / 10, GO, 100, t, 50 * GO)
                .unwrap()
                .contains("Journal plein")
        );
        assert!(alerte(0, GO, 0, t, GO).unwrap().contains("presque plein"));
        // Petit disque : la limite réelle est celle que journald s'impose, pas 5 Go.
        assert_eq!(limite_journal(5, GO, 20 * GO, 4 * GO), 2 * GO);
        assert_eq!(limite_journal(5, GO, t, 50 * GO), 5 * GO);
    }
}
