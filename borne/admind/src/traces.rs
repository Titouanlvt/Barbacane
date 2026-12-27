//! Trace des opérations dans le rapport local (v2.12.0) : clé source, clé de sortie, opération,
//! résultat. Demandée par l'interface, sans PIN ; écrite par admind (root), aussi au journal système.
//!
//! Le dossier des rapports appartient à l'analyseur, qui lit des fichiers hostiles : aucun lien n'y
//! est suivi, et un rapport complété est remplacé par renommage.

use crate::Ctx;
use crate::journaux::ouvrir_sans_lien;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// Rapport local, dont seules les opérations sont relues (la liste des fichiers peut être énorme).
type Rapport = BTreeMap<String, Box<RawValue>>;

const OPERATIONS: [&str; 7] = [
    "analyse",
    "copie",
    "clé démarrable reconstruite",
    "blanchiment",
    "image officielle",
    "réécriture de l'image",
    "gravure",
];
const RAPPORT_MAX: u64 = 1 << 30;
/// Rapport en cours d'écriture ; une coupure de courant peut en laisser un, supprimé au démarrage.
pub const TEMPORAIRE: &str = ".rapport-";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Operation {
    operation: String,
    /// Borne qui identifie ses utilisateurs : qui a fait l'opération
    #[serde(default, skip_serializing_if = "Option::is_none")]
    utilisateur: Option<String>,
    source: Option<Support>,
    destination: Option<Support>,
    /// Format de la clé de sortie, ou image officielle copiée
    detail: String,
    debut: String,
    fin: Option<String>,
    /// « en cours », « réussite » ou « échec »
    resultat: String,
    erreur: String,
}

/// Clé ou disque. Fabricant, modèle et série sont des textes donnés par le support lui-même.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Support {
    fabricant: String,
    modele: String,
    serie: String,
    vendorid: u16,
    productid: u16,
}

/// Texte venu d'une clé : une seule ligne (pas de fausse entrée de journal), longueur bornée.
fn propre(v: &Value) -> String {
    v.as_str()
        .unwrap_or_default()
        .trim()
        .chars()
        .map(|c| match c {
            '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                '\u{fffd}'
            }
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .take(256)
        .collect()
}

impl Support {
    fn lire(v: &Value) -> Option<Self> {
        let nombre = |k: &str| v[k].as_u64().and_then(|n| u16::try_from(n).ok());
        Some(Support {
            fabricant: propre(&v["fabricant"]),
            modele: propre(&v["modele"]),
            serie: propre(&v["serie"]),
            vendorid: nombre("vendorid")?,
            productid: nombre("productid")?,
        })
    }
}

impl std::fmt::Display for Support {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04x}:{:04x} « {} {} » série « {} »",
            self.vendorid, self.productid, self.fabricant, self.modele, self.serie
        )
    }
}

/// Clé décrite par l'interface, pour le journal.
pub fn support_lisible(v: &Value) -> String {
    Support::lire(v).map_or("inconnue".into(), |s| s.to_string())
}

fn uuid_valide(s: &str) -> bool {
    s.len() == 36 && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
}

/// Nom d'un rapport : « AAAAMMJJ-HHMMSS-<uuid>.json ».
fn nom_valide(s: &str) -> bool {
    s.strip_suffix(".json").is_some_and(|n| {
        n.len() == 52
            && n.is_ascii()
            && n.bytes().take(16).enumerate().all(|(i, c)| match i {
                8 | 15 => c == b'-',
                _ => c.is_ascii_digit(),
            })
            && uuid_valide(&n[16..])
    })
}

fn date() -> String {
    jiff::ZonedDateTime::now().to_string()
}

impl Ctx {
    pub fn nettoyer_temporaires(&self) {
        for e in std::fs::read_dir(&self.conf.reports_dir)
            .into_iter()
            .flatten()
            .flatten()
        {
            if e.file_name()
                .as_encoded_bytes()
                .starts_with(TEMPORAIRE.as_bytes())
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    fn lire_rapport(&self, nom: &str) -> Result<Rapport> {
        let f = ouvrir_sans_lien(&self.conf.reports_dir.join(nom))?;
        let mut o = Vec::new();
        f.take(RAPPORT_MAX).read_to_end(&mut o)?;
        serde_json::from_slice(&o).context("rapport illisible")
    }

    /// Écrit le rapport entier à côté puis le met à sa place (un lien posé là est remplacé, jamais
    /// suivi). Dans le même dossier : sous systemd, l'état d'admind est un montage à part, d'où
    /// aucun renommage n'est possible. L'analyseur, maître du dossier, pourrait remplacer le
    /// temporaire, mais pas mieux que le rapport fini ; admind n'écrit que par le descripteur
    /// ouvert (O_EXCL), jamais par le nom.
    fn ecrire_rapport(&self, nom: &str, r: &Rapport) -> Result<()> {
        let mut t = tempfile::Builder::new()
            .prefix(TEMPORAIRE)
            .tempfile_in(&self.conf.reports_dir)?;
        serde_json::to_writer_pretty(&mut t, r)?;
        t.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o640))?;
        let groupe = std::fs::metadata(&self.conf.reports_dir)?.gid();
        let _ = std::os::unix::fs::fchown(t.as_file(), None, Some(groupe));
        t.as_file().sync_all()?;
        t.persist(self.conf.reports_dir.join(nom))?;
        Ok(())
    }

    /// `id` : analyse concernée. Sans rapport local (image officielle copiée sans analyse, analyse
    /// interrompue, analyseur central), un rapport réduit est créé.
    fn trouver_rapport(&self, id: &str) -> Result<(String, Rapport)> {
        if uuid_valide(id) {
            let fin = format!("-{id}.json");
            let nom = std::fs::read_dir(&self.conf.reports_dir)?
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .find(|n| n.ends_with(&fin) && nom_valide(n));
            if let Some(n) = nom {
                let r = self.lire_rapport(&n)?;
                return Ok((n, r));
            }
        }
        let id = if uuid_valide(id) {
            id.to_string()
        } else {
            crate::nominatif::uuid()?
        };
        let nom = format!(
            "{}-{id}.json",
            jiff::ZonedDateTime::now().strftime("%Y%m%d-%H%M%S")
        );
        let mut r = Rapport::new();
        r.insert("id".into(), to_raw_value(&id)?);
        r.insert("status".into(), to_raw_value("sans rapport d'analyse")?);
        r.insert("started".into(), to_raw_value(&date())?);
        Ok((nom, r))
    }

    fn operations(r: &Rapport) -> Result<Vec<Operation>> {
        r.get("operations")
            .map_or(Ok(Vec::new()), |o| Ok(serde_json::from_str(o.get())?))
    }

    /// Début d'une opération (ou opération déjà finie si `resultat` est donné). Rend de quoi
    /// l'achever : `{"rapport": nom, "numero": n}`.
    pub fn trace_debut(&self, req: &Value) -> Result<Value> {
        let operation = req["operation"].as_str().unwrap_or_default();
        if !OPERATIONS.contains(&operation) {
            bail!("opération inconnue");
        }
        let mut o = Operation {
            operation: operation.into(),
            utilisateur: self.auteur()?,
            source: Support::lire(&req["source"]),
            destination: Support::lire(&req["destination"]),
            detail: propre(&req["detail"]),
            debut: date(),
            fin: None,
            resultat: "en cours".into(),
            erreur: String::new(),
        };
        if !req["reussite"].is_null() {
            // Inscrite après coup : le début se déduit de la durée mesurée.
            let duree =
                jiff::SignedDuration::from_secs(req["duree"].as_i64().unwrap_or(0).clamp(0, 86400));
            o.debut = (jiff::ZonedDateTime::now() - duree).to_string();
            finir(&mut o, req)?;
        }
        journaliser(&o);
        let (nom, mut r) = self.trouver_rapport(req["id"].as_str().unwrap_or_default())?;
        let mut ops = Self::operations(&r)?;
        let numero = ops.len();
        ops.push(o);
        r.insert("operations".into(), to_raw_value(&ops)?);
        self.ecrire_rapport(&nom, &r)?;
        Ok(json!({"rapport": nom, "numero": numero}))
    }

    pub fn trace_fin(&self, req: &Value) -> Result<Value> {
        let nom = req["rapport"].as_str().unwrap_or_default();
        if !nom_valide(nom) {
            bail!("rapport inconnu");
        }
        let mut r = self.lire_rapport(nom)?;
        let mut ops = Self::operations(&r)?;
        let o = req["numero"]
            .as_u64()
            .and_then(|n| ops.get_mut(n as usize))
            .filter(|o| o.fin.is_none())
            .context("opération inconnue ou déjà terminée")?;
        finir(o, req)?;
        journaliser(o);
        r.insert("operations".into(), to_raw_value(&ops)?);
        self.ecrire_rapport(nom, &r)?;
        Ok(json!({"ok": true}))
    }
}

fn finir(o: &mut Operation, req: &Value) -> Result<()> {
    let ok = req["reussite"].as_bool().context("résultat manquant")?;
    o.resultat = if ok { "réussite" } else { "échec" }.into();
    o.erreur = propre(&req["erreur"]);
    o.fin = Some(date());
    Ok(())
}

/// Au journal : supports, opération et résultat ; l'erreur (qui peut nommer des fichiers) reste
/// dans le rapport.
fn journaliser(o: &Operation) {
    let s = |s: &Option<Support>| s.as_ref().map_or("aucune".into(), Support::to_string);
    log::info!(
        "transfert : {} : {}{} ; source {} ; sortie {}{}",
        o.operation,
        o.resultat,
        o.utilisateur
            .as_ref()
            .map_or(String::new(), |u| format!(" ; par {u}")),
        s(&o.source),
        s(&o.destination),
        if o.detail.is_empty() {
            String::new()
        } else {
            format!(" ; {}", o.detail)
        }
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_et_textes_hostiles() {
        assert!(nom_valide(
            "20261224-233000-0123abcd-0123-0123-0123-0123456789ab.json"
        ));
        for n in [
            "../x.json",
            "20261224-233000-../../../../etc/passwd-------------.json",
            "",
        ] {
            assert!(!nom_valide(n), "{n}");
        }
        assert_eq!(propre(&json!("a\nb\u{202e}c")), "a\u{fffd}b\u{fffd}c");
        assert_eq!(propre(&json!("é".repeat(900))).chars().count(), 256);
    }
}
