//! Rapports : JSON pour usbsas (protocole v2), JSON détaillé, texte et HTML
//! lisibles écrits sur la clé de sortie.

use crate::job::{Job, State, Status};
use crate::scan::{Entry, LISTE_BLANCHE, Verdict, human};
use serde_json::{Value, json};
use std::collections::HashSet;

/// Réponse attendue par usbsas (`usbsas-net/src/analyzer.rs`, `AnalyzeReport`).
/// Seuls les fichiers de la clé source y figurent, clés sans `/` initial.
pub fn usbsas(job: &Job, s: &State) -> Value {
    if s.status != Status::Scanned {
        return json!({"id": job.id, "status": s.status});
    }
    let files: serde_json::Map<String, Value> = s
        .entries
        .iter()
        .filter(|e| e.container.is_none())
        .map(|e| {
            let st = if e.verdict == Verdict::Clean {
                "CLEAN"
            } else {
                "DIRTY"
            };
            (e.path.clone(), json!({"status": st, "sha256": e.sha256}))
        })
        .collect();
    let mut antivirus = json!({"ClamAV": s.antivirus});
    if let Some((nom, version)) = &s.second {
        // usbsas exige les deux champs pour chaque moteur ; la version suffit à décrire celui-ci.
        antivirus[nom] = json!({"version": version, "database_version": ""});
    }
    json!({
        "id": job.id,
        "status": "scanned",
        "version": 2,
        "files": files,
        "antivirus": antivirus,
    })
}

pub fn detailed(job: &Job, s: &State) -> Value {
    let ouverts = conteneurs(&s.entries);
    let copied = s.entries.iter().filter(|e| e.output.is_some()).count();
    let refused = s.entries.iter().filter(|e| is_refusal(e, &ouverts)).count();
    json!({
        "id": job.id,
        "user_id": job.uid,
        "status": s.status,
        "error": s.error,
        "started": s.started.to_string(),
        "finished": s.finished.as_ref().map(|t| t.to_string()),
        "antivirus": {
            "ClamAV": s.antivirus,
            "YARA": s.yara,
            "second": s.second.as_ref().map(|(nom, version)| json!({"nom": nom, "version": version})),
        },
        "summary": {"files": s.entries.len(), "copied": copied, "refused": refused},
        "files": s.entries,
    })
}

/// Chemins des conteneurs ouverts, calculés une fois par rapport (chercher les enfants de chaque
/// refus dans toute la liste durait des minutes avec des centaines de milliers de refus).
fn conteneurs(all: &[Entry]) -> HashSet<&str> {
    all.iter().filter_map(|e| e.container.as_deref()).collect()
}

/// Archive refusée dont le contenu a été extrait (chaque fichier a son propre verdict).
fn is_unpacked(e: &Entry, conteneurs: &HashSet<&str>) -> bool {
    e.verdict == Verdict::Dirty && conteneurs.contains(e.path.as_str())
}

/// Un refus à signaler à l'utilisateur.
fn is_refusal(e: &Entry, conteneurs: &HashSet<&str>) -> bool {
    e.verdict == Verdict::Dirty && !is_unpacked(e, conteneurs)
}

/// Nom affichable : sans caractère de contrôle (un saut de ligne permettrait d'écrire de fausses
/// lignes « [OK] » dans le rapport) ni marque de sens d'écriture (`gpj.exe` affiché `exe.jpg`).
fn lisible(x: &str) -> String {
    x.chars()
        .map(|c| match c {
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                '\u{fffd}'
            }
            '\u{2028}' | '\u{2029}' => '\u{fffd}',
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .collect()
}

/// Moteurs passés après ClamAV, tels qu'écrits dans les rapports.
fn moteurs(s: &State) -> String {
    let mut m = String::new();
    if s.yara {
        m += " + YARA";
    }
    if let Some((nom, version)) = &s.second {
        m += &lisible(format!(" + {nom} {version}").trim_end());
    }
    m
}

/// Fichiers qu'aucun moteur n'a lus, y compris dans une archive copiée entière.
fn non_analyses(s: &State) -> Vec<&Entry> {
    s.entries
        .iter()
        .filter(|e| e.engine.as_deref() == Some(LISTE_BLANCHE))
        .collect()
}

pub fn text(job: &Job, s: &State, device: &str) -> String {
    let ouverts = conteneurs(&s.entries);
    let mut t = String::new();
    t += "BARBACANE — RAPPORT DE TRANSFERT\n================================\n\n";
    t += &format!(
        "Date            : {}\n",
        s.started.strftime("%d/%m/%Y %H:%M:%S")
    );
    t += &format!("Clé source      : {}\n", lisible(device));
    t += &format!("Identifiant     : {}\n", job.id);
    t += &format!(
        "Antivirus       : ClamAV {} (base {} du {}){}\n\n",
        s.antivirus.version,
        s.antivirus.database_version,
        s.antivirus.database_timestamp,
        moteurs(s)
    );
    let copied: Vec<_> = s.entries.iter().filter(|e| e.output.is_some()).collect();
    let refused: Vec<_> = s
        .entries
        .iter()
        .filter(|e| is_refusal(e, &ouverts))
        .collect();
    t += &format!("FICHIERS COPIÉS ({})\n", copied.len());
    for e in &copied {
        t += &format!(
            "  [OK]     {}  ({})\n",
            lisible(e.output.as_deref().unwrap_or_default()),
            human(e.size)
        );
    }
    let reconnus = non_analyses(s);
    if !reconnus.is_empty() {
        t += &format!(
            "\nRECONNUS PAR LA LISTE DE L'ADMINISTRATEUR, NON ANALYSÉS ({})\n",
            reconnus.len()
        );
        for e in &reconnus {
            t += &format!("  [LISTE]  {}\n", lisible(&e.path));
        }
    }
    t += &format!("\nFICHIERS REFUSÉS ({})\n", refused.len());
    for e in &refused {
        t += &format!(
            "  [REFUSÉ] {}\n           raison : {}\n",
            lisible(&e.path),
            lisible(&e.reason)
        );
    }
    let unpacked: Vec<_> = s
        .entries
        .iter()
        .filter(|e| is_unpacked(e, &ouverts))
        .collect();
    if !unpacked.is_empty() {
        t += &format!(
            "\nARCHIVES NON COPIÉES, REMPLACÉES PAR LEUR CONTENU SAIN ({})\n",
            unpacked.len()
        );
        for e in &unpacked {
            t += &format!(
                "  [ARCHIVE] {}  →  {}.extrait/\n            raison : {}\n",
                lisible(&e.path),
                lisible(&e.path),
                lisible(&e.reason)
            );
        }
    }
    t += "\nLes fichiers refusés ne sont pas copiés. En cas de doute, contactez votre administrateur.\n";
    t
}

/// Couleur de la charte (thème Jour) : `docs/charte/jetons.toml` reste la seule source.
fn jeton(nom: &str) -> &'static str {
    include_str!("../../../docs/charte/jetons.toml")
        .lines()
        .skip_while(|l| *l != "[couleur.jour]")
        .filter_map(|l| l.split_once(" = "))
        .find(|(n, _)| *n == nom)
        .map_or("inherit", |(_, v)| v.trim_matches('"'))
}

pub fn html(job: &Job, s: &State, device: &str) -> String {
    let ouverts = conteneurs(&s.entries);
    let esc = |x: &str| {
        lisible(x)
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let mut rows_ok = String::new();
    let mut rows_ko = String::new();
    let mut rows_ar = String::new();
    for e in &s.entries {
        if let Some(o) = &e.output {
            rows_ok += &format!(
                "<tr><td>{}</td><td>{}</td><td><code>{}</code></td></tr>\n",
                esc(o),
                human(e.size),
                e.sha256
            );
        } else if is_unpacked(e, &ouverts) {
            rows_ar += &format!(
                "<tr><td>{}</td><td>{}</td></tr>\n",
                esc(&e.path),
                esc(&e.reason)
            );
        } else if is_refusal(e, &ouverts) {
            rows_ko += &format!(
                "<tr><td>{}</td><td>{}</td></tr>\n",
                esc(&e.path),
                esc(&e.reason)
            );
        }
    }
    let mut reconnus = String::new();
    for e in non_analyses(s) {
        reconnus += &format!("<li>{}</li>\n", esc(&e.path));
    }
    if !reconnus.is_empty() {
        reconnus = format!(
            "<h2>Reconnus par la liste de l'administrateur, non analysés</h2><ul>\n{reconnus}</ul>\n"
        );
    }
    format!(
        r#"<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Rapport Barbacane</title>
<style>:root{{color-scheme:light}}body{{font:15px/1.5 "Atkinson Hyperlegible",system-ui,sans-serif;margin:0;color:{encre};background:{surface}}}
header{{background:{bandeau};color:{sur_bandeau};padding:16px 32px;border-bottom:4px solid {laiton}}}main{{padding:16px 32px 32px}}
h1{{font:600 28px/34px "Barlow Condensed","Arial Narrow",sans-serif;margin:0}}h2{{font:600 20px/26px "Barlow Condensed","Arial Narrow",sans-serif;margin:24px 0 8px}}
table{{border-collapse:collapse;width:100%;background:{surface_haute}}}td,th{{border:1px solid {trait_};padding:6px 12px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}
th{{background:{sol_bas}}}.ok{{color:{sain}}}.ko{{color:{menace}}}code{{font:13px "JetBrains Mono",monospace}}@media print{{body{{background:none}}}}</style></head>
<body><header><h1>Barbacane — rapport de transfert</h1></header><main>
<p>Date : {date}<br>Clé source : {dev}<br>Identifiant : {id}<br>Antivirus : ClamAV {av} (base {db} du {dbd}){yara}</p>
<h2 class="ok">✓ Fichiers copiés</h2><table><tr><th>Fichier</th><th>Taille</th><th>SHA-256</th></tr>
{rows_ok}</table>
{reconnus}<h2 class="ko">✕ Fichiers refusés</h2><table><tr><th>Fichier</th><th>Raison</th></tr>
{rows_ko}</table>
<h2>Archives non copiées, remplacées par leur contenu sain</h2><table><tr><th>Archive</th><th>Raison</th></tr>
{rows_ar}</table></main></body></html>
"#,
        date = s.started.strftime("%d/%m/%Y %H:%M:%S"),
        dev = esc(device),
        id = job.id,
        av = esc(&s.antivirus.version),
        db = esc(&s.antivirus.database_version),
        dbd = esc(&s.antivirus.database_timestamp),
        yara = esc(&moteurs(s)),
        encre = jeton("encre"),
        surface = jeton("surface"),
        surface_haute = jeton("surface_haute"),
        sol_bas = jeton("sol_bas"),
        bandeau = jeton("bandeau"),
        sur_bandeau = jeton("sur_bandeau"),
        laiton = jeton("laiton"),
        trait_ = jeton("trait"),
        sain = jeton("sain"),
        menace = jeton("menace"),
    )
}

#[cfg(test)]
mod tests {
    use super::{jeton, lisible};

    #[test]
    fn couleurs_de_la_charte() {
        for n in [
            "encre",
            "surface",
            "surface_haute",
            "sol_bas",
            "bandeau",
            "sur_bandeau",
            "laiton",
            "trait",
            "sain",
            "menace",
        ] {
            let v = jeton(n);
            assert!(v.len() == 7 && v.starts_with('#'), "{n} : {v}");
        }
    }

    #[test]
    fn noms_affiches_sur_une_ligne() {
        assert_eq!(lisible("été (2).txt"), "été (2).txt");
        assert_eq!(lisible("a\n  [OK]     b"), "a\u{fffd}  [OK]     b");
        assert_eq!(lisible("\u{202e}gpj.exe"), "\u{fffd}gpj.exe");
    }
}
