//! `barbacane` sur le serveur : mise en service guidée, et les mêmes actions en commandes sans
//! question, pour une personne, un script ou une IA extérieure (`docs/suite/commandes.md`).

mod actions;
mod configuration;
mod etat;
mod guide;
mod installation;
mod maj;
mod outils;
mod reseau;
mod sauvegarde;
mod usb;

use std::collections::BTreeMap;
use std::process::ExitCode;

use anyhow::Result;
use serde_json::{Value, json};

use actions::{ACTIONS, Action, Nature, Opt, Options};
use outils::{Arret, incorrect, refus};

const AIDE: &str = "\
Barbacane en commandes, à la console du serveur.

  sudo barbacane                          mise en service guidée, étape par étape
  sudo barbacane chercher [MOTS]          actions correspondantes, avec leurs options et un exemple
  sudo barbacane executer ACTION [OPTIONS]
      --simuler                           vérifie et dit ce qui serait fait, sans rien changer
      --json                              résultat structuré sur la sortie standard

Codes de retour : 0 fait, 1 échec, 2 demande incorrecte, 3 refus (droits, confirmation, règle du
serveur), 4 occupé. Un secret n'est jamais une option ni un résultat : il est lu sur l'entrée
standard ou saisi au clavier, et affiché à l'écran seulement.
Comptes, quarantaine et clés des disques se gèrent dans la Console, avec sa double validation.
Manuel, chapitre 10.";

fn simple(t: &str) -> Vec<String> {
    let t: String = t
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'à' | 'â' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            c => c,
        })
        .collect();
    t.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Même classement que sur le poste de préparation : début des mots, nom de l'action d'abord.
fn chercher(mots: &str) -> Vec<&'static Action> {
    const VIDES: &[&str] = &[
        "une", "un", "la", "le", "les", "l", "des", "de", "du", "d", "sur", "a", "et", "en",
        "pour", "avec", "dans", "comment", "je", "veux",
    ];
    if let Some(a) = ACTIONS.iter().find(|a| a.nom == mots) {
        return vec![a];
    }
    let cherche: Vec<String> = simple(mots)
        .into_iter()
        .filter(|m| !VIDES.contains(&m.as_str()))
        .map(|m| m.chars().take(5).collect())
        .collect();
    if cherche.is_empty() {
        return ACTIONS.iter().collect();
    }
    let mut notes: Vec<(i32, &Action)> = ACTIONS
        .iter()
        .map(|a| {
            let forts = simple(a.nom);
            let faibles = simple(&format!("{} {}", a.but, a.mots));
            let dans = |v: &[String], m: &str| v.iter().any(|x| x.starts_with(m));
            let n: i32 = cherche
                .iter()
                .map(|m| match (dans(&forts, m), dans(&faibles, m)) {
                    (true, _) => 3,
                    (_, true) => 1,
                    _ => -1,
                })
                .sum();
            // À égalité : l'action dont la description commence par le mot cherché.
            let verbe = simple(a.but)
                .first()
                .is_some_and(|v| v.starts_with(&cherche[0]));
            (n + i32::from(verbe), a)
        })
        .filter(|(n, _)| *n > 0)
        .collect();
    notes.sort_by_key(|(n, _)| -n);
    let haut = notes.first().map_or(0, |(n, _)| *n);
    notes
        .into_iter()
        .take_while(|(n, _)| *n >= haut - 2)
        .take(8)
        .map(|(_, a)| a)
        .collect()
}

fn nature(n: Nature) -> (&'static str, &'static str) {
    match n {
        Nature::Lecture => ("lecture", "ne change rien"),
        Nature::Change => ("agit", ""),
        Nature::Efface => ("efface", "--confirmer obligatoire"),
        Nature::Personne => (
            "personne",
            "à lancer par une personne : secret saisi ou affiché",
        ),
    }
}

fn fiche(a: &Action) -> Value {
    let options: Vec<Value> = a
        .options
        .iter()
        .map(|o| {
            json!({"nom": format!("--{}", o.nom), "valeur": o.valeur, "obligatoire": o.obligatoire,
                "choix": o.choix, "aide": o.aide})
        })
        .collect();
    json!({"action": a.nom, "but": a.but, "nature": nature(a.nature).0,
        "exemple": format!("sudo barbacane executer {}", a.exemple), "options": options})
}

fn montrer_fiche(a: &Action, detail: bool) {
    let n = nature(a.nature).1;
    let n = if n.is_empty() {
        String::new()
    } else {
        format!(" ({n})")
    };
    println!("{}\n    {}{n}", a.nom, a.but);
    if detail {
        for o in a.options {
            let v = if o.choix.is_empty() {
                o.valeur.to_owned()
            } else {
                o.choix.join("|")
            };
            let oblig = if o.obligatoire { "obligatoire ; " } else { "" };
            println!("      {:<34} {oblig}{}", format!("--{} {v}", o.nom), o.aide);
        }
        println!("    Exemple : sudo barbacane executer {}", a.exemple);
    }
}

fn lire_options(a: &Action, args: &[String]) -> Result<Options> {
    let mut r = Options::default();
    let mut v: BTreeMap<String, String> = BTreeMap::new();
    let mut it = args.iter().peekable();
    while let Some(brut) = it.next() {
        let (nom, colle) = match brut.split_once('=') {
            Some((n, c)) => (n, Some(c.to_owned())),
            None => (brut.as_str(), None),
        };
        match nom {
            "--simuler" => {
                r.simuler = true;
                continue;
            }
            "--json" => continue,
            _ => {}
        }
        let o: &Opt = nom
            .strip_prefix("--")
            .and_then(|n| a.options.iter().find(|o| o.nom == n))
            .ok_or_else(|| {
                incorrect(format!(
                    "option inconnue : {nom}. Voir : barbacane chercher {}",
                    a.nom
                ))
            })?;
        let valeur = if o.valeur.is_empty() {
            String::new()
        } else {
            colle
                .or_else(|| it.next_if(|s| !s.starts_with("--")).cloned())
                .ok_or_else(|| incorrect(format!("--{} attend une valeur : {}", o.nom, o.valeur)))?
        };
        if !o.choix.is_empty() && !o.choix.contains(&valeur.as_str()) {
            return Err(incorrect(format!("--{} : {}", o.nom, o.choix.join(" ou "))));
        }
        v.insert(o.nom.into(), valeur);
    }
    if let Some(o) = a
        .options
        .iter()
        .find(|o| o.obligatoire && !v.contains_key(o.nom))
    {
        return Err(incorrect(format!(
            "--{} est obligatoire ({}). Voir : barbacane chercher {}",
            o.nom, o.aide, a.nom
        )));
    }
    r.valeurs = v;
    Ok(r)
}

/// Serveur Barbacane seulement, en root.
fn droits() -> Result<()> {
    if std::path::Path::new("/etc/pve").exists() {
        return Err(refus("hôte Proxmox VE détecté : refus"));
    }
    // SAFETY : geteuid n'a ni argument ni échec.
    if unsafe { libc::geteuid() } != 0 {
        return Err(refus("à lancer avec sudo"));
    }
    outils::reglages().map(drop)
}

/// Lance une action et transmet le nouvel état à la Console.
fn faire(a: &Action, o: &Options) -> Result<Value> {
    if !matches!(a.nom, "configuration.exemple" | "configuration.controler") {
        droits()?;
    }
    let v = (a.faire)(o)?;
    if a.nature != Nature::Lecture && !o.simuler {
        // Les réglages que l'action vient d'écrire ne sont pas une anomalie d'intégrité.
        if let Err(e) = outils::lancer(&[outils::INTEGRITE, "reglages"], None) {
            eprintln!("référence d'intégrité non mise à jour : {e:#}");
        }
        // L'action a réussi : un état non transmis se rattrape à la publication suivante.
        if let Err(e) = etat::publier() {
            eprintln!("Console non prévenue : {e:#}");
        }
    }
    Ok(v)
}

fn texte(v: &Value, marge: &str) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                match x {
                    Value::Null => {}
                    Value::Object(_) => {
                        println!("{marge}{k} :");
                        texte(x, &format!("{marge}  "));
                    }
                    Value::Array(l) if l.is_empty() => println!("{marge}{k} : aucun"),
                    Value::Array(l) => {
                        println!("{marge}{k} :");
                        for y in l {
                            println!("{marge}  - {}", en_ligne(y));
                        }
                    }
                    _ => println!("{marge}{k} : {}", en_ligne(x)),
                }
            }
        }
        _ => println!("{marge}{}", en_ligne(v)),
    }
}

fn en_ligne(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::Bool(b) => if *b { "oui" } else { "non" }.into(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(l) => l.iter().map(en_ligne).collect::<Vec<_>>().join(", "),
        Value::Object(m) => m
            .iter()
            .filter(|(_, x)| !x.is_null())
            .map(|(k, x)| match x {
                Value::String(s) => s.clone(),
                _ => format!("{k}={}", en_ligne(x)),
            })
            .collect::<Vec<_>>()
            .join("   "),
    }
}

fn executer(nom: &str, args: &[String]) -> u8 {
    let en_json = args.iter().any(|a| a == "--json");
    let r = ACTIONS
        .iter()
        .find(|a| a.nom == nom)
        .ok_or_else(|| {
            let p: Vec<&str> = chercher(nom).iter().map(|a| a.nom).take(5).collect();
            incorrect(format!(
                "action inconnue : {nom}. Proches : {}. « barbacane chercher » les liste toutes.",
                p.join(", ")
            ))
        })
        .and_then(|a| {
            let o = lire_options(a, args)?;
            let simulation = o.simuler && a.nature != Nature::Lecture;
            faire(a, &o).map(|v| (simulation, v))
        });
    let (code, sortie) = match r {
        Ok((true, v)) => {
            let l = if v.is_array() { v } else { json!([v]) };
            (0, json!({"action": nom, "ok": true, "simulation": l}))
        }
        Ok((false, v)) => (0, json!({"action": nom, "ok": true, "resultat": v})),
        Err(e) => {
            let c = code(&e);
            (
                c,
                json!({"action": nom, "ok": false, "code": c, "erreur": format!("{e:#}")}),
            )
        }
    };
    finir_si_plus_lu();
    if en_json {
        println!("{sortie:#}");
    } else if code != 0 {
        eprintln!(
            "{} : {}",
            if code == 3 { "REFUS" } else { "ERREUR" },
            en_ligne(&sortie["erreur"])
        );
    } else if let Some(l) = sortie["simulation"].as_array() {
        println!("Simulation, rien n'est changé. Serait fait :");
        for x in l {
            println!("  - {}", en_ligne(x));
        }
    } else if nom == "configuration.exemple" {
        print!("{}", en_ligne(&sortie["resultat"]["fichier"]));
    } else {
        texte(&sortie["resultat"], "");
    }
    code
}

/// Sortie fermée par le lecteur (`| head`) : finir sans bruit. Jamais avant la fin d'une action, qu'un signal
/// couperait au milieu.
fn finir_si_plus_lu() {
    // SAFETY : rend à SIGPIPE son effet par défaut, sans gestionnaire.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
}

fn code(e: &anyhow::Error) -> u8 {
    e.downcast_ref::<Arret>().map_or(1, |a| a.1)
}

/// Travaux lancés par systemd, jamais par une personne.
fn service(nom: &str) -> Result<Value> {
    droits()?;
    match nom {
        "sauvegarde" => {
            let r = sauvegarde::executer(false);
            etat::publier()?;
            r
        }
        "sauvegarde-demande" => {
            let r = sauvegarde::executer(true);
            etat::publier()?;
            r
        }
        "sauvegarde-plan" => {
            let r = sauvegarde::appliquer_plan();
            etat::publier()?;
            r
        }
        "installation" => installation::appliquer(),
        "reseau" => reseau::appliquer(),
        "reseau-suivi" => reseau::suivre(),
        "maj-depot" => maj::controler_depot(),
        "maj-appliquer" => maj::appliquer_demande(),
        "etat" => {
            maj::reprendre()?;
            Ok(json!({"a_faire": etat::publier()?.a_faire}))
        }
        _ => Err(incorrect(format!("service inconnu : {nom}"))),
    }
}

fn principal(args: &[String]) -> Result<u8> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        [] => {
            droits()?;
            guide::ouvrir()?;
            Ok(0)
        }
        ["chercher", reste @ ..] => {
            finir_si_plus_lu();
            let mots: Vec<&str> = reste.iter().filter(|m| **m != "--json").copied().collect();
            let trouvees = chercher(&mots.join(" "));
            if reste.contains(&"--json") {
                let v: Vec<Value> = trouvees.iter().map(|a| fiche(a)).collect();
                println!("{:#}", json!(v));
            } else {
                for x in &trouvees {
                    montrer_fiche(x, !mots.is_empty());
                }
                if trouvees.is_empty() {
                    eprintln!("Rien trouvé. « barbacane chercher » liste toutes les actions.");
                }
            }
            Ok(u8::from(trouvees.is_empty()))
        }
        ["executer", nom, ..] => Ok(executer(nom, &args[2..])),
        // Sous le compte du serveur d'installation, sans aucun droit : une connexion.
        ["service", "installation-http"] => {
            installation::repondre()?;
            Ok(0)
        }
        ["service", nom] => {
            println!("{}", service(nom)?);
            Ok(0)
        }
        ["aide" | "-h" | "--help"] => {
            finir_si_plus_lu();
            println!("{AIDE}");
            Ok(0)
        }
        _ => {
            eprintln!("{AIDE}");
            Ok(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match principal(&args) {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("barbacane : {e:#}");
            ExitCode::from(code(&e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recherche() {
        for (mots, attendu) in [
            ("faire une sauvegarde", "sauvegarde.lancer"),
            ("clé de secours", "serveur.cle-secours"),
            ("révoquer une borne", "borne.revoquer"),
            ("régler l'heure", "serveur.heure"),
            ("homologation", "prereglage.comparer"),
            ("serveur.etat", "serveur.etat"),
        ] {
            let r: Vec<&str> = chercher(mots).iter().map(|a| a.nom).collect();
            assert!(r.contains(&attendu), "{mots} : {r:?}");
        }
        assert_eq!(chercher("").len(), ACTIONS.len());
        assert!(chercher("zzzz").is_empty());
        assert_eq!(chercher("sauvegarder")[0].nom, "sauvegarde.lancer");
    }

    #[test]
    fn options() {
        let a = ACTIONS
            .iter()
            .find(|a| a.nom == "sauvegarde.planifier")
            .unwrap();
        let l = |t: &str| {
            let v: Vec<String> = t.split_whitespace().map(str::to_owned).collect();
            lire_options(a, &v)
        };
        let o = l("--frequence lundi --heure=03:00 --simuler --json").unwrap();
        assert!(o.simuler);
        assert_eq!(o.lire("heure"), Some("03:00"));
        for x in [
            "",
            "--frequence lundi",
            "--frequence parfois --heure 03:00",
            "--frequence --heure 03:00",
            "--frequence lundi --heure 03:00 --force",
        ] {
            assert_eq!(code(&l(x).err().unwrap()), 2, "{x}");
        }
    }
}
