//! Fichier de configuration du serveur (TOML, sans secret) : relu en entier, comparé à l'existant,
//! puis appliqué par une personne qui confirme l'empreinte du texte vérifié.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use barbacane_audit::conservation::{JOURS_MAX, JOURS_MIN, Profil};
use barbacane_passerelle::modules::{self, Module};
use barbacane_passerelle::outils::{ecrire_atomique, maintenant};
use barbacane_passerelle::registre::{SITE_INVALIDE, site_valide};
use barbacane_passerelle::reseau::{Plage, analyser_liste, normaliser_mac};
use barbacane_passerelle::sauvegarde::{GARDER_DEFAUT, Plan};
use barbacane_protocole::utilisateurs::{normaliser_fabricant, normaliser_serie};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::outils::{CONF, incorrect, lancer, refus, registre};

pub const TAILLE_MAX: u64 = 65536;
pub const EXEMPLE: &str = include_str!("../configuration-exemple.toml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    format: u32,
    /// Personne ou service qui répond de ces réglages.
    responsable: String,
    profil: Option<String>,
    source_heure: Option<String>,
    /// Modules facultatifs gardés ; les autres sont retirés (v2.11.0).
    modules: Option<Vec<String>>,
    conservation: Option<Conservation>,
    sauvegarde: Option<Sauvegarde>,
    /// Adresses des bornes (v2.15.0).
    reseau: Option<Reseau>,
    #[serde(default)]
    equipements: Vec<Equipement>,
    #[serde(default)]
    sites: BTreeMap<String, Site>,
    #[serde(default)]
    cles_usb: Vec<CleUsb>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Conservation {
    jours: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sauvegarde {
    frequence: String,
    heure: String,
    garder: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reseau {
    adresses: String,
    premiere: Option<String>,
    nombre: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Equipement {
    mac: String,
    #[serde(default)]
    nom: String,
}

impl Reseau {
    /// `None` : adresses données par le SI.
    fn plage(&self) -> Result<Option<Plage>> {
        match (self.adresses.as_str(), &self.premiere, self.nombre) {
            ("si", None, None) => Ok(None),
            ("barbacane", Some(p), Some(n)) => Plage::nouvelle(p, &n.to_string())
                .map(Some)
                .map_err(|e| incorrect(format!("reseau : {e:#}"))),
            _ => Err(incorrect(
                "reseau : adresses = \"si\" seul, ou adresses = \"barbacane\" avec premiere et nombre",
            )),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    mode: Option<String>,
    entree: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CleUsb {
    fabricant: String,
    serie: String,
    libelle: String,
    site: Option<String>,
    usages: String,
}

impl Sauvegarde {
    fn plan(&self) -> Result<Plan> {
        Plan::nouveau(
            &self.frequence,
            &self.heure,
            self.garder.unwrap_or(GARDER_DEFAUT),
        )
    }
}

pub fn ipv4_ou_aucune(s: &str) -> Result<()> {
    let ok = s == "aucune"
        || s.parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| !a.is_loopback() && !a.is_multicast() && !a.is_unspecified());
    if ok {
        Ok(())
    } else {
        Err(incorrect("source d'heure : adresse IPv4 ou « aucune »"))
    }
}

/// Relit tout le texte ; les noms de site et les clés sont aussi contrôlés par le registre.
pub fn analyser(texte: &str) -> Result<Configuration> {
    let c: Configuration =
        toml::from_str(texte).map_err(|e| incorrect(format!("configuration : {}", e.message())))?;
    let dans = |v: &Option<String>, admis: &[&str], quoi: &str| match v {
        Some(x) if !admis.contains(&x.as_str()) => {
            Err(incorrect(format!("{quoi} : {}", admis.join(", "))))
        }
        _ => Ok(()),
    };
    if c.format != 1 {
        return Err(incorrect("format : 1 attendu"));
    }
    if !(3..=100).contains(&c.responsable.trim().chars().count())
        || c.responsable.chars().any(char::is_control)
    {
        return Err(incorrect(
            "responsable : nom ou service qui répond de ces réglages (3 à 100 caractères)",
        ));
    }
    dans(&c.profil, &["standard", "nis2", "dr"], "profil")?;
    if let Some(s) = &c.source_heure {
        ipv4_ou_aucune(s)?;
    }
    for m in c.modules.iter().flatten() {
        if Module::analyser(m).is_none() {
            let noms: Vec<&str> = modules::TOUS.iter().map(|m| m.nom()).collect();
            return Err(incorrect(format!("modules : {}", noms.join(", "))));
        }
    }
    if let Some(k) = &c.conservation {
        let min = c
            .profil
            .as_deref()
            .and_then(Profil::analyser)
            .map_or(JOURS_MIN, Profil::jours_min);
        if !(min..=JOURS_MAX).contains(&k.jours) {
            return Err(incorrect(format!(
                "conservation : de {min} à {JOURS_MAX} jours"
            )));
        }
    }
    if let Some(s) = &c.sauvegarde {
        s.plan().map_err(|e| incorrect(e.to_string()))?;
    }
    if let Some(r) = &c.reseau {
        r.plage()?;
    }
    for e in &c.equipements {
        analyser_liste(&format!("{} {}", e.mac, e.nom))
            .ok()
            .filter(|l| l.len() == 1)
            .ok_or_else(|| {
                incorrect(format!(
                    "équipement {} : adresse MAC (0c:9d:92:12:34:56) ou nom (40 caractères) invalide",
                    e.mac
                ))
            })?;
    }
    for (nom, s) in &c.sites {
        if !site_valide(nom) {
            return Err(incorrect(format!("« {nom} » : {SITE_INVALIDE}")));
        }
        let quoi = format!("site {nom}, mode");
        dans(
            &s.mode,
            &["aucun", "identification", "authentification"],
            &quoi,
        )?;
        let quoi = format!("site {nom}, entree");
        dans(&s.entree, &["autorisee", "interdite"], &quoi)?;
    }
    for k in &c.cles_usb {
        if normaliser_fabricant(&k.fabricant).is_none() || normaliser_serie(&k.serie).is_none() {
            return Err(incorrect(format!(
                "clé USB « {} » : fabricant (4 chiffres hexadécimaux) ou numéro de série invalide",
                k.libelle
            )));
        }
        let u = Some(k.usages.clone());
        dans(
            &u,
            &["entree", "sortie", "entree+sortie"],
            "clé USB, usages",
        )?;
    }
    Ok(c)
}

/// Un réglage à changer.
struct Changement {
    texte: String,
    /// Arguments du registre ; vide : source d'heure (réglage du système).
    appel: Vec<String>,
}

#[derive(Default)]
struct Ecarts {
    changements: Vec<Changement>,
    /// Refusés par le serveur tel qu'il est.
    refuses: Vec<String>,
    /// Ce que le fichier ne règle pas, et sans quoi un site ne marchera pas.
    a_prevoir: Vec<String>,
}

impl Ecarts {
    fn changer(&mut self, texte: String, appel: &[&str]) {
        self.changements.push(Changement {
            texte,
            appel: appel.iter().map(|x| (*x).to_owned()).collect(),
        });
    }
}

/// Ce que le registre dit aujourd'hui.
struct Existant {
    console: bool,
    source_heure: String,
    apercu_profil: Vec<String>,
    profil: String,
    conservation: Value,
    plan: Value,
    sites: Value,
    cles: Value,
    modules: Value,
    reseau: Value,
}

impl Existant {
    fn lire(c: &Configuration) -> Result<Existant> {
        let apercu = match &c.profil {
            Some(p) => registre(&["profil", "apercu", p])?["changements"].clone(),
            None => json!([]),
        };
        Ok(Existant {
            console: crate::etat::administrateurs() > 0,
            source_heure: crate::outils::reglages()?
                .remove("SOURCE_HEURE")
                .unwrap_or_default(),
            apercu_profil: serde_json::from_value(apercu)?,
            profil: registre(&["profil"])?["profil"]
                .as_str()
                .unwrap_or_default()
                .into(),
            conservation: registre(&["conservation-etat"])?,
            plan: registre(&["sauvegarde-plan"])?,
            sites: registre(&["sites"])?,
            cles: registre(&["cles-usb"])?,
            modules: registre(&["modules"])?,
            reseau: registre(&["reseau"])?,
        })
    }
}

/// Compare ; l'ordre est celui de l'application (la sauvegarde et la durée du fichier l'emportent
/// sur celles du préréglage).
fn comparer(c: &Configuration, e: &Existant) -> Result<Ecarts> {
    let mut r = Ecarts::default();
    if let Some(s) = &c.source_heure {
        let voulue = if s == "aucune" { "" } else { s };
        if voulue != e.source_heure {
            r.changer(format!("Source d'heure : {s}"), &[]);
        }
    }
    if let Some(voulus) = &c.modules {
        for m in modules::TOUS {
            let voulu = voulus.iter().any(|v| v == m.nom());
            let present = e.modules["modules"].as_array().is_some_and(|l| {
                l.iter()
                    .any(|x| x["module"] == m.nom() && x["present"] == true)
            });
            if voulu == present {
                continue;
            }
            if e.console {
                r.refuses.push(format!(
                    "module {} : il se change dans la Console, page Serveur",
                    m.libelle()
                ));
            } else {
                let (verbe, action) = if voulu {
                    ("ajouté", "ajouter")
                } else {
                    ("retiré", "retirer")
                };
                r.changer(
                    format!("Module {} {verbe}", m.libelle()),
                    &["modules", action, m.nom()],
                );
            }
        }
    }
    if let Some(s) = &c.sauvegarde {
        let p = s.plan()?;
        if e.plan["plan"] != json!(p) {
            if e.console && e.plan["etat"] != "absent" {
                r.refuses
                    .push("plan de sauvegarde : il se change dans la Console, page Serveur".into());
            } else {
                r.changer(
                    format!(
                        "Sauvegarde : {} à {}, {} gardées par support",
                        p.frequence, p.heure, p.garder
                    ),
                    &[
                        "sauvegarde-plan",
                        &p.frequence,
                        &p.heure,
                        &p.garder.to_string(),
                    ],
                );
            }
        }
    }
    if let Some(p) = &c.profil {
        if *p != e.profil && e.console {
            r.refuses
                .push("préréglage : il se change dans la Console, page Serveur".into());
        } else {
            let reste: Vec<&String> = e
                .apercu_profil
                .iter()
                .filter(|x| c.sauvegarde.is_none() || !x.starts_with("Sauvegarde"))
                .filter(|x| c.conservation.is_none() || !x.starts_with("Journaux"))
                .collect();
            if !reste.is_empty() {
                let l: Vec<&str> = reste.iter().map(|x| x.as_str()).collect();
                r.changer(
                    format!("Préréglage {p} : {}", l.join(" ; ")),
                    &["profil", "appliquer", p],
                );
            }
        }
    }
    if let Some(k) = &c.conservation
        && e.conservation["jours"] != json!(k.jours)
    {
        if e.console {
            r.refuses.push(
                "durée de conservation : elle se change dans la Console, page Journal".into(),
            );
        } else {
            r.changer(
                format!("Journaux gardés {} jours", k.jours),
                &["conservation-initiale", &k.jours.to_string()],
            );
        }
    }
    let vide = Vec::new();
    // Les équipements d'abord : ils ont leur adresse dès que la plage est réglée.
    for q in &c.equipements {
        let mac = normaliser_mac(&q.mac).unwrap_or_default();
        let nom = q.nom.trim();
        let connu = e.reseau["equipements"]
            .as_array()
            .unwrap_or(&vide)
            .iter()
            .any(|x| x["mac"] == mac.as_str() && (nom.is_empty() || x["nom"] == nom));
        if !connu {
            r.changer(
                format!("Équipement {mac} {nom} déclaré").replace("  ", " "),
                &["reseau-autoriser", &mac, nom],
            );
        }
    }
    if let Some(x) = &c.reseau {
        let plage = x.plage()?;
        let voulu = plage
            .map(|p| json!({"premiere": p.premiere, "derniere": p.derniere(), "nombre": p.nombre}));
        let mode = if plage.is_some() { "barbacane" } else { "si" };
        let pareil =
            e.reseau["mode"] == mode && voulu.as_ref().is_none_or(|v| e.reseau["plage"] == *v);
        let serveur = e.reseau["adresse_du_serveur"].as_str().unwrap_or_default();
        if pareil {
        } else if e.console {
            r.refuses.push(
                "adresses des bornes : elles se règlent dans la Console, page Serveur".into(),
            );
        } else if let Some(Err(x)) = plage.map(|p| p.controler(serveur)) {
            r.refuses.push(format!("adresses des bornes : {x:#}"));
        } else if let Some(p) = plage {
            r.changer(
                format!(
                    "Adresses des bornes données par ce serveur : {} à {}",
                    p.premiere,
                    p.derniere()
                ),
                &[
                    "reseau-regler",
                    "barbacane",
                    &p.premiere.to_string(),
                    &p.nombre.to_string(),
                ],
            );
        } else {
            r.changer(
                "Adresses des bornes données par le SI".into(),
                &["reseau-regler", "si"],
            );
        }
    }
    for (nom, s) in &c.sites {
        let actuel = e.sites["sites"]
            .as_array()
            .unwrap_or(&vide)
            .iter()
            .find(|x| x["site"] == nom.as_str());
        if let Some(m) = s.mode.as_deref()
            && let Some(manque) = e.sites["a_prevoir"][m].as_str()
        {
            r.a_prevoir.push(format!("Site {nom}, {m} : {manque}"));
        }
        for (cle, voulu, defaut, commande) in [
            ("mode", &s.mode, "aucun", "site-mode"),
            ("entree", &s.entree, "autorisee", "site-entree"),
        ] {
            let Some(v) = voulu else { continue };
            if actuel.map_or(defaut, |x| x[cle].as_str().unwrap_or(defaut)) != v {
                let quoi = if cle == "mode" {
                    "mode"
                } else {
                    "clés non enrôlées"
                };
                r.changer(format!("Site {nom}, {quoi} : {v}"), &[commande, nom, v]);
            }
        }
    }
    for k in &c.cles_usb {
        let connue = e.cles["cles"].as_array().unwrap_or(&vide).iter().any(|x| {
            x["fabricant"].as_str() == normaliser_fabricant(&k.fabricant).as_deref()
                && x["serie"].as_str() == normaliser_serie(&k.serie).as_deref()
        });
        if !connue {
            let site = k.site.as_deref().unwrap_or("tous");
            r.changer(
                format!("Clé USB {} enrôlée ({}, site {site})", k.libelle, k.usages),
                &[
                    "cle-usb-enroler",
                    &k.fabricant,
                    &k.serie,
                    &k.libelle,
                    site,
                    &k.usages,
                ],
            );
        }
    }
    Ok(r)
}

fn empreinte(texte: &str) -> Result<String> {
    let t = lancer(&["sha256sum"], Some(texte.as_bytes()))?;
    Ok(t.get(..64).context("sha256sum")?.to_owned())
}

fn etudier(texte: &str) -> Result<(Configuration, Ecarts, String)> {
    let c = analyser(texte)?;
    let e = comparer(&c, &Existant::lire(&c)?)?;
    Ok((c, e, empreinte(texte)?))
}

pub fn verifier(texte: &str) -> Result<Value> {
    let (c, e, h) = etudier(texte)?;
    let l: Vec<&str> = e.changements.iter().map(|x| x.texte.as_str()).collect();
    Ok(
        json!({"responsable": c.responsable, "sha256": h, "changements": l, "refuses": e.refuses,
        "a_prevoir": e.a_prevoir,
        "confirmer": h[..8]}),
    )
}

/// Applique ce que `verifier` a montré ; `confirmer` : 8 premiers caractères de l'empreinte.
pub fn appliquer(texte: &str, confirmer: Option<&str>) -> Result<Value> {
    let (_, e, h) = etudier(texte)?;
    if confirmer != Some(&h[..8]) {
        return Err(refus(format!(
            "relire les changements (configuration.verifier), puis ajouter --confirmer {}",
            &h[..8]
        )));
    }
    if !e.refuses.is_empty() {
        return Err(refus(format!(
            "rien n'a changé : {}",
            e.refuses.join(" ; ")
        )));
    }
    let mut faits: Vec<String> = Vec::new();
    for c in &e.changements {
        let r = if c.appel.is_empty() {
            let s = analyser(texte)?.source_heure.unwrap_or_default();
            crate::outils::source_heure(&s)
        } else {
            let a: Vec<&str> = c.appel.iter().map(String::as_str).collect();
            registre(&a).map(drop)
        };
        r.with_context(|| {
            format!(
                "{} ; déjà appliqué : {}. Corriger puis relancer, le reste sera repris",
                c.texte,
                if faits.is_empty() {
                    "rien".into()
                } else {
                    faits.join(" ; ")
                }
            )
        })?;
        faits.push(c.texte.clone());
    }
    crate::sauvegarde::appliquer_plan()?;
    let mut a_prevoir = e.a_prevoir;
    if let Some(x) = crate::reseau::appliquer()?["refus"].as_str() {
        a_prevoir.push(format!("Adresses des bornes, réglage pas en place : {x}"));
    }
    if !deja_appliquee_texte(&h) {
        let d = Path::new(CONF).join("configurations");
        std::fs::create_dir_all(&d)?;
        ecrire_atomique(
            &d.join(format!("{}-{}.toml", maintenant(), &h[..8])),
            texte.as_bytes(),
        )?;
    }
    registre(&["noter", &format!("configuration:{}", &h[..8])])?;
    Ok(json!({
        "resultat": format!("fichier de réglages appliqué, {} changement(s)", faits.len()),
        "sha256": h,
        "changements": faits,
        "a_prevoir": a_prevoir
    }))
}

fn deja_appliquee_texte(h: &str) -> bool {
    let fin = format!("-{}.toml", &h[..8]);
    std::fs::read_dir(Path::new(CONF).join("configurations")).is_ok_and(|d| {
        d.flatten()
            .any(|f| f.file_name().to_string_lossy().ends_with(&fin))
    })
}

/// Un fichier de réglages a été appliqué : celui de l'ISO, ou sa version corrigée.
pub fn une_appliquee() -> bool {
    std::fs::read_dir(Path::new(CONF).join("configurations")).is_ok_and(|d| d.flatten().count() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn existant(console: bool) -> Existant {
        Existant {
            console,
            source_heure: String::new(),
            apercu_profil: vec![
                "Profil du serveur : DR".into(),
                "Journaux gardés 365 jours".into(),
                "Sauvegarde chaque jour".into(),
            ],
            profil: "standard".into(),
            conservation: json!({"jours": 365}),
            plan: json!({"etat": "absent"}),
            sites: json!({"sites": []}),
            cles: json!({"cles": []}),
            modules: modules_presents(&["quarantaine", "syslog", "iso-bornes"]),
            reseau: json!({"mode": "si", "adresse_du_serveur": "10.20.0.5/24", "equipements": []}),
        }
    }

    fn modules_presents(l: &[&str]) -> Value {
        json!({"modules": l.iter().map(|m| json!({"module": m, "present": true})).collect::<Vec<_>>()})
    }

    #[test]
    fn exemple_relu_et_compare() {
        let c = analyser(EXEMPLE).unwrap();
        let mut e = existant(false);
        let r = comparer(&c, &e).unwrap();
        assert!(r.refuses.is_empty());
        assert!(
            r.changements
                .iter()
                .any(|x| x.appel == ["modules", "retirer", "quarantaine"]),
            "seuls les modules cités restent"
        );
        let t: Vec<&str> = r.changements.iter().map(|x| x.texte.as_str()).collect();
        assert!(
            t.contains(&"Préréglage dr : Profil du serveur : DR"),
            "{t:?}"
        );
        // Le registre au niveau voulu : plus rien à changer.
        e.source_heure = c.source_heure.clone().unwrap();
        e.profil = "dr".into();
        e.apercu_profil.clear();
        e.conservation = json!({"jours": c.conservation.as_ref().unwrap().jours});
        e.plan = json!({"etat": "actif", "plan": c.sauvegarde.as_ref().unwrap().plan().unwrap()});
        e.sites = json!({"sites": c.sites.iter().map(|(n, s)| json!({"site": n, "mode": s.mode, "entree": s.entree})).collect::<Vec<_>>()});
        e.cles = json!({"cles": c.cles_usb.iter().map(|k| json!({"fabricant": k.fabricant, "serie": k.serie})).collect::<Vec<_>>()});
        e.modules = modules_presents(&["syslog", "iso-bornes"]);
        e.console = true;
        let r = comparer(&c, &e).unwrap();
        assert!(r.changements.is_empty() && r.refuses.is_empty());
    }

    #[test]
    fn comptes_a_prevoir_selon_le_mode() {
        let c = analyser("format=1\nresponsable='Service X'\nsites.a.mode='authentification'\nsites.b.mode='aucun'\n").unwrap();
        let mut e = existant(false);
        e.sites = json!({"sites": [], "a_prevoir": {"identification": null, "authentification": "aucun compte avec un PIN"}});
        assert_eq!(
            comparer(&c, &e).unwrap().a_prevoir,
            ["Site a, authentification : aucun compte avec un PIN"]
        );
        e.sites["a_prevoir"]["authentification"] = Value::Null;
        assert!(comparer(&c, &e).unwrap().a_prevoir.is_empty());
    }

    #[test]
    fn nom_de_site_refuse_des_la_relecture() {
        let texte = |nom| format!("format=1\nresponsable='Service X'\n[sites.{nom}]\n");
        assert!(analyser(&texte("atelier")).is_ok());
        let e = analyser(&texte("Atelier")).unwrap_err().to_string();
        assert!(e.contains("Atelier") && e.contains("a-z"), "{e}");
    }

    #[test]
    fn console_ouverte_garde_la_main() {
        let c = analyser(
            "format=1\nresponsable='Service X'\nprofil='dr'\nconservation.jours=400\nsauvegarde={frequence='lundi',heure='03:00'}\n",
        )
        .unwrap();
        let mut e = existant(true);
        e.plan = json!({"etat": "arrete"});
        let r = comparer(&c, &e).unwrap();
        assert_eq!(r.refuses.len(), 3);
        assert!(r.changements.is_empty());
    }

    #[test]
    fn adresses_des_bornes() {
        let c = analyser("format=1\nresponsable='Service X'\nreseau={adresses='barbacane',premiere='10.20.0.100',nombre=5}\n[[equipements]]\nmac='0C-9D-92-00-00-01'\nnom='Hall nord'\n").unwrap();
        let mut e = existant(false);
        let r = comparer(&c, &e).unwrap();
        let l: Vec<&str> = r.changements.iter().map(|x| x.appel[0].as_str()).collect();
        assert_eq!(l, ["reseau-autoriser", "reseau-regler"]);
        e.console = true;
        assert_eq!(comparer(&c, &e).unwrap().refuses.len(), 1);
        e.console = false;
        e.reseau["adresse_du_serveur"] = json!("10.20.0.102/24");
        assert_eq!(comparer(&c, &e).unwrap().refuses.len(), 1, "plage prise");
        e.reseau = json!({"mode": "barbacane", "plage": {"premiere": "10.20.0.100", "derniere": "10.20.0.104", "nombre": 5},
            "equipements": [{"mac": "0c:9d:92:00:00:01", "nom": "Hall nord"}]});
        assert!(comparer(&c, &e).unwrap().changements.is_empty());
    }

    #[test]
    fn textes_refuses() {
        for x in [
            "",
            "format=2\nresponsable='abc'",
            "format=1",
            "format=1\nresponsable='abc'\nmot_de_passe='x'",
            "format=1\nresponsable='abc'\nprofil='igi1300'",
            "format=1\nresponsable='abc'\nmodules=['console']",
            "format=1\nresponsable='abc'\nprofil='dr'\nconservation.jours=200",
            "format=1\nresponsable='abc'\nsource_heure='pool.ntp.org'",
            "format=1\nresponsable='abc'\nsauvegarde={frequence='lundi',heure='3h'}",
            "format=1\nresponsable='abc'\nsites.a.mode='libre'",
            "format=1\nresponsable='abc'\nreseau.adresses='barbacane'",
            "format=1\nresponsable='abc'\nreseau={adresses='si',nombre=5}",
            "format=1\nresponsable='abc'\n[[equipements]]\nmac='x'",
        ] {
            assert!(analyser(x).is_err(), "{x}");
        }
    }
}
