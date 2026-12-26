//! Administration locale du registre des bornes (en attendant l'interface web, D10).
//!
//! ```text
//! barbacane-registre CONFIG jeton SITE
//! barbacane-registre CONFIG demandes
//! barbacane-registre CONFIG valider DEMANDE_ID EMPREINTE [NOM | --remplace UUID]   (--remplace : réinstallation, v2.5.0)
//! barbacane-registre CONFIG refuser DEMANDE_ID
//! barbacane-registre CONFIG revoquer UUID MOTIF   (volee|reformee|cle-suspecte|changement-site|fin-de-vie)
//! barbacane-registre CONFIG crl
//! barbacane-registre CONFIG supervision           (code 3 si au moins une alerte)
//! barbacane-registre CONFIG maj-plancher FICHIER   (plancher signé hors ligne + FICHIER.minisig)
//! barbacane-registre CONFIG maj-deposer FICHIER.bcu (+ FICHIER.bcu.minisig, clé des bornes)
//! barbacane-registre CONFIG maj-diffuser VERSION
//! barbacane-registre CONFIG maj-etat
//! barbacane-registre CONFIG conservation          passe quotidienne : réglage posé si absent, purge des passages
//! barbacane-registre CONFIG conservation-etat     durée, date d'effet, passages conservés
//! barbacane-registre CONFIG sites                  réglages de chaque site
//! barbacane-registre CONFIG site-mode SITE (aucun|identification|authentification)
//! barbacane-registre CONFIG site-entree SITE (autorisee|interdite)
//! barbacane-registre CONFIG cles-usb
//! barbacane-registre CONFIG cle-usb-enroler FABRICANT SERIE LIBELLE (SITE|tous) (entree|sortie|entree+sortie)
//! barbacane-registre CONFIG cle-usb-retirer ID
//! barbacane-registre CONFIG utilisateurs           (consultation journalisée)
//! barbacane-registre CONFIG utilisateur-creer IDENTIFIANT        compte local, sans PIN
//! barbacane-registre CONFIG utilisateur-renommer IDENTIFIANT NOUVEAU
//! barbacane-registre CONFIG utilisateur-supprimer IDENTIFIANT
//! barbacane-registre CONFIG utilisateur-lier IDENTIFIANT IDENTIFIANT_ANNUAIRE
//! barbacane-registre CONFIG utilisateur-delier IDENTIFIANT
//! barbacane-registre CONFIG utilisateur-deverrouiller IDENTIFIANT
//! barbacane-registre CONFIG utilisateur-pin IDENTIFIANT   nouveau PIN provisoire, à remettre en main propre
//! barbacane-registre CONFIG profil [(apercu|appliquer) (standard|nis2|dr)]
//! barbacane-registre CONFIG ecarts [PROFIL [ADMINISTRATEURS]]   configuration réelle comparée au texte
//! barbacane-registre CONFIG conservation-initiale JOURS   avant le premier compte de la Console seulement
//! barbacane-registre CONFIG sauvegarde-plan [FREQUENCE HH:MM GARDER]   ne remplace jamais un plan
//! barbacane-registre CONFIG maj-cle                première clé publique des bornes (entrée standard)
//! barbacane-registre CONFIG maj-serveur-demande    (root) demande validée dans la Console, prise une seule fois
//! barbacane-registre CONFIG etat-serveur           état écrit par root pour la Console (entrée standard)
//! barbacane-registre CONFIG sante                  relevé du système pour la supervision (minuterie)
//! barbacane-registre CONFIG modules [(ajouter|retirer) MODULE]
//! barbacane-registre CONFIG reseau                 qui donne les adresses des bornes, équipements, alertes
//! barbacane-registre CONFIG reseau-regler (si | barbacane PREMIERE NOMBRE)
//! barbacane-registre CONFIG reseau-autoriser [MAC [NOM]]   sans MAC : une ligne par équipement, entrée standard
//! barbacane-registre CONFIG reseau-retirer MAC
//! barbacane-registre CONFIG reseau-etat            état écrit par root pour la Console (entrée standard)
//! barbacane-registre CONFIG noter ACTION           action de la console locale, au journal d'audit
//! ```
//! `--json` avant CONFIG : résultat en JSON sur la sortie standard (v2.10.0).
//! Chaque opération est inscrite au journal d'audit chaîné (`audit.jsonl` du registre).
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use barbacane_audit::conservation::Profil;
use barbacane_passerelle::admin::Admin;
use barbacane_passerelle::installation;
use barbacane_passerelle::modules::{self, Module};
use barbacane_passerelle::outils::{date_utc, maintenant};
use barbacane_passerelle::registre::{Demande, Motif, StatutBorne};
use barbacane_passerelle::reseau;
use barbacane_passerelle::sauvegarde::{self, Plan, Reglage};
use barbacane_passerelle::utilisateurs::{self, Utilisateurs, nom_mode};
use barbacane_passerelle::{Config, conservation, preregles};
use barbacane_protocole::utilisateurs::{
    EntreeNonEnrolees, ModeUtilisateurs, normaliser_identifiant,
};
use serde_json::{Value, json};

const USAGE: &str = "usage : barbacane-registre CONFIG (jeton SITE | demandes | valider ID EMPREINTE [NOM | --remplace UUID] [--machine-verifiee] | refuser ID | revoquer UUID MOTIF | crl | supervision | maj-plancher FICHIER | maj-deposer FICHIER.bcu | maj-diffuser VERSION | maj-etat | conservation | conservation-etat | sites | site-mode SITE MODE | site-entree SITE (autorisee|interdite) | cles-usb | cle-usb-enroler FABRICANT SERIE LIBELLE (SITE|tous) (entree|sortie|entree+sortie) | cle-usb-retirer ID | utilisateurs | utilisateur-creer ID | utilisateur-renommer ID NOUVEAU | utilisateur-supprimer ID | utilisateur-lier ID ID_ANNUAIRE | utilisateur-delier ID | utilisateur-deverrouiller ID | utilisateur-pin ID | profil [(apercu|appliquer) (standard|nis2|dr)] | ecarts [PROFIL [ADMINISTRATEURS]] | conservation-initiale JOURS | sauvegarde-plan [FREQUENCE HH:MM GARDER] | maj-cle | maj-serveur-demande | etat-serveur | sante | modules [(ajouter|retirer) MODULE] | reseau | reseau-regler (si | barbacane PREMIERE NOMBRE) | reseau-autoriser [MAC [NOM]] | reseau-retirer MAC | reseau-etat | installation | installation-activer --accepter-risque | installation-desactiver | installation-ouvrir HEURES MAC... | installation-fermer | installation-etat | noter ACTION)";

/// Empreinte lisible : groupes de 4 caractères.
fn grouper(h: &str) -> String {
    h.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Résultat d'une commande, en clair et en JSON.
struct Reponse {
    texte: String,
    json: Value,
    code: u8,
}

macro_rules! dire {
    ($s:ident, $($x:tt)*) => {{ let _ = writeln!($s, $($x)*); }};
}

fn noter(admin: &Admin, action: &str) -> Result<()> {
    let action = action.to_owned();
    admin
        .stockage
        .auditer(admin.acteur(), Evenement::Administration { action })
}

/// Un compte de la Console existe : les réglages sensibles passent par elle (double validation).
fn console_ouverte(admin: &Admin) -> bool {
    let registre = admin.stockage.dossier();
    registre.join("administrateurs/comptes.json").exists()
}

fn executer(args: &[String]) -> Result<Reponse> {
    let [config, commande, reste @ ..] = args else {
        bail!(USAGE);
    };
    let mut admin = Admin::ouvrir(Config::lire(&PathBuf::from(config))?)?;
    let reste = match reste {
        [debut @ .., fin] if commande == "valider" && fin == "--machine-verifiee" => {
            admin.machine_verifiee = true;
            debut
        }
        _ => reste,
    };
    let t = maintenant();
    let mut s = String::new();
    let mut code = 0;
    let arg = |i: usize| reste.get(i).map(String::as_str).context(USAGE);
    let json = match commande.as_str() {
        "jeton" => {
            let j = admin.creer_jeton(arg(0)?, t)?;
            dire!(
                s,
                "Jeton d'enrôlement (usage unique, valable jusqu'à {}) :",
                date_utc(t + barbacane_protocole::DUREE_JETON_S)
            );
            dire!(s, "{}", j.formater());
            json!({"jeton": j.formater(), "expire_le": date_utc(t + barbacane_protocole::DUREE_JETON_S)})
        }
        "demandes" => {
            let d = admin.demandes(t)?;
            if d.is_empty() {
                dire!(s, "Aucune demande en attente.");
            }
            let reg = admin.stockage.lire()?;
            let connues = |d: &Demande| -> Vec<Value> {
                reg.memes_machines(d)
                    .iter()
                    .map(|b| {
                        json!({"uuid": b.uuid, "nom": b.nom, "site": b.site,
                        "active": b.statut == StatutBorne::Active})
                    })
                    .collect()
            };
            let liste: Vec<Value> = d
                .iter()
                .map(|d| {
                    json!({"machine_prouvee": d.machine.is_some(), "meme_machine": connues(d), "id": d.id, "site": d.site, "deposee_le": date_utc(d.deposee_le),
                        "logiciel": d.version_logiciel, "empreinte": grouper(&d.empreinte)})
                })
                .collect();
            for d in d {
                dire!(s, "demande  {}", d.id);
                dire!(s, "  site       {}", d.site);
                dire!(s, "  déposée    {}", date_utc(d.deposee_le));
                dire!(s, "  logiciel   {}", d.version_logiciel);
                dire!(s, "  empreinte  {}", grouper(&d.empreinte));
                if d.machine.is_none() {
                    dire!(s, "  machine    non prouvée (pas de preuve du TPM)");
                }
                for b in reg.memes_machines(&d) {
                    let etat = match b.statut {
                        StatutBorne::Active => "active",
                        StatutBorne::Revoquee { .. } => "RÉVOQUÉE",
                    };
                    dire!(
                        s,
                        "  machine    celle de {} ({etat}, site {}) : {}",
                        b.nom,
                        b.site,
                        b.uuid
                    );
                }
            }
            dire!(
                s,
                "Comparer l'empreinte à celle affichée par la borne AVANT de valider."
            );
            json!({"demandes": liste})
        }
        "valider" if reste.get(2).map(String::as_str) == Some("--remplace") => {
            let uuid = reste.get(3).context("--remplace UUID")?;
            admin.valider_remplacement(arg(0)?, arg(1)?, uuid, t)?;
            dire!(
                s,
                "Demande validée : borne {uuid} RÉINSTALLÉE (même enrôlement, ancien certificat révoqué)."
            );
            json!({"borne": uuid, "remplacee": true})
        }
        "valider" => {
            let nom = reste.get(2).map(String::as_str);
            let uuid = admin.valider(arg(0)?, arg(1)?, nom, t)?;
            dire!(
                s,
                "Demande validée : borne {uuid} (certificat de 90 jours émis)."
            );
            json!({"borne": uuid})
        }
        "refuser" => {
            admin.refuser(arg(0)?, t)?;
            dire!(s, "Demande refusée.");
            json!({"refusee": arg(0)?})
        }
        "revoquer" => {
            let motif = Motif::analyser(arg(1)?)
                .filter(|m| *m != Motif::Remplace)
                .context("motif : volee, reformee, cle-suspecte, changement-site ou fin-de-vie")?;
            admin.revoquer(arg(0)?, motif, t)?;
            dire!(
                s,
                "Borne révoquée ; CRL republiée (refus à la prochaine connexion)."
            );
            json!({"revoquee": arg(0)?})
        }
        "crl" => {
            let n = admin.publier_crl(t)?;
            dire!(
                s,
                "CRL n° {n} publiée, valable jusqu'à {}.",
                date_utc(t + barbacane_passerelle::ca::VALIDITE_CRL_S)
            );
            json!({"crl": n})
        }
        "supervision" => {
            let lignes = admin.supervision(t)?;
            let mut alertes = 0;
            dire!(s, "Heure du serveur : {}", date_utc(t));
            for l in &lignes {
                let vue = l
                    .derniere_vue
                    .map(date_utc)
                    .unwrap_or_else(|| "jamais".into());
                dire!(
                    s,
                    "{}  {:<12} {:<8} {:<9} version={} état={} vue={} écart={} antivirus={} expire={}{}",
                    l.uuid,
                    l.nom,
                    l.site,
                    if l.active { "active" } else { "révoquée" },
                    l.version_logiciel.as_deref().unwrap_or("-"),
                    l.etat
                        .map(|e| format!("{e:?}"))
                        .unwrap_or_else(|| "-".into()),
                    vue,
                    l.ecart_horloge_s
                        .map(|e| format!("{e}s"))
                        .unwrap_or_else(|| "-".into()),
                    l.signatures_jours
                        .map(|j| format!("{j}j"))
                        .unwrap_or_else(|| "-".into()),
                    date_utc(l.expire_le),
                    if l.alertes.is_empty() {
                        String::new()
                    } else {
                        format!("  ALERTE {}", serde_json::to_string(&l.alertes)?)
                    }
                );
                alertes += l.alertes.len();
            }
            if lignes.is_empty() {
                dire!(s, "Aucune borne enrôlée.");
            }
            if alertes > 0 {
                code = 3;
            }
            let bornes: Vec<Value> = lignes
                .iter()
                .map(|l| {
                    json!({"uuid": l.uuid, "nom": l.nom, "site": l.site, "active": l.active,
                        "logiciel": l.version_logiciel, "etat": l.etat,
                        "derniere_vue": l.derniere_vue.map(date_utc), "ecart_horloge_s": l.ecart_horloge_s,
                        "antivirus_jours": l.signatures_jours, "certificat_expire_le": date_utc(l.expire_le),
                        "alertes": l.alertes})
                })
                .collect();
            json!({"heure": date_utc(t), "bornes": bornes})
        }
        "maj-plancher" => {
            let n = admin.maj_plancher(Path::new(arg(0)?))?;
            dire!(
                s,
                "Plancher signé installé : aucune version inférieure à {n} ne sera acceptée."
            );
            json!({"plancher": n})
        }
        "maj-deposer" => {
            let p = admin.maj_deposer(Path::new(arg(0)?))?;
            dire!(
                s,
                "Paquet {} accepté (signature des bornes vérifiée) : sha256 {}, {} octets.",
                p.version_maj,
                p.sha256,
                p.taille
            );
            dire!(s, "Le proposer aux bornes : maj-diffuser {}", p.version_maj);
            json!(p)
        }
        "maj-diffuser" => {
            let n: u64 = arg(0)?.parse().context("VERSION : entier attendu")?;
            admin.maj_diffuser(n)?;
            dire!(
                s,
                "Paquet {n} proposé aux bornes à leur prochain battement."
            );
            json!({"diffuse": n})
        }
        "maj-etat" => {
            let e = admin.maj_etat()?;
            dire!(
                s,
                "plancher {}  diffusé {}",
                e.plancher
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "aucun".into()),
                e.diffusee
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "aucun".into())
            );
            for p in &e.paquets {
                dire!(
                    s,
                    "paquet {}  {} octets  sha256 {}  déposé {}",
                    p.version_maj,
                    p.taille,
                    p.sha256,
                    date_utc(p.depose_le)
                );
            }
            for (uuid, x) in &e.bornes {
                dire!(
                    s,
                    "{uuid}  paquet {}  {}  depuis {}",
                    x.version_maj,
                    serde_json::to_string(&x.etat)?.trim_matches('"'),
                    date_utc(x.le)
                );
            }
            json!({"plancher": e.plancher, "diffuse": e.diffusee, "paquets": e.paquets, "bornes": e.bornes})
        }
        "conservation" => {
            let p = barbacane_passerelle::conservation::passe(&admin.stockage, t, "conservation")?;
            match p.limite {
                None => dire!(
                    s,
                    "Conservation : {} jours, en préavis jusqu'au {} : aucune purge d'ici là.",
                    p.reglage.jours,
                    date_utc(p.reglage.effective_le)
                ),
                Some(avant) => dire!(
                    s,
                    "Conservation : {} jours appliqués (limite {}) ; {} rapport(s) de passage purgé(s).",
                    p.reglage.effectifs(t).unwrap_or(0),
                    date_utc(avant),
                    p.passages
                ),
            }
            json!({"jours": p.reglage.jours, "passages_purges": p.passages})
        }
        "conservation-etat" => {
            let r = barbacane_passerelle::conservation::lire(&admin.stockage)?;
            let n = barbacane_passerelle::passages::Passages::ouvrir(&admin.stockage)?.nombre()?;
            match r {
                None => dire!(s, "conservation : non réglée (posée à la première passe)"),
                Some(ref r) => dire!(
                    s,
                    "conservation : {} jours, effective le {}, appliquée aujourd'hui : {}",
                    r.jours,
                    date_utc(r.effective_le),
                    r.effectifs(t)
                        .map(|j| format!("{j} jours"))
                        .unwrap_or_else(|| "aucune purge (préavis)".into())
                ),
            }
            dire!(s, "passages : {n}");
            json!({"profil": Profil::lire(admin.stockage.dossier())?.nom(), "jours": r.as_ref().map(|r| r.jours),
                "effective_le": r.as_ref().map(|r| date_utc(r.effective_le)),
                "appliques": r.as_ref().and_then(|r| r.effectifs(t)), "passages": n})
        }
        "sites" => {
            let base = Utilisateurs::ouvrir(&admin.stockage)?.lire()?;
            let bornes = admin.stockage.lire()?.bornes;
            let mut noms: BTreeSet<String> = base.sites.keys().cloned().collect();
            noms.extend(bornes.iter().map(|b| b.site.clone()));
            noms.extend(base.cles_usb.iter().filter_map(|c| c.site.clone()));
            let mut liste = Vec::new();
            for site in noms {
                let r = base.reglage(&site);
                let n = bornes
                    .iter()
                    .filter(|b| b.site == site && b.statut == StatutBorne::Active)
                    .count();
                let cles = base.cles_du_site(&site).count();
                let entree = match r.entree_non_enrolees {
                    EntreeNonEnrolees::Autorisee => "autorisee",
                    EntreeNonEnrolees::Interdite => "interdite",
                };
                dire!(
                    s,
                    "{site}  mode={}  clés non enrôlées={entree}  bornes={n}  clés={cles}",
                    nom_mode(r.mode)
                );
                liste.push(json!({"site": site, "mode": nom_mode(r.mode), "entree": entree, "bornes": n, "cles": cles}));
            }
            if liste.is_empty() {
                dire!(s, "Aucun site.");
            }
            // Pour `configuration.verifier` : ce qui manquerait dans chaque mode.
            let manque = |m| utilisateurs::comptes_manquants(&base, m);
            json!({"sites": liste, "a_prevoir": {
                "identification": manque(ModeUtilisateurs::Identification),
                "authentification": manque(ModeUtilisateurs::Authentification)}})
        }
        "site-mode" => {
            let mode = match arg(1)? {
                "aucun" => ModeUtilisateurs::Aucun,
                "identification" => ModeUtilisateurs::Identification,
                "authentification" => ModeUtilisateurs::Authentification,
                _ => bail!("mode : aucun, identification ou authentification"),
            };
            let u = Utilisateurs::ouvrir(&admin.stockage)?;
            u.definir_mode_d13(arg(0)?, mode, admin.acteur(), t)?;
            dire!(s, "Site {} : mode {} appliqué.", arg(0)?, nom_mode(mode));
            let manque = utilisateurs::comptes_manquants(&u.lire()?, mode);
            if let Some(m) = manque {
                dire!(s, "À prévoir : {m}.");
            }
            json!({"site": arg(0)?, "mode": nom_mode(mode), "a_prevoir": manque})
        }
        "site-entree" => {
            let entree = match arg(1)? {
                "autorisee" => EntreeNonEnrolees::Autorisee,
                "interdite" => EntreeNonEnrolees::Interdite,
                _ => bail!("clés non enrôlées : autorisee ou interdite"),
            };
            Utilisateurs::ouvrir(&admin.stockage)?.definir_entree(
                arg(0)?,
                entree,
                admin.acteur(),
                t,
            )?;
            dire!(s, "Site {} : politique d'entrée appliquée.", arg(0)?);
            json!({"site": arg(0)?, "entree": arg(1)?})
        }
        "cles-usb" => {
            let base = Utilisateurs::ouvrir(&admin.stockage)?.lire()?;
            for c in &base.cles_usb {
                dire!(
                    s,
                    "{}  {}:{}  {}  site={}  entrée={}  sortie={}",
                    c.id,
                    c.fabricant,
                    c.serie,
                    c.libelle,
                    c.site.as_deref().unwrap_or("tous"),
                    c.entree,
                    c.sortie
                );
            }
            if base.cles_usb.is_empty() {
                dire!(s, "Aucune clé enrôlée.");
            }
            json!({"cles": base.cles_usb})
        }
        "cle-usb-enroler" => {
            let site = Some(arg(3)?).filter(|x| *x != "tous");
            let (entree, sortie) = match arg(4)? {
                "entree" => (true, false),
                "sortie" => (false, true),
                "entree+sortie" => (true, true),
                _ => bail!("usage de la clé : entree, sortie ou entree+sortie"),
            };
            let id = Utilisateurs::ouvrir(&admin.stockage)?.enroler_cle(
                arg(0)?,
                arg(1)?,
                arg(2)?,
                site,
                entree,
                sortie,
                admin.acteur(),
                t,
            )?;
            dire!(s, "Clé enrôlée ({id}).");
            json!({"id": id})
        }
        "cle-usb-retirer" => {
            Utilisateurs::ouvrir(&admin.stockage)?.retirer_cle(arg(0)?, admin.acteur(), t)?;
            dire!(s, "Clé {} retirée.", arg(0)?);
            json!({"retiree": arg(0)?})
        }
        "utilisateurs" => {
            noter(&admin, "consultation-utilisateurs")?;
            let base = Utilisateurs::ouvrir(&admin.stockage)?.lire()?;
            let mut liste = Vec::new();
            for u in &base.utilisateurs {
                dire!(
                    s,
                    "{}  {}  {}  pin={}  verrouillé={}",
                    u.identifiant,
                    if u.origine.local { "local" } else { "annuaire" },
                    if u.actif { "actif" } else { "retiré" },
                    if u.pin_a_refaire() {
                        "à refaire"
                    } else if u.pin.is_none() {
                        "aucun"
                    } else if u.pin_a_changer {
                        "provisoire"
                    } else {
                        "choisi"
                    },
                    u.verrouille_le.is_some()
                );
                liste.push(json!({"identifiant": u.identifiant, "actif": u.actif, "pin_pose": u.pin.is_some(),
                    "pin_a_changer": u.pin_a_changer, "pin_a_refaire": u.pin_a_refaire(), "verrouille": u.verrouille_le.is_some(),
                    "local": u.origine.local, "annuaire": u.dans_annuaire()}));
            }
            if liste.is_empty() {
                dire!(s, "Aucun utilisateur.");
            }
            let a_relier: Vec<&str> = base
                .conflits
                .iter()
                .map(|e| e.identifiant.as_str())
                .collect();
            if !a_relier.is_empty() {
                dire!(s, "À relier ou à renommer : {}", a_relier.join(", "));
            }
            let refaire = base
                .utilisateurs
                .iter()
                .filter(|u| u.pin_a_refaire())
                .count();
            let a_faire = (refaire > 0).then(|| {
                format!(
                    "{refaire} PIN à refaire : le serveur a été réinstallé, les anciens PIN sont refusés. Pour chacun : utilisateur.pin --identifiant NOM"
                )
            });
            if let Some(a) = &a_faire {
                dire!(s, "{a}");
            }
            json!({"utilisateurs": liste, "a_relier": a_relier, "a_faire": a_faire})
        }
        "utilisateur-creer"
        | "utilisateur-renommer"
        | "utilisateur-supprimer"
        | "utilisateur-lier"
        | "utilisateur-delier" => {
            let id = normaliser_identifiant(arg(0)?).context("identifiant invalide")?;
            let (u, a) = (Utilisateurs::ouvrir(&admin.stockage)?, admin.acteur());
            match commande.as_str() {
                "utilisateur-creer" => u.creer(&id, a, t)?,
                "utilisateur-renommer" => u.renommer(&id, arg(1)?, a, t)?,
                "utilisateur-supprimer" => {
                    u.supprimer(&id, !utilisateurs::annuaire_relie(&admin.stockage), a, t)?
                }
                "utilisateur-lier" => u.lier(&id, arg(1)?, a, t)?,
                _ => u.delier(&id, a, t)?,
            }
            dire!(s, "{commande} {id} : fait.");
            json!({"identifiant": id, "fait": commande})
        }
        "utilisateur-deverrouiller" => {
            let id = normaliser_identifiant(arg(0)?).context("identifiant invalide")?;
            Utilisateurs::ouvrir(&admin.stockage)?.deverrouiller(&id, admin.acteur(), t)?;
            dire!(s, "Compte {id} déverrouillé.");
            json!({"deverrouille": id})
        }
        "utilisateur-pin" => {
            let id = normaliser_identifiant(arg(0)?).context("identifiant invalide")?;
            let pin =
                Utilisateurs::ouvrir(&admin.stockage)?.reinitialiser_pin(&id, admin.acteur(), t)?;
            dire!(s, "{pin}");
            json!({"identifiant": id, "pin": pin})
        }
        "profil" => {
            let actuel = Profil::lire(admin.stockage.dossier())?;
            let (mode, demande) = match reste {
                [] => ("", actuel),
                [m, p] if m == "apercu" || m == "appliquer" => (
                    m.as_str(),
                    Profil::analyser(p).context("profil : standard, nis2 ou dr")?,
                ),
                _ => bail!(USAGE),
            };
            let mut changements = Vec::new();
            if mode == "apercu" {
                changements = preregles::apercu(&admin.stockage, demande)?;
            } else if mode == "appliquer" {
                if demande != actuel && console_ouverte(&admin) {
                    bail!("la Console a déjà un compte : le préréglage s'y change (page Serveur)");
                }
                changements = preregles::appliquer(
                    &admin.stockage,
                    demande,
                    admin.acteur(),
                    admin.acteur(),
                    t,
                )?;
            }
            dire!(s, "Profil : {}", demande.libelle());
            for c in &changements {
                dire!(s, "  - {c}");
            }
            json!({"profil": demande.nom(), "libelle": demande.libelle(), "changements": changements})
        }
        "modules" => {
            if let [action, nom] = reste {
                let voulu = match action.as_str() {
                    "ajouter" => true,
                    "retirer" => false,
                    _ => bail!(USAGE),
                };
                let m =
                    Module::analyser(nom).context("module : quarantaine, syslog ou iso-bornes")?;
                // Rejouable : un état déjà atteint n'est pas une erreur.
                if modules::actif(&admin.stockage, m) != voulu {
                    if console_ouverte(&admin) {
                        bail!(
                            "la Console a déjà un compte : les modules s'y changent (page Serveur)"
                        );
                    }
                    modules::regler(&admin.stockage, m, voulu, admin.acteur(), t)?;
                }
            } else if !reste.is_empty() {
                bail!(USAGE);
            }
            let l: Vec<serde_json::Value> = modules::TOUS
                .into_iter()
                .map(|m| {
                    let actif = modules::actif(&admin.stockage, m);
                    dire!(
                        s,
                        "{:<12} {}  {}",
                        m.nom(),
                        if actif { "présent" } else { "retiré " },
                        m.description()
                    );
                    json!({"module": m.nom(), "libelle": m.libelle(), "present": actif, "description": m.description()})
                })
                .collect();
            json!({"modules": l})
        }
        "ecarts" => {
            let profil = match reste.first() {
                None => Profil::lire(admin.stockage.dossier())?,
                Some(p) => Profil::analyser(p).context("profil : standard, nis2 ou dr")?,
            };
            let administrateurs = reste.get(1).map_or(Ok(0), |n| n.parse()).context(USAGE)?;
            let etat = sauvegarde::lire_etat(&admin.stockage)?;
            let seul = admin
                .stockage
                .dossier()
                .join("administrateurs")
                .join(preregles::FICHIER_SEUL)
                .exists();
            let faits = preregles::Faits {
                etat: etat.as_ref(),
                administrateurs,
                seul,
            };
            let v = preregles::controles(&admin.stockage, profil, &faits, t)?;
            for c in &v {
                dire!(
                    s,
                    "{:?}  {} ({}) : {}",
                    c.constat,
                    c.point,
                    c.reference,
                    c.detail
                );
            }
            let logiciel = etat.as_ref().map_or("inconnue", |e| e.version.as_str());
            json!({"profil": profil.nom(), "libelle": profil.libelle(), "controles": v,
                "avertissement": preregles::AVERTISSEMENT,
                "document": preregles::document(profil, &v, logiciel, admin.acteur(), t)})
        }
        "conservation-initiale" => {
            if console_ouverte(&admin) {
                bail!(
                    "la Console a déjà un compte : la durée s'y change, avec deux administrateurs"
                );
            }
            let jours: u32 = arg(0)?.parse().context("JOURS : nombre attendu")?;
            conservation::lire_ou_initialiser(&admin.stockage, t, admin.acteur())?;
            let actuel = conservation::lire(&admin.stockage)?.map(|r| r.jours);
            if actuel != Some(jours) {
                conservation::changer(&admin.stockage, jours, t, admin.acteur(), admin.acteur())?;
            }
            dire!(s, "Durée de conservation : {jours} jours.");
            json!({"jours": jours, "change": actuel != Some(jours)})
        }
        "sauvegarde-plan" => {
            if let [f, h, g] = reste {
                let p = Plan::nouveau(f, h, g.parse().context("GARDER : nombre attendu")?)?;
                match sauvegarde::lire(&admin.stockage)? {
                    Reglage::Actif(x) if x == p => {}
                    // Changer ou arrêter un plan réduit une protection : deux administrateurs.
                    r if r != Reglage::Absent && console_ouverte(&admin) => {
                        bail!(
                            "un plan existe déjà : il se change dans la Console, avec deux administrateurs"
                        )
                    }
                    _ => sauvegarde::regler(&admin.stockage, Some(&p), admin.acteur())?,
                }
            } else if !reste.is_empty() {
                bail!(USAGE);
            }
            match sauvegarde::lire(&admin.stockage)? {
                Reglage::Absent => {
                    dire!(s, "absent");
                    json!({"etat": "absent"})
                }
                Reglage::Arrete => {
                    dire!(s, "aucun");
                    json!({"etat": "arrete"})
                }
                Reglage::Illisible => {
                    dire!(s, "illisible");
                    json!({"etat": "illisible"})
                }
                Reglage::Actif(p) => {
                    dire!(s, "{}", p.ligne());
                    json!({"etat": "actif", "plan": p, "calendrier": p.calendrier()})
                }
            }
        }
        "maj-cle" => {
            let mut o = String::new();
            std::io::stdin().take(4096).read_to_string(&mut o)?;
            let posee = admin.maj.poser_cle(&o)?;
            if posee {
                noter(&admin, "cle-bornes-posee")?;
            }
            dire!(s, "Clé publique des mises à jour des bornes en place.");
            json!({"posee": posee})
        }
        "maj-serveur-demande" => {
            let d = barbacane_passerelle::maj_serveur::prendre_demande(&admin.stockage)?;
            dire!(s, "{}", d.as_deref().unwrap_or("aucune"));
            json!({"sha256": d})
        }
        "etat-serveur" => {
            let mut o = Vec::new();
            std::io::stdin().take(65536).read_to_end(&mut o)?;
            sauvegarde::ecrire_etat(&admin.stockage, &o)?;
            json!({})
        }
        "reseau" | "reseau-regler" | "reseau-autoriser" | "reseau-retirer" => {
            let st = &admin.stockage;
            let mut ajoutes = None;
            match (commande.as_str(), reste) {
                ("reseau", []) => {}
                ("reseau-regler", [mode, plage @ ..]) => {
                    let p = match (mode.as_str(), plage) {
                        ("si", []) => None,
                        ("barbacane", [p, n]) => Some(reseau::Plage::nouvelle(p, n)?),
                        _ => bail!(USAGE),
                    };
                    let change = match reseau::lire(st) {
                        Ok(r) => r.gere != p.is_some() || (p.is_some() && r.plage != p),
                        Err(_) => true,
                    };
                    if change && console_ouverte(&admin) {
                        bail!(
                            "la Console a déjà un compte : le réseau des bornes s'y change (page Serveur)"
                        );
                    }
                    // Même réglage : nouvel essai, après un refus.
                    if change || p.is_some() {
                        reseau::regler(st, p, admin.acteur(), t)?;
                    }
                }
                ("reseau-autoriser", [..]) if reste.len() <= 2 => {
                    let mut o = reste.join(" ");
                    if reste.is_empty() {
                        std::io::stdin().take(65536).read_to_string(&mut o)?;
                    }
                    let l = reseau::analyser_liste(&o)?;
                    ajoutes = Some(reseau::autoriser(st, &l, admin.acteur())?);
                }
                ("reseau-retirer", [mac]) => reseau::retirer(st, mac, admin.acteur())?,
                _ => bail!(USAGE),
            }
            let r = reseau::lire(st)?;
            let e = reseau::lire_etat(st)?.unwrap_or_default();
            let mode = if r.gere { "barbacane" } else { "si" };
            dire!(s, "Adresses données par : {mode}");
            let equipements: Vec<Value> = r
                .bornes
                .iter()
                .map(|b| {
                    let vue = e.baux.iter().any(|x| x.mac == b.mac);
                    dire!(s, "{}  {}", b.mac, b.nom);
                    json!({"mac": b.mac, "nom": b.nom, "adresse": b.adresse, "en_ligne": vue})
                })
                .collect();
            let inconnus: Vec<Value> = reseau::inconnues(&r, &e)
                .iter()
                .map(|i| json!({"mac": i.mac, "vu_le": date_utc(i.vue_le)}))
                .collect();
            json!({"mode": mode, "adresse_du_serveur": e.serveur, "en_service": e.actif, "refus": e.refus,
                "plage": r.plage.map(|p| json!({"premiere": p.premiere, "derniere": p.derniere(), "nombre": p.nombre})),
                "ajoutes": ajoutes, "equipements": equipements, "inconnus": inconnus,
                "alertes": reseau::alertes(st, t), "reglage": r})
        }
        "reseau-etat" => {
            let mut o = Vec::new();
            std::io::stdin().take(262_144).read_to_end(&mut o)?;
            reseau::ecrire_etat(&admin.stockage, &o)?;
            json!({})
        }
        "installation"
        | "installation-activer"
        | "installation-desactiver"
        | "installation-ouvrir"
        | "installation-fermer" => {
            let st = &admin.stockage;
            let console = console_ouverte(&admin);
            let par_la_console = || {
                if console {
                    bail!(
                        "la Console a déjà un compte : l'installation par le réseau s'y ouvre, à deux administrateurs (page Serveur)"
                    );
                }
                Ok(())
            };
            match (commande.as_str(), reste) {
                ("installation", []) => {}
                ("installation-activer", [r]) if r == "--accepter-risque" => {
                    par_la_console()?;
                    installation::activer(st, true, admin.acteur(), t)?;
                }
                ("installation-ouvrir", [h, macs @ ..]) => {
                    par_la_console()?;
                    let h = h.parse().context("durée en heures attendue")?;
                    installation::ouvrir(st, macs, h, admin.acteur(), t)?;
                }
                // Refermer ne demande jamais l'accord d'un second administrateur.
                ("installation-desactiver", []) => {
                    installation::desactiver(st, admin.acteur(), t)?;
                }
                ("installation-fermer", []) => installation::fermer(st, admin.acteur(), t)?,
                _ => bail!(USAGE),
            }
            let r = installation::lire(st)?;
            let e = installation::lire_etat(st)?.unwrap_or_default();
            let f = r.ouverte(t);
            dire!(
                s,
                "Installation par le réseau : {}",
                match (r.active, f) {
                    (false, _) => "désactivée".to_owned(),
                    (_, None) => "activée, fermée".to_owned(),
                    (_, Some(f)) => format!("ouverte jusqu'au {}", date_utc(f.fin)),
                }
            );
            json!({"active": r.active, "ouverte": e.ouverte && f.is_some(),
                "fin": f.map(|f| date_utc(f.fin)), "macs": f.map(|f| &f.macs), "url": e.url,
                "empreinte_certificat": e.empreinte, "refus": e.refus,
                "telechargements": e.telechargements.iter().map(|x| json!({"le": date_utc(x.le),
                    "adresse": x.adresse, "mac": x.mac, "complet": x.complet})).collect::<Vec<_>>(),
                "alertes": installation::alertes(st, t), "risque": installation::RISQUE,
                "etat": e, "reglage": r})
        }
        "installation-etat" => {
            let mut o = Vec::new();
            std::io::stdin().take(65536).read_to_end(&mut o)?;
            installation::ecrire_etat(&admin.stockage, &o)?;
            json!({})
        }
        "sante" => {
            let x = barbacane_passerelle::sante::relever(&admin.stockage)?;
            barbacane_passerelle::sante::ecrire(&admin.stockage, &x)?;
            json!(x)
        }
        "noter" => {
            noter(&admin, arg(0)?)?;
            json!({"note": arg(0)?})
        }
        _ => bail!(USAGE),
    };
    Ok(Reponse {
        texte: s,
        json,
        code,
    })
}

fn main() -> ExitCode {
    barbacane_passerelle::outils::masque_partage();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let en_json = args.first().is_some_and(|a| a == "--json");
    if en_json {
        args.remove(0);
    }
    match executer(&args) {
        Ok(r) => {
            if en_json {
                println!("{}", r.json);
            } else {
                print!("{}", r.texte);
            }
            ExitCode::from(r.code)
        }
        Err(e) => {
            eprintln!("barbacane-registre : {e:#}");
            ExitCode::from(1)
        }
    }
}
