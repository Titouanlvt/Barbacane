//! Pages « Serveur » et « Réglages et textes » (v2.10.0, `docs/suite/sauvegarde-planifiee.md`,
//! `docs/suite/preregles.md`, `docs/suite/maj-serveur.md` §9).
//!
//! La Console n'agit pas sur le système : elle écrit des demandes que root relit. Plan de
//! sauvegarde, préréglage, mise à jour et passage en administrateur seul sont soumis à la double
//! validation ; lancer une sauvegarde (une par heure) et rétablir la double validation, non.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result, bail};
use barbacane_audit::conservation::{PROFILS, Profil};
use barbacane_passerelle::installation::{self, EtatInstallation, Installation};
use barbacane_passerelle::maj_serveur;
use barbacane_passerelle::modules::{self, Module};
use barbacane_passerelle::outils::date_utc;
use barbacane_passerelle::preregles::{self, Constat, Controle, Faits};
use barbacane_passerelle::registre::Stockage;
use barbacane_passerelle::reseau::{self, EtatReseau, Reseau};
use barbacane_passerelle::sauvegarde::{
    self, EtatServeur, GARDER_DEFAUT, GARDER_MAX, Plan, Reglage,
};

use crate::admin_comptes::action;
use crate::comptes::Droit;
use crate::html::Html;
use crate::http::{Refus, Reponse, Requete};
use crate::multipart::{Multipart, frontiere};
use crate::pages::{self, Contexte, Rubrique, avis, csrf, etat};
use crate::pages_comptes::{bouton, bouton_confirme, demandes};
use crate::sessions::egal;
use crate::validations::{self, Demande, Operation};
use crate::{Utilisateur, Web, http, refus};

pub const ROUTE: &str = "/serveur";
pub const ROUTE_REGLAGES: &str = "/serveur/reglages";
pub const ROUTE_ETAT_DATE: &str = "/serveur/reglages/etat";
const ROUTE_PLAN: &str = "/serveur/sauvegarde";
const ROUTE_SAUVEGARDER: &str = "/serveur/sauvegarder";
const ROUTE_PREREGLE: &str = "/serveur/preregle";
const ROUTE_SEUL: &str = "/serveur/administrateur-seul";
const ROUTE_DOUBLE: &str = "/serveur/double-validation";
const ROUTE_MODULE: &str = "/serveur/module";
pub const ROUTE_MAJ_DEPOT: &str = "/serveur/maj/depot";
const ROUTE_MAJ: &str = "/serveur/maj";

/// L'état est transmis chaque heure ; au-delà, il ne dit plus rien du présent.
pub(crate) const ETAT_MAX_S: u64 = 3 * 3600;
/// Place laissée libre après un dépôt : root en fait une copie, et le journal doit continuer.
const PLACE_LIBRE: u64 = 1 << 30;

/// Alertes du serveur (cette page et le tableau de bord).
pub(crate) fn alertes(s: &Stockage, t: u64) -> Vec<String> {
    let etat = match sauvegarde::lire_etat(s) {
        Ok(e) => e,
        Err(e) => return vec![format!("{e:#}")],
    };
    let mut v = match sauvegarde::lire(s) {
        Ok(r) => sauvegarde::alertes(&r, etat.as_ref(), t),
        Err(e) => vec![format!("{e:#}")],
    };
    v.extend(sauvegarde::alerte_integrite(
        etat.as_ref().and_then(|e| e.integrite.as_ref()),
        t,
    ));
    v.extend(reseau::alertes(s, t));
    v.extend(installation::alertes(s, t));
    match &etat {
        Some(e) if e.le + ETAT_MAX_S < t => v.push(format!(
            "Le serveur n'a plus transmis son état depuis le {}.",
            date_utc(e.le)
        )),
        _ => {}
    }
    if let Some(r) = etat.as_ref().and_then(|e| e.maj.resultat.as_ref()) {
        if !r.reussie {
            v.push(format!(
                "Mise à jour du serveur en {} non appliquée le {} : {}",
                r.logiciel,
                date_utc(r.le),
                r.detail
            ));
        } else if r.redemarrer {
            v.push("Le serveur doit redémarrer pour terminer sa mise à jour.".into());
        }
    }
    v
}

fn ligne(c: &mut Html, terme: &'static str, valeur: &str) {
    c.b("<dt>").b(terme).b("</dt><dd>").t(valeur).b("</dd>");
}

fn taille(octets: u64) -> String {
    format!("{:.1} Mio", octets as f64 / 1_048_576.0).replace('.', ",")
}

fn message(c: &mut Html, m: Option<(bool, &str)>) {
    if let Some((ok, m)) = m {
        avis(c, if ok { "b-avis--sain" } else { "b-avis--bloque" }, m);
    }
}

fn formulaire(c: &mut Html, ctx: &Contexte, route: &'static str) {
    c.b("<form class=\"b-formulaire\" method=\"post\" action=\"")
        .b(route)
        .b("\" autocomplete=\"off\">");
    csrf(c, ctx.csrf);
}

pub struct Vue<'a> {
    pub reglage: Reglage,
    pub etat: Option<EtatServeur>,
    pub profil: Profil,
    pub reseau: (Reseau, EtatReseau),
    pub installation: (Installation, EtatInstallation),
    /// Lecture par Checkmk ouverte.
    pub checkmk: bool,
    pub alertes: Vec<String>,
    pub demandes: &'a [Demande],
    pub message: Option<(bool, &'a str)>,
}

fn carte_sauvegardes(c: &mut Html, ctx: &Contexte, v: &Vue) {
    c.b("<div class=\"b-carte\"><h2>Sauvegardes</h2><dl class=\"b-details\">");
    let plan = match &v.reglage {
        Reglage::Absent => "aucune planifiée".into(),
        Reglage::Arrete => "arrêtées".into(),
        Reglage::Illisible => "plan illisible".into(),
        Reglage::Actif(p) => format!(
            "{} à {}, {} gardées par support",
            p.frequence, p.heure, p.garder
        ),
    };
    ligne(c, "Planifiées", &plan);
    if let Some(e) = &v.etat {
        ligne(
            c,
            "Dernière réussie",
            &e.derniere_reussie().map_or("aucune".into(), |r| {
                format!(
                    "{}, {}, sur {}",
                    date_utc(r.le),
                    taille(r.octets),
                    r.support
                )
            }),
        );
        let noms: Vec<&str> = e.supports.iter().map(|s| s.nom.as_str()).collect();
        ligne(
            c,
            "Supports",
            &if noms.is_empty() {
                "aucun".into()
            } else {
                noms.join(", ")
            },
        );
    }
    c.b("</dl><p class=\"b-aide\">Une sauvegarde est chiffrée pour une clé gardée au coffre, hors du serveur. Les supports se préparent à la console du serveur (commande « sudo barbacane »).</p>");
    if ctx.peut(Droit::Administrer) {
        let p = match &v.reglage {
            Reglage::Actif(p) => p.clone(),
            _ => Plan {
                frequence: "quotidien".into(),
                heure: "02:30".into(),
                garder: GARDER_DEFAUT,
            },
        };
        formulaire(c, ctx, ROUTE_PLAN);
        c.b("<div class=\"b-champ\"><label for=\"frequence\">Fréquence</label><select class=\"b-saisie\" id=\"frequence\" name=\"frequence\">");
        for f in sauvegarde::frequences() {
            c.b("<option value=\"").b(f).b("\"");
            if f == p.frequence {
                c.b(" selected");
            }
            c.b(">");
            if f == "quotidien" {
                c.b("Chaque jour");
            } else {
                c.b("Chaque ").b(f);
            }
            c.b("</option>");
        }
        c.b("<option value=\"aucune\">Arrêter les sauvegardes</option></select></div><div class=\"b-champ\"><label for=\"heure\">Heure du serveur</label><input class=\"b-saisie b-mono\" id=\"heure\" name=\"heure\" type=\"time\" required value=\"")
            .t(&p.heure)
            .b("\"></div><div class=\"b-champ\"><label for=\"garder\">Sauvegardes gardées sur chaque support</label><input class=\"b-saisie b-mono\" id=\"garder\" name=\"garder\" type=\"number\" min=\"2\" max=\"")
            .n(GARDER_MAX)
            .b("\" required value=\"")
            .n(p.garder)
            .b("\"></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Demander le changement</button></div></form><div>");
        bouton(
            c,
            ctx,
            ROUTE_SAUVEGARDER,
            &[],
            "Sauvegarder maintenant",
            false,
        );
        c.b("</div>");
    }
    c.b("</div>");
}

fn carte_maj(c: &mut Html, ctx: &Contexte, v: &Vue) {
    c.b("<div class=\"b-carte\"><h2>Mise à jour du serveur</h2>");
    let m = v.etat.as_ref().map(|e| &e.maj);
    if let Some(m) = m {
        if m.en_cours {
            avis(
                c,
                "",
                "Mise à jour en cours : la Console va se couper quelques minutes, puis redemander la connexion.",
            );
        }
        if let Some(r) = m.resultat.as_ref().filter(|r| r.reussie) {
            c.b("<p>Dernière mise à jour : ")
                .t(&r.logiciel)
                .b(", le ")
                .date(r.le)
                .b(".</p>");
        }
        if let Some(r) = &m.refus {
            avis(
                c,
                "b-avis--bloque",
                &format!("Dernier paquet déposé refusé : {r}"),
            );
        }
        if let Some(p) = &m.paquet {
            c.b("<h3>Paquet prêt</h3><dl class=\"b-details\">");
            ligne(c, "Version", &p.logiciel);
            ligne(c, "Préparé le", &p.date);
            ligne(c, "Taille", &taille(p.octets));
            c.b("<dt>SHA-256</dt><dd class=\"b-mono\">")
                .t(&p.sha256)
                .b("</dd></dl>");
            etat(c, "sain", "Signature vérifiée");
            if ctx.peut(Droit::Administrer) && !m.en_cours {
                c.b("<div>");
                bouton(
                    c,
                    ctx,
                    ROUTE_MAJ,
                    &[("sha256", &p.sha256)],
                    "Demander la mise à jour",
                    false,
                );
                c.b("</div>");
            }
        }
    }
    c.b("<p class=\"b-aide\">Le serveur vérifie la signature du paquet, garde la version actuelle et y revient seul en cas d'échec. Les bornes continuent de fonctionner pendant la coupure.</p>");
    if ctx.peut(Droit::Administrer) {
        pages::formulaire_fichiers(
            c,
            ctx,
            ROUTE_MAJ_DEPOT,
            "Paquet du serveur (.bms)",
            ".bms",
            "Déposer le paquet",
        );
    }
    c.b("</div>");
}

fn carte_validation(c: &mut Html, ctx: &Contexte) {
    c.b("<div class=\"b-carte\"><h2>Validation des actions sensibles</h2>");
    if ctx.seul {
        c.b("<p>");
        etat(c, "alerte", "Administrateur seul");
        c.b("</p><p>Chaque administrateur confirme lui-même ses demandes en redonnant son mot de passe. Tout reste inscrit au journal.</p>");
        if ctx.peut(Droit::Administrer) {
            c.b("<div>");
            bouton(
                c,
                ctx,
                ROUTE_DOUBLE,
                &[],
                "Rétablir la double validation",
                false,
            );
            c.b("</div><p class=\"b-aide\">Effet immédiat. Sans second administrateur, les actions sensibles seront bloquées.</p>");
        }
    } else {
        c.b("<p>");
        etat(c, "sain", "Double validation");
        c.b("</p><p>Une action sensible est demandée par un administrateur et validée par un autre.</p>");
        if ctx.peut(Droit::Administrer) {
            c.b("<p class=\"b-aide\">Vous êtes seul à administrer ce serveur ? Vous pouvez confirmer vous-même vos demandes, avec votre mot de passe. C'est moins sûr : un compte volé suffit alors pour tout changer. S'il existe un autre administrateur, son accord est demandé.</p>");
            bouton_confirme(c, ctx, ROUTE_SEUL, &[], "Désactiver la double validation");
        }
    }
    c.b("</div>");
}

fn carte_reseau(c: &mut Html, (r, e): &(Reseau, EtatReseau)) {
    c.b("<div class=\"b-carte\"><h2>Réseau des bornes</h2><p>");
    crate::reseau::resume(c, r, e);
    c.b("</p><p>Adresses données par votre organisme, ou par ce serveur aux seuls équipements déclarés. <a href=\"")
        .b(crate::reseau::ROUTE)
        .b("\">Régler et voir les équipements</a></p></div>");
}

fn carte_installation(c: &mut Html, (r, e): &(Installation, EtatInstallation), t: u64) {
    c.b("<div class=\"b-carte\"><h2>Installation des bornes</h2><p>");
    crate::installation::resume(c, r, e, t);
    c.b("</p><p>Par clé USB, ou aussi par le réseau (HTTPS Boot) pendant une fenêtre courte. <a href=\"")
        .b(crate::installation::ROUTE)
        .b("\">Choisir l'amorçage</a></p></div>");
}

fn carte_checkmk(c: &mut Html, ouverte: bool) {
    c.b("<div class=\"b-carte\"><h2>Supervision par Checkmk</h2><p>");
    if ouverte {
        etat(c, "sain", "Ouverte en lecture seule");
    } else {
        etat(c, "hors", "Fermée");
    }
    c.b("</p><p>Votre Checkmk peut lire l'état de ce serveur, sans rien commander. <a href=\"")
        .b(crate::pages_checkmk::ROUTE)
        .b("\">Régler et voir ce qu'il lit</a></p></div>");
}

fn carte_modules(c: &mut Html, ctx: &Contexte) {
    c.b("<div class=\"b-carte\"><h2>Modules</h2><p class=\"b-aide\">Retirez ce que vous n'utilisez pas : ses pages et ses actions disparaissent. Aucune donnée n'est effacée, et un module se remet quand vous voulez.</p><dl class=\"b-details\">");
    for m in modules::TOUS {
        let present = !ctx.retires.contains(&m);
        c.b("<dt>").b(m.libelle()).b("</dt><dd>");
        if present {
            etat(c, "sain", "En place");
        } else {
            etat(c, "hors", "Retiré");
        }
        c.b(" ").b(m.description()).b(" ");
        if ctx.peut(Droit::Administrer) {
            let voulu = if present { "retirer" } else { "ajouter" };
            let libelle = if present { "Retirer" } else { "Ajouter" };
            bouton(
                c,
                ctx,
                ROUTE_MODULE,
                &[("module", m.nom()), ("action", voulu)],
                &format!("{libelle} {}", m.libelle()),
                false,
            );
        }
        c.b("</dd>");
    }
    c.b("</dl></div>");
}

pub fn page_serveur(ctx: &Contexte, v: &Vue) -> String {
    let mut c = Html::new();
    message(&mut c, v.message);
    for a in &v.alertes {
        avis(&mut c, "b-avis--alerte", a);
    }
    if !v.demandes.is_empty() {
        demandes(&mut c, ctx, v.demandes, "serveur");
    }
    c.b("<div class=\"b-cartes\"><div class=\"b-carte\"><h2>État</h2>");
    match &v.etat {
        None => {
            c.b("<p class=\"b-douce\">Le serveur n'a pas encore transmis son état (toutes les heures).</p>");
        }
        Some(e) => {
            c.b("<dl class=\"b-details\">");
            ligne(&mut c, "Version", &e.version);
            ligne(&mut c, "Mode", &e.mode);
            ligne(
                &mut c,
                "Heure",
                &e.source_heure
                    .as_ref()
                    .map_or_else(|| "réglée à la main".to_owned(), |h| format!("serveur {h}")),
            );
            if let Some(i) = &e.integrite {
                ligne(
                    &mut c,
                    "Fichiers du système",
                    &if i.ecarts == 0 {
                        format!("intacts, contrôlés le {}", date_utc(i.le))
                    } else {
                        format!("écarts : {}, contrôlés le {}", i.ecarts, date_utc(i.le))
                    },
                );
            }
            ligne(&mut c, "État transmis le", &date_utc(e.le));
            c.b("</dl>");
            if !e.a_faire.is_empty() {
                c.b("<h3>Reste à faire à la console du serveur</h3><ul>");
                for x in &e.a_faire {
                    c.b("<li>").t(x).b("</li>");
                }
                c.b("</ul><p class=\"b-aide\">La commande « sudo barbacane » guide chaque étape.</p>");
            }
        }
    }
    c.b("<p>Préréglage : <b>")
        .b(v.profil.libelle())
        .b("</b>. <a href=\"")
        .b(ROUTE_REGLAGES)
        .b("\">Comparer les réglages avec les textes</a></p></div>");
    carte_validation(&mut c, ctx);
    carte_sauvegardes(&mut c, ctx, v);
    carte_maj(&mut c, ctx, v);
    carte_reseau(&mut c, &v.reseau);
    carte_installation(&mut c, &v.installation, ctx.maintenant);
    carte_checkmk(&mut c, v.checkmk);
    carte_modules(&mut c, ctx);
    c.b("</div>");
    pages::coque(ctx, Rubrique::Serveur, "Serveur", "Serveur", Html::new(), c)
}

pub struct VueReglages<'a> {
    pub actuel: Profil,
    pub vu: Profil,
    pub apercu: &'a [String],
    pub controles: &'a [Controle],
    pub demandes: &'a [Demande],
    pub message: Option<(bool, &'a str)>,
}

pub fn page_reglages(ctx: &Contexte, v: &VueReglages) -> String {
    let mut c = Html::new();
    message(&mut c, v.message);
    if !v.demandes.is_empty() {
        demandes(&mut c, ctx, v.demandes, "reglages");
    }
    c.b("<div class=\"b-formulaire__actions\">");
    for p in PROFILS {
        c.b("<a class=\"b-btn").b(if p == v.vu {
            " b-btn--principal\" aria-current=\"true"
        } else {
            ""
        });
        c.b("\" href=\"")
            .b(ROUTE_REGLAGES)
            .b("?profil=")
            .b(p.nom())
            .b("\">")
            .b(p.libelle())
            .b(if p == v.actuel { " (en place)" } else { "" })
            .b("</a>");
    }
    c.b("</div><div class=\"b-carte\"><h2>Préréglage ")
        .b(v.vu.libelle())
        .b("</h2>");
    if v.apercu.is_empty() {
        c.b("<p>");
        etat(&mut c, "sain", "En place");
        c.b(" Rien à changer.</p>");
    } else {
        c.b("<p>Il changerait :</p><ul>");
        for a in v.apercu {
            c.b("<li>").t(a).b("</li>");
        }
        c.b("</ul>");
        if ctx.peut(Droit::Administrer) {
            formulaire(&mut c, ctx, ROUTE_PREREGLE);
            c.b("<input type=\"hidden\" name=\"profil\" value=\"")
                .b(v.vu.nom())
                .b("\"><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Demander ce préréglage</button></div></form>");
        }
    }
    c.b("<p class=\"b-aide\">Un préréglage ne touche ni aux sites ni aux bornes en service : ces écarts sont montrés ci-dessous, avec la page où les régler.</p></div>");

    let n = |x: Constat| v.controles.iter().filter(|c| c.constat == x).count();
    c.b("<div class=\"b-tuiles\">");
    pages::tuile(&mut c, n(Constat::Respecte), "sain", "Points respectés");
    pages::tuile(&mut c, n(Constat::Ecart), "alerte", "Écarts");
    pages::tuile(
        &mut c,
        n(Constat::Organisme),
        "",
        "À la charge de l'organisme",
    );
    c.b("</div><div class=\"b-tableau-cadre\"><table class=\"b-tableau\"><thead><tr><th>Point</th><th>Constat</th><th>Détail</th><th>Référence</th></tr></thead><tbody>");
    for x in v.controles {
        c.b("<tr><td>").t(&x.point).b("</td><td>");
        match x.constat {
            Constat::Respecte => etat(&mut c, "sain", "Respecté"),
            Constat::Ecart => etat(&mut c, "alerte", "Écart"),
            Constat::Organisme => etat(&mut c, "hors", "Organisme"),
        }
        c.b("</td><td>").t(&x.detail);
        if let Some(l) = x.lien {
            c.b(" <a href=\"").b(l).b("\">Régler</a>");
        }
        c.b("</td><td class=\"b-douce\">")
            .t(x.reference)
            .b("</td></tr>");
    }
    c.b("</tbody></table></div><p class=\"b-aide\">")
        .b(preregles::AVERTISSEMENT)
        .b("</p><p class=\"b-aide\">IGI 1300 : non couverte. Seule la borne autonome hors ligne pourrait un jour être étudiée pour ce niveau, sur décision de l'autorité d'homologation.</p>");
    let mut actions = Html::new();
    actions
        .b("<a class=\"b-btn\" href=\"")
        .b(ROUTE_ETAT_DATE)
        .b("?profil=")
        .b(v.vu.nom())
        .b("\">Exporter l'état daté</a>");
    pages::coque(
        ctx,
        Rubrique::Serveur,
        "Serveur · réglages",
        "Réglages et textes",
        actions,
        c,
    )
}

fn statut(m: Option<(bool, &str)>) -> u16 {
    if m.is_some_and(|(ok, _)| !ok) {
        400
    } else {
        200
    }
}

impl Web {
    /// Demandes en attente qui se décident sur ces pages.
    fn demandes_serveur(&self, t: u64) -> Result<Vec<Demande>> {
        Ok(validations::en_attente(&self.comptes, t)?
            .into_iter()
            .filter(|d| {
                matches!(
                    d.operation,
                    Operation::ConfigurerSauvegarde { .. }
                        | Operation::AppliquerPreregle { .. }
                        | Operation::MettreAJourServeur { .. }
                        | Operation::DesactiverDoubleValidation
                        | Operation::ChangerModule { .. }
                        | Operation::ConfigurerReseau { .. }
                        | Operation::ActiverInstallation
                        | Operation::OuvrirInstallation { .. }
                )
            })
            .collect())
    }

    pub(crate) fn page_serveur(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
    ) -> Result<Reponse> {
        let s = self.stockage()?;
        let mut ctx = u.contexte(t);
        // Relu : l'action qui mène ici a pu le changer.
        ctx.seul = self.comptes.seul();
        let retires = modules::retires(&s);
        ctx.retires = &retires;
        Ok(Reponse::html(
            statut(message),
            page_serveur(
                &ctx,
                &Vue {
                    reglage: sauvegarde::lire(&s)?,
                    etat: sauvegarde::lire_etat(&s).ok().flatten(),
                    profil: Profil::lire(s.dossier())?,
                    checkmk: crate::checkmk::lire_actif(&s).ok().flatten().is_some(),
                    reseau: (
                        reseau::lire(&s).unwrap_or_default(),
                        reseau::lire_etat(&s).ok().flatten().unwrap_or_default(),
                    ),
                    installation: (
                        installation::lire(&s).unwrap_or_default(),
                        installation::lire_etat(&s)
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    ),
                    alertes: alertes(&s, t),
                    demandes: &self.demandes_serveur(t)?,
                    message,
                },
            ),
        ))
    }

    /// Comparaison avec le texte de `vu`.
    fn controles(&self, s: &Stockage, vu: Profil, t: u64) -> Result<Vec<Controle>> {
        let etat = sauvegarde::lire_etat(s).ok().flatten();
        preregles::controles(
            s,
            vu,
            &Faits {
                etat: etat.as_ref(),
                administrateurs: self.comptes.lire()?.administrateurs_utilisables_sauf(""),
                seul: self.comptes.seul(),
            },
            t,
        )
    }

    /// `profil` : texte comparé (celui en place si absent).
    pub(crate) fn page_reglages(
        &self,
        u: &Utilisateur,
        profil: Option<&str>,
        t: u64,
        message: Option<(bool, &str)>,
    ) -> Result<Reponse> {
        let s = self.stockage()?;
        let actuel = Profil::lire(s.dossier())?;
        let Some(vu) = profil.map_or(Some(actuel), Profil::analyser) else {
            return Ok(refus(404, "Préréglage inconnu."));
        };
        Ok(Reponse::html(
            statut(message),
            page_reglages(
                &u.contexte(t),
                &VueReglages {
                    actuel,
                    vu,
                    apercu: &preregles::apercu(&s, vu)?,
                    controles: &self.controles(&s, vu, t)?,
                    demandes: &self.demandes_serveur(t)?,
                    message,
                },
            ),
        ))
    }

    /// État daté des réglages, à joindre à un dossier d'homologation ou à un audit.
    pub(crate) fn etat_date(
        &self,
        u: &Utilisateur,
        profil: Option<&str>,
        t: u64,
    ) -> Result<Reponse> {
        let s = self.stockage()?;
        let Some(p) = profil.and_then(Profil::analyser) else {
            return Ok(refus(404, "Préréglage inconnu."));
        };
        let v = self.controles(&s, p, t)?;
        self.auditer_web(&u.acteur(), &action("reglages-exportes", &[p.nom()]))?;
        let mut rep = Reponse::texte(200, "");
        rep.type_contenu = "text/markdown; charset=utf-8";
        rep.corps =
            preregles::document(p, &v, env!("CARGO_PKG_VERSION"), &u.compte, t).into_bytes();
        let jour: String = date_utc(t)
            .chars()
            .filter(char::is_ascii_digit)
            .take(8)
            .collect();
        rep.entetes.push((
            "Content-Disposition",
            format!(
                "attachment; filename=\"reglages-barbacane-{}-{jour}.md\"",
                p.nom()
            ),
        ));
        Ok(rep)
    }

    /// Désactive la double validation : tout de suite si aucun second administrateur n'a jamais
    /// existé, sinon après l'accord d'un autre. Désactiver les autres comptes ne suffit donc pas.
    fn demander_seul(&self, mdp: &str, u: &Utilisateur, t: u64) -> Result<Option<String>> {
        if self.comptes.seul() {
            bail!("la double validation est déjà désactivée");
        }
        self.confirmer(mdp, u, t)?;
        self.comptes.transaction(|b| {
            if b.administrateurs_utilisables_sauf(&u.compte) > 0 {
                return Ok(None);
            }
            if !b.amorcage_possible() {
                bail!(
                    "un second administrateur a déjà existé, et vous êtes maintenant seul : confirmez-le d'abord à la console du serveur, avec « sudo barbacane executer compte.seul »"
                );
            }
            let a = u.acteur();
            self.auditer_web(&a, "double-validation-desactivee")?;
            self.comptes.definir_seul(true, &a, t)?;
            Ok(Some(
                "Double validation désactivée : vous confirmez désormais seul vos demandes."
                    .to_owned(),
            ))
        })
    }

    /// POST de ces pages ; `None` si la route n'en est pas.
    pub(crate) fn post_serveur(
        &self,
        chemin: &str,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Option<Reponse>> {
        if !chemin.starts_with("/serveur/") {
            return Ok(None);
        }
        let champ = |k: &str| f.get(k).map(String::as_str).unwrap_or("").trim();
        let a = u.acteur();
        let s = self.stockage()?;
        let demande = |op: Operation| -> Result<String> {
            let (nom, cible) = (op.nom(), op.cible());
            validations::demander(&self.comptes, op, &u.compte, t, |d| {
                self.auditer_web(&a, &action("demande", &[nom, &cible, d]))
            })
            .map(|_| validations::message_demande(self.comptes.seul()).to_owned())
        };
        let r: Result<String> = match chemin {
            ROUTE_PLAN => (|| {
                let plan = match champ("frequence") {
                    "aucune" => None,
                    q => Some(Plan::nouveau(
                        q,
                        champ("heure"),
                        champ("garder")
                            .parse()
                            .context("sauvegardes gardées : nombre attendu")?,
                    )?),
                };
                demande(Operation::ConfigurerSauvegarde { plan })
            })(),
            ROUTE_SAUVEGARDER => sauvegarde::demander(&s, &a, t).map(|()| {
                "Sauvegarde demandée : le résultat s'affiche ici dans quelques minutes.".to_owned()
            }),
            ROUTE_PREREGLE => Profil::analyser(champ("profil"))
                .context("préréglage inconnu")
                .and_then(|p| {
                    demande(Operation::AppliquerPreregle {
                        profil: p.nom().into(),
                    })
                }),
            ROUTE_MAJ => (|| {
                let p = sauvegarde::lire_etat(&s)?
                    .and_then(|e| e.maj.paquet)
                    .filter(|p| p.sha256 == champ("sha256"))
                    .context("ce paquet n'est plus celui qui attend sur le serveur")?;
                demande(Operation::MettreAJourServeur {
                    sha256: p.sha256,
                    logiciel: p.logiciel,
                })
            })(),
            ROUTE_MODULE => (|| {
                let m = Module::analyser(champ("module")).context("module inconnu")?;
                let present = match champ("action") {
                    "ajouter" => true,
                    "retirer" => false,
                    _ => bail!("action inconnue"),
                };
                // Refusé dès la demande si le module sert encore ; revérifié à l'application.
                modules::controler(&s, m, present, t)?;
                demande(Operation::ChangerModule {
                    module: m.nom().into(),
                    present,
                })
            })(),
            ROUTE_SEUL => {
                let mdp = f.get("mot_de_passe").map(String::as_str).unwrap_or("");
                match self.demander_seul(mdp, u, t) {
                    Ok(Some(m)) => Ok(m),
                    Ok(None) => demande(Operation::DesactiverDoubleValidation),
                    Err(e) => Err(e),
                }
            }
            ROUTE_DOUBLE => self
                .auditer_web(&a, "double-validation-retablie")
                .and_then(|()| self.comptes.definir_seul(false, &a, t))
                .map(|()| "Double validation rétablie.".to_owned()),
            _ => return Ok(Some(refus(404, "Action introuvable."))),
        };
        let r = match r {
            Ok(m) => (true, m),
            Err(e) => {
                let route = chemin.trim_start_matches('/').replace('/', "-");
                self.auditer_web(&a, &action("refus", &[&route, "-"]))?;
                (false, format!("Refusé : {e:#}"))
            }
        };
        let m = Some((r.0, r.1.as_str()));
        Ok(Some(if chemin == ROUTE_PREREGLE {
            self.page_reglages(u, None, t, m)?
        } else {
            self.page_serveur(u, t, m)?
        }))
    }

    /// Dépôt d'un paquet du serveur et de sa signature. Rien n'est vérifié ici : root recopie le
    /// paquet hors de portée de la Console, puis en vérifie la signature.
    pub(crate) fn depot_serveur(
        &self,
        r: &Requete,
        flux: &mut impl Read,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Reponse> {
        let Some(f) = r.type_contenu.as_deref().and_then(frontiere) else {
            return Ok(refus(415, "Formulaire de dépôt attendu."));
        };
        if r.longueur > maj_serveur::TAILLE_MAX {
            return Ok(refus(
                413,
                "Paquet trop gros : appliquez-le à la console du serveur, depuis une clé USB.",
            ));
        }
        let mut m = Multipart::new(http::lecteur_corps(r, flux), &f);
        // Jeton anti-CSRF : premier champ, vérifié avant de recevoir les fichiers.
        let csrf_ok = match m.suivante() {
            Ok(Some(p)) if p.nom == "csrf" && !p.fichier => {
                m.texte(128).is_ok_and(|j| egal(&j, &u.session.csrf))
            }
            _ => false,
        };
        if !csrf_ok {
            return Ok(refus(403, "Jeton anti-CSRF absent ou invalide."));
        }
        let s = self.stockage()?;
        let place = rustix::fs::statvfs(s.dossier())?;
        if place.f_bavail * place.f_frsize < 2 * r.longueur + PLACE_LIBRE {
            return Ok(refus(413, "Place insuffisante sur le serveur."));
        }
        let tmp = maj_serveur::temporaire(&s)?;
        let _ = std::fs::remove_file(&tmp);
        let recu = (|| -> Result<Vec<u8>, Refus> {
            let mut fichier = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|_| Refus(500))?;
            let mut signature = Vec::new();
            for (nom, max) in [
                ("fichier", maj_serveur::TAILLE_MAX),
                ("signature", maj_serveur::SIGNATURE_MAX),
            ] {
                match m.suivante()? {
                    Some(p) if p.nom == nom && p.fichier => {}
                    _ => return Err(Refus(400)),
                }
                if nom == "fichier" {
                    m.copier(&mut fichier, max)?;
                } else {
                    m.copier(&mut signature, max)?;
                }
            }
            match m.suivante()? {
                None => Ok(signature),
                Some(_) => Err(Refus(400)),
            }
        })();
        let r = match recu {
            Err(Refus(code)) => {
                let _ = std::fs::remove_file(&tmp);
                return Ok(refus(code, "Dépôt incomplet ou trop gros."));
            }
            Ok(signature) => maj_serveur::deposer(&s, &signature, &u.acteur(), t),
        };
        match r {
            Ok(()) => self.page_serveur(
                u,
                t,
                Some((
                    true,
                    "Paquet reçu : le serveur en vérifie la signature. Rechargez cette page dans une minute.",
                )),
            ),
            Err(e) => self.page_serveur(u, t, Some((false, &format!("Refusé : {e:#}")))),
        }
    }
}
