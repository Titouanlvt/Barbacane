//! Page « Réseau des bornes » (v2.15.0, `docs/suite/reseau-bornes.md`) : qui donne les adresses, équipements
//! déclarés, équipements inconnus. Root applique le réglage et répond ; rien n'agit d'ici sur le système.
//!
//! Changer de mode ou de plage passe par la double validation ; déclarer ou retirer un équipement, non.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use barbacane_passerelle::reseau::{self, EtatReseau, Plage, Reseau};

use crate::admin_comptes::action;
use crate::comptes::Droit;
use crate::html::Html;
use crate::http::Reponse;
use crate::pages::{self, Contexte, Rubrique, avis, csrf, etat, nombre};
use crate::pages_comptes::{bouton, demandes};
use crate::validations::{self, Demande, Operation};
use crate::{Utilisateur, Web, refus};

pub const ROUTE: &str = "/serveur/reseau";
const ROUTE_REGLER: &str = "/serveur/reseau/regler";
const ROUTE_SI: &str = "/serveur/reseau/si";
const ROUTE_AUTORISER: &str = "/serveur/reseau/autoriser";
const ROUTE_LISTE: &str = "/serveur/reseau/liste";
const ROUTE_RETIRER: &str = "/serveur/reseau/retirer";

pub struct Vue<'a> {
    /// `None` : illisible, à réparer.
    pub reglage: Option<Reseau>,
    pub etat: EtatReseau,
    pub alertes: Vec<String>,
    pub demandes: &'a [Demande],
    pub message: Option<(bool, &'a str)>,
    /// Liste refusée, rendue pour être corrigée.
    pub saisie: &'a str,
}

/// État en un mot, aussi montré sur la page Serveur.
pub fn resume(c: &mut Html, r: &Reseau, e: &EtatReseau) {
    if r.regle_le > e.le {
        etat(c, "cours", "Réglage en cours d'application");
    } else if !r.gere {
        etat(c, "sain", "Données par le SI");
    } else if e.actif {
        etat(c, "sain", "Données par ce serveur");
    } else {
        etat(c, "bloque", "Aucune adresse donnée");
    }
}

fn formulaire(c: &mut Html, ctx: &Contexte, route: &'static str) {
    c.b("<form class=\"b-formulaire\" method=\"post\" action=\"")
        .b(route)
        .b("\" autocomplete=\"off\">");
    csrf(c, ctx.csrf);
}

fn carte_mode(c: &mut Html, ctx: &Contexte, v: &Vue, r: &Reseau) {
    c.b("<div class=\"b-carte\"><h2>Adresses des bornes</h2><p>");
    resume(c, r, &v.etat);
    c.b("</p><dl class=\"b-details\"><dt>Ce serveur</dt><dd class=\"b-mono\">")
        .t(if v.etat.serveur.is_empty() {
            "pas encore transmis"
        } else {
            &v.etat.serveur
        })
        .b("</dd>");
    if let Some(p) = r.plage.filter(|_| r.gere) {
        c.b("<dt>Plage</dt><dd class=\"b-mono\">")
            .t(&format!("{} à {}", p.premiere, p.derniere()))
            .b("</dd><dt>Occupation</dt><dd>")
            .n(r.bornes.len())
            .b(" sur ")
            .n(p.nombre)
            .b("</dd>");
    }
    c.b("</dl>");
    c.b(if r.gere {
        "<p class=\"b-aide\">Ce serveur donne une adresse fixe à chaque équipement déclaré, et à lui seul. Aucun autre serveur DHCP ne doit répondre sur ce réseau.</p>"
    } else {
        "<p class=\"b-aide\">Réglage par défaut : le DHCP de votre organisme, ou des adresses fixes. Ce serveur ne donne aucune adresse.</p>"
    });
    if ctx.peut(Droit::Administrer) {
        c.b(if r.gere {
            "<h3>Changer la plage</h3>"
        } else {
            "<h3>Confier les adresses à ce serveur</h3>"
        });
        formulaire(c, ctx, ROUTE_REGLER);
        c.b("<div class=\"b-champ\"><label for=\"premiere\">Première adresse</label><input class=\"b-saisie b-mono\" id=\"premiere\" name=\"premiere\" required maxlength=\"15\" inputmode=\"decimal\" value=\"");
        if let Some(p) = r.plage {
            c.t(&p.premiere.to_string());
        }
        c.b("\"></div><div class=\"b-champ\"><label for=\"nombre\">Nombre d'adresses</label><input class=\"b-saisie b-mono\" id=\"nombre\" name=\"nombre\" type=\"number\" min=\"1\" max=\"")
            .n(reseau::BORNES_MAX)
            .b("\" required value=\"")
            .n(r.plage.map_or(50, |p| p.nombre))
            .b("\"></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Demander le changement</button></div></form>");
        if r.gere || v.reglage.is_none() {
            c.b("<div>");
            bouton(c, ctx, ROUTE_SI, &[], "Rendre les adresses au SI", false);
            c.b("</div>");
        }
    }
    c.b("</div>");
}

fn carte_liste(c: &mut Html, ctx: &Contexte, v: &Vue) {
    if !ctx.peut(Droit::Administrer) {
        return;
    }
    c.b("<div class=\"b-carte\"><h2>Déclarer des équipements</h2><p class=\"b-aide\">Une ligne par équipement : son adresse MAC, puis un nom si vous voulez. Vous pouvez les saisir avant de brancher les bornes.</p>");
    formulaire(c, ctx, ROUTE_LISTE);
    c.b("<div class=\"b-champ\"><label for=\"liste\">Adresses MAC</label><textarea class=\"b-saisie b-mono\" id=\"liste\" name=\"liste\" rows=\"6\" maxlength=\"32000\" required spellcheck=\"false\" placeholder=\"0c:9d:92:12:34:56 Hall nord\">")
        .t(v.saisie)
        .b("</textarea></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Déclarer</button></div></form><p class=\"b-aide\">Une adresse MAC se copie : cette liste évite les branchements par erreur, elle ne remplace pas le certificat de chaque borne.</p></div>");
}

fn inconnus(c: &mut Html, ctx: &Contexte, v: &Vue, r: &Reseau) {
    let l = reseau::inconnues(r, &v.etat);
    c.b("<h2>Équipements inconnus</h2><div class=\"b-tableau-cadre\"><table class=\"b-tableau b-tableau--pile\"><thead><tr><th>Adresse MAC</th><th>Dernière demande</th><th>Décision</th></tr></thead><tbody>");
    if l.is_empty() {
        c.b("<tr><td class=\"b-vide\" colspan=\"3\">Aucun depuis un jour.</td></tr>");
    }
    for i in l {
        c.b("<tr><td class=\"b-mono b-net\">")
            .t(&i.mac)
            .b("</td><td data-titre=\"Dernière demande\">")
            .date(i.vue_le)
            .b("</td><td>");
        if ctx.peut(Droit::Administrer) {
            c.b("<form class=\"b-en-ligne b-en-ligne--choix\" method=\"post\" action=\"")
                .b(ROUTE_AUTORISER)
                .b("\" autocomplete=\"off\">");
            csrf(c, ctx.csrf);
            c.b("<input type=\"hidden\" name=\"mac\" value=\"")
                .t(&i.mac)
                .b("\"><input class=\"b-saisie\" name=\"nom\" maxlength=\"40\" placeholder=\"Nom (facultatif)\" aria-label=\"Nom de ")
                .t(&i.mac)
                .b("\"><button class=\"b-btn b-btn--petit\" type=\"submit\">Autoriser</button></form>");
        } else {
            c.b("<span class=\"b-douce\">À autoriser par un administrateur</span>");
        }
        c.b("</td></tr>");
    }
    c.b("</tbody></table></div><p class=\"b-aide\">Ils ont demandé une adresse et n'en ont pas reçu. Un équipement que vous ne reconnaissez pas est à débrancher.</p>");
}

fn declares(c: &mut Html, ctx: &Contexte, v: &Vue, r: &Reseau) {
    c.b("<h2>Équipements déclarés</h2><div class=\"b-tableau-cadre\"><table class=\"b-tableau b-tableau--pile\"><thead><tr><th>Nom</th><th>Adresse MAC</th><th>Adresse</th>");
    if r.gere {
        c.b("<th>État</th>");
    }
    c.b("<th>Action</th></tr></thead><tbody>");
    if r.bornes.is_empty() {
        c.b("<tr><td class=\"b-vide\" colspan=\"5\">Aucun équipement déclaré.</td></tr>");
    }
    for b in &r.bornes {
        c.b("<tr><td class=\"b-coupe\">")
            .t(if b.nom.is_empty() { "—" } else { &b.nom })
            .b("</td><td class=\"b-mono b-net\" data-titre=\"Adresse MAC\">")
            .t(&b.mac)
            .b("</td><td class=\"b-mono b-net\" data-titre=\"Adresse\">")
            .t(&b.adresse.map_or_else(|| "—".into(), |a| a.to_string()))
            .b("</td>");
        if r.gere {
            c.b("<td data-titre=\"État\">");
            if v.etat.baux.iter().any(|x| x.mac == b.mac) {
                etat(c, "sain", "Adresse prise");
            } else {
                etat(c, "hors", "Pas vu");
            }
            c.b("</td>");
        }
        c.b("<td>");
        if ctx.peut(Droit::Administrer) {
            bouton(c, ctx, ROUTE_RETIRER, &[("mac", &b.mac)], "Retirer", false);
        }
        c.b("</td></tr>");
    }
    c.b("</tbody></table></div>");
    if !r.gere {
        c.b("<p class=\"b-aide\">Cette liste ne sert que si ce serveur donne les adresses.</p>");
    }
}

pub fn page(ctx: &Contexte, v: &Vue) -> String {
    let mut c = Html::new();
    if let Some((ok, m)) = v.message {
        avis(
            &mut c,
            if ok { "b-avis--sain" } else { "b-avis--bloque" },
            m,
        );
    }
    for a in &v.alertes {
        avis(&mut c, "b-avis--alerte", a);
    }
    if !v.demandes.is_empty() {
        demandes(&mut c, ctx, v.demandes, "reseau");
    }
    let vide = Reseau::default();
    let r = v.reglage.as_ref().unwrap_or(&vide);
    c.b("<div class=\"b-cartes\">");
    carte_mode(&mut c, ctx, v, r);
    carte_liste(&mut c, ctx, v);
    c.b("</div>");
    if r.gere {
        inconnus(&mut c, ctx, v, r);
    }
    declares(&mut c, ctx, v, r);
    pages::coque(
        ctx,
        Rubrique::Serveur,
        "Serveur · réseau des bornes",
        "Réseau des bornes",
        Html::new(),
        c,
    )
}

impl Web {
    pub(crate) fn page_reseau(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
        saisie: &str,
    ) -> Result<Reponse> {
        let s = self.stockage()?;
        let demandes: Vec<Demande> = validations::en_attente(&self.comptes, t)?
            .into_iter()
            .filter(|d| matches!(d.operation, Operation::ConfigurerReseau { .. }))
            .collect();
        Ok(Reponse::html(
            if message.is_some_and(|(ok, _)| !ok) {
                400
            } else {
                200
            },
            page(
                &u.contexte(t),
                &Vue {
                    reglage: reseau::lire(&s).ok(),
                    etat: reseau::lire_etat(&s).ok().flatten().unwrap_or_default(),
                    alertes: reseau::alertes(&s, t),
                    demandes: &demandes,
                    message,
                    saisie,
                },
            ),
        ))
    }

    /// POST de cette page ; `None` si la route n'en est pas.
    pub(crate) fn post_reseau(
        &self,
        chemin: &str,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Option<Reponse>> {
        if !chemin.starts_with("/serveur/reseau/") {
            return Ok(None);
        }
        let champ = |k: &str| f.get(k).map(String::as_str).unwrap_or("").trim();
        let a = u.acteur();
        let s = self.stockage()?;
        let demande = |plage: Option<Plage>| -> Result<String> {
            // Refusé dès la demande si la plage ne convient pas ; revérifié à l'application.
            reseau::controler(&s, plage)?;
            let op = Operation::ConfigurerReseau { plage };
            let (nom, cible) = (op.nom(), op.cible());
            validations::demander(&self.comptes, op, &u.compte, t, |d| {
                self.auditer_web(&a, &action("demande", &[nom, &cible, d]))
            })
            .map(|_| validations::message_demande(self.comptes.seul()).to_owned())
        };
        let declarer = |l: Vec<(String, String)>| {
            reseau::autoriser(&s, &l, &a).map(|n| {
                if n.is_empty() {
                    "Déjà déclaré : rien d'ajouté.".to_owned()
                } else {
                    format!(
                        "{}.",
                        nombre(n.len(), "équipement déclaré", "équipements déclarés")
                    )
                }
            })
        };
        let r: Result<String> = match chemin {
            ROUTE_REGLER => {
                Plage::nouvelle(champ("premiere"), champ("nombre")).and_then(|p| demande(Some(p)))
            }
            ROUTE_SI => demande(None),
            ROUTE_AUTORISER => reseau::normaliser_mac(champ("mac"))
                .context("adresse MAC invalide")
                .and_then(|m| declarer(vec![(m, champ("nom").to_owned())])),
            ROUTE_LISTE => reseau::analyser_liste(champ("liste")).and_then(declarer),
            ROUTE_RETIRER => reseau::retirer(&s, champ("mac"), &a)
                .map(|()| "Équipement retiré : il ne recevra plus d'adresse.".to_owned()),
            _ => return Ok(Some(refus(404, "Action introuvable."))),
        };
        Ok(Some(match r {
            Ok(m) => self.page_reseau(u, t, Some((true, &m)), "")?,
            Err(e) => {
                let route = chemin.trim_start_matches('/').replace('/', "-");
                self.auditer_web(&a, &action("refus", &[&route, "-"]))?;
                let m = format!("Refusé : {e:#}");
                self.page_reseau(u, t, Some((false, &m)), champ("liste"))?
            }
        }))
    }
}
