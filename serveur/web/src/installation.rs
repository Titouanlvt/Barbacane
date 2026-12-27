//! Page « Installation des bornes » (v2.16.0, `docs/suite/installation-reseau.md`) : amorçage par clé USB
//! (défaut) ou par le réseau (HTTPS Boot). Root applique et répond ; rien n'agit d'ici sur le système.
//!
//! Permettre l'installation par le réseau et ouvrir une fenêtre passent par la double validation ;
//! refermer et désactiver, non.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use barbacane_passerelle::installation::{
    self, EtatInstallation, HEURES_MAX, Installation, MACS_MAX, RISQUE, controler_ouverture,
};
use barbacane_passerelle::outils::date_utc;
use barbacane_passerelle::reseau::analyser_liste;

use crate::admin_comptes::action;
use crate::comptes::Droit;
use crate::html::Html;
use crate::http::Reponse;
use crate::pages::{self, Contexte, Rubrique, avis, csrf, etat, grouper};
use crate::pages_comptes::{bouton, demandes};
use crate::validations::{self, Demande, Operation};
use crate::{Utilisateur, Web, refus};

pub const ROUTE: &str = "/serveur/installation";
pub const ROUTE_CERTIFICAT: &str = "/serveur/installation/certificat";
const ROUTE_ACTIVER: &str = "/serveur/installation/activer";
const ROUTE_DESACTIVER: &str = "/serveur/installation/desactiver";
const ROUTE_OUVRIR: &str = "/serveur/installation/ouvrir";
const ROUTE_FERMER: &str = "/serveur/installation/fermer";

pub struct Vue<'a> {
    /// `None` : illisible, à réparer.
    pub reglage: Option<Installation>,
    pub etat: EtatInstallation,
    pub alertes: Vec<String>,
    pub demandes: &'a [Demande],
    pub message: Option<(bool, &'a str)>,
    /// Liste refusée, rendue pour être corrigée.
    pub saisie: &'a str,
}

/// État en un mot, aussi montré sur la page Serveur.
pub fn resume(c: &mut Html, r: &Installation, e: &EtatInstallation, t: u64) {
    if r.regle_le > e.le {
        etat(c, "cours", "Réglage en cours d'application");
    } else if !r.active {
        etat(c, "sain", "Clé USB seulement");
    } else if e.refus.is_some() {
        etat(c, "bloque", "Réseau : impossible");
    } else if e.ouverte && r.ouverte(t).is_some() {
        etat(c, "alerte", "Réseau : fenêtre ouverte");
    } else {
        etat(c, "alerte", "Réseau permis, fermé");
    }
}

fn formulaire(c: &mut Html, ctx: &Contexte, route: &'static str) {
    c.b("<form class=\"b-formulaire\" method=\"post\" action=\"")
        .b(route)
        .b("\" autocomplete=\"off\">");
    csrf(c, ctx.csrf);
}

fn carte_amorcage(c: &mut Html, ctx: &Contexte, v: &Vue, r: &Installation) {
    c.b("<div class=\"b-carte\"><h2>Amorçage</h2><p>");
    resume(c, r, &v.etat, ctx.maintenant);
    c.b("</p><p><b>Clé USB</b>&nbsp;: toujours possible, conseillée. <b>Réseau (HTTPS Boot)</b>&nbsp;: facultatif, pour les bornes connectées seulement.</p>");
    c.b("<div class=\"b-avis b-avis--alerte\"><span><b>Risque de l'installation par le réseau.</b> ")
        .t(RISQUE)
        .b("</span></div>");
    if ctx.peut(Droit::Administrer) {
        if !r.active && v.reglage.is_some() {
            formulaire(c, ctx, ROUTE_ACTIVER);
            c.b("<div class=\"b-champ\"><label><input type=\"checkbox\" name=\"risque\" value=\"lu\" required> J'ai lu ce risque et je l'accepte</label></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Permettre l'installation par le réseau</button></div></form>");
        } else {
            c.b("<p class=\"b-aide\">Désactiver détruit la clé d'installation. Pour réactiver, il faudra mettre un nouveau certificat dans le BIOS de chaque poste.</p><div>");
            bouton(
                c,
                ctx,
                ROUTE_DESACTIVER,
                &[],
                "Revenir à la clé USB seule",
                false,
            );
            c.b("</div>");
        }
    }
    c.b("</div>");
}

fn carte_fenetre(c: &mut Html, ctx: &Contexte, v: &Vue, r: &Installation) {
    c.b("<div class=\"b-carte\"><h2>Fenêtre d'installation</h2>");
    if let Some(f) = r.ouverte(ctx.maintenant) {
        c.b("<dl class=\"b-details\"><dt>Se ferme seule le</dt><dd>")
            .date(f.fin)
            .b("</dd><dt>Postes autorisés</dt><dd class=\"b-mono\">")
            .t(&f.macs.join(", "))
            .b("</dd></dl>");
        if ctx.peut(Droit::Administrer) {
            c.b("<div>");
            bouton(c, ctx, ROUTE_FERMER, &[], "Fermer maintenant", false);
            c.b("</div>");
        }
        c.b("</div>");
        return;
    }
    c.b("<p>L'image est servie quelques heures, aux seuls postes choisis, puis tout se referme.</p>");
    if ctx.peut(Droit::Administrer) {
        formulaire(c, ctx, ROUTE_OUVRIR);
        c.b("<div class=\"b-champ\"><label for=\"macs\">Adresses MAC des postes à installer (")
            .n(MACS_MAX)
            .b(" au plus, une par ligne)</label><textarea class=\"b-saisie b-mono\" id=\"macs\" name=\"macs\" rows=\"4\" maxlength=\"4000\" required spellcheck=\"false\" placeholder=\"0c:9d:92:12:34:56\">")
            .t(v.saisie)
            .b("</textarea></div><div class=\"b-champ\"><label for=\"heures\">Durée, en heures</label><input class=\"b-saisie b-mono\" id=\"heures\" name=\"heures\" type=\"number\" min=\"1\" max=\"")
            .n(HEURES_MAX as usize)
            .b("\" value=\"2\" required></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Demander l'ouverture</button></div></form>");
    }
    c.b("</div>");
}

fn carte_poste(c: &mut Html, e: &EtatInstallation) {
    c.b("<div class=\"b-carte\"><h2>Sur chaque poste</h2>");
    if e.certificat.is_empty() {
        c.b("<p>Le certificat est en cours de création : rechargez cette page dans une minute.</p></div>");
        return;
    }
    c.b("<ol><li><a href=\"")
        .b(ROUTE_CERTIFICAT)
        .b("\">Télécharger le certificat</a> et le copier sur une clé USB formatée en FAT32.</li><li>Dans le BIOS, l'ajouter aux autorités TLS et comparer son empreinte.</li><li>Garder Secure Boot actif, mettre un mot de passe au BIOS.</li><li>Choisir HTTPS Boot, une seule fois, avec l'adresse plus bas.</li><li>À l'écran, vérifier le disque affiché puis taper EFFACER.</li></ol><dl class=\"b-details\"><dt>Adresse</dt><dd class=\"b-mono\">")
        .t(&e.url)
        .b("</dd><dt>Empreinte SHA-256</dt><dd class=\"b-mono\">")
        .t(&grouper(&e.empreinte))
        .b("</dd></dl><p class=\"b-aide\">Tous les postes ne savent pas le faire. Si le BIOS n'a pas de menu pour ajouter un certificat TLS, utilisez une clé USB.</p></div>");
}

fn telechargements(c: &mut Html, e: &EtatInstallation) {
    c.b("<h2>Derniers téléchargements</h2><div class=\"b-tableau-cadre\"><table class=\"b-tableau b-tableau--pile\"><thead><tr><th>Date</th><th>Adresse</th><th>Adresse MAC</th><th>État</th></tr></thead><tbody>");
    if e.telechargements.is_empty() {
        c.b("<tr><td class=\"b-vide\" colspan=\"4\">Aucun.</td></tr>");
    }
    for x in &e.telechargements {
        c.b("<tr><td>")
            .date(x.le)
            .b("</td><td class=\"b-mono b-net\" data-titre=\"Adresse\">")
            .t(&x.adresse.to_string())
            .b("</td><td class=\"b-mono b-net\" data-titre=\"Adresse MAC\">")
            .t(x.mac.as_deref().unwrap_or("—"))
            .b("</td><td data-titre=\"État\">");
        if x.complet {
            etat(c, "sain", "Image envoyée");
        } else {
            etat(c, "cours", "Envoi commencé");
        }
        c.b("</td></tr>");
    }
    c.b("</tbody></table></div><p class=\"b-aide\">Une borne installée reste à enrôler et à valider, comme avec une clé USB. Un téléchargement que vous n'attendiez pas : fermez la fenêtre et cherchez le poste.</p>");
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
        demandes(&mut c, ctx, v.demandes, "installation");
    }
    let vide = Installation::default();
    let r = v.reglage.as_ref().unwrap_or(&vide);
    c.b("<div class=\"b-cartes\">");
    carte_amorcage(&mut c, ctx, v, r);
    if r.active {
        carte_fenetre(&mut c, ctx, v, r);
        carte_poste(&mut c, &v.etat);
    }
    c.b("</div>");
    if r.active || !v.etat.telechargements.is_empty() {
        telechargements(&mut c, &v.etat);
    }
    pages::coque(
        ctx,
        Rubrique::Serveur,
        "Serveur · installation des bornes",
        "Installation des bornes",
        Html::new(),
        c,
    )
}

impl Web {
    pub(crate) fn page_installation(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
        saisie: &str,
    ) -> Result<Reponse> {
        let s = self.stockage()?;
        let demandes: Vec<Demande> = validations::en_attente(&self.comptes, t)?
            .into_iter()
            .filter(|d| {
                matches!(
                    d.operation,
                    Operation::ActiverInstallation | Operation::OuvrirInstallation { .. }
                )
            })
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
                    reglage: installation::lire(&s).ok(),
                    etat: installation::lire_etat(&s)
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                    alertes: installation::alertes(&s, t),
                    demandes: &demandes,
                    message,
                    saisie,
                },
            ),
        ))
    }

    /// Certificat public à mettre dans le BIOS des postes.
    pub(crate) fn certificat_installation(&self, u: &Utilisateur) -> Result<Reponse> {
        let e = installation::lire_etat(&self.stockage()?)?.unwrap_or_default();
        let Ok(der) = installation::certificat_der(&e) else {
            return Ok(refus(404, "Aucun certificat d'installation."));
        };
        self.auditer_web(&u.acteur(), "installation-certificat-telecharge")?;
        let mut rep = Reponse::texte(200, "");
        rep.type_contenu = "application/pkix-cert";
        rep.corps = der;
        rep.entetes.push((
            "Content-Disposition",
            "attachment; filename=\"barbacane-installation.cer\"".into(),
        ));
        Ok(rep)
    }

    /// POST de cette page ; `None` si la route n'en est pas.
    pub(crate) fn post_installation(
        &self,
        chemin: &str,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Option<Reponse>> {
        if !chemin.starts_with("/serveur/installation/") {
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
            ROUTE_ACTIVER => (|| {
                if champ("risque") != "lu" {
                    bail!("cochez la case pour accepter le risque. {RISQUE}");
                }
                if installation::lire(&s)?.active {
                    bail!("déjà permise");
                }
                demande(Operation::ActiverInstallation)
            })(),
            ROUTE_OUVRIR => (|| {
                // Même saisie que la liste des équipements : un nom après l'adresse est ignoré.
                let l: Vec<String> = analyser_liste(champ("macs"))?
                    .into_iter()
                    .map(|(m, _)| m)
                    .collect();
                let heures = champ("heures").parse().unwrap_or(0);
                // Refusé dès la demande ; revérifié à l'application.
                let macs = controler_ouverture(&s, &l, heures)?;
                demande(Operation::OuvrirInstallation { macs, heures })
            })(),
            ROUTE_FERMER => installation::fermer(&s, &a, t)
                .map(|()| "Fenêtre fermée : le serveur l'applique tout de suite.".to_owned()),
            ROUTE_DESACTIVER => installation::desactiver(&s, &a, t)
                .map(|()| "Installation par clé USB seulement. Retirez le certificat du BIOS des postes qui l'avaient reçu.".to_owned()),
            _ => return Ok(Some(refus(404, "Action introuvable."))),
        };
        Ok(Some(match r {
            Ok(m) => self.page_installation(u, t, Some((true, &m)), "")?,
            Err(e) => {
                let route = chemin.trim_start_matches('/').replace('/', "-");
                self.auditer_web(&a, &action("refus", &[&route, "-"]))?;
                let m = format!("Refusé : {e:#}");
                self.page_installation(u, t, Some((false, &m)), champ("macs"))?
            }
        }))
    }
}

/// Message après la validation d'une demande de cette page.
pub(crate) fn applique(op: &Operation, t: u64) -> String {
    match op {
        Operation::OuvrirInstallation { heures, .. } => format!(
            "Fenêtre d'installation ouverte jusqu'au {}",
            date_utc(t + heures * 3600)
        ),
        _ => "Installation par le réseau permise ; rien n'est servi sans ouvrir une fenêtre".into(),
    }
}
