//! Page « Annuaire » (v2.14.0, `docs/suite/annuaire.md`).
//!
//! Lecture : administrateur et auditeur (droit « journal »). Réglage : administrateur, avec la double
//! validation. L'essai lit l'annuaire et dit ce qui changerait, sans rien écrire.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use barbacane_passerelle::outils::date_utc;

use crate::annuaire::{self, Actif, ConfigAnnuaire, Etat, Genre, Saisie};
use crate::comptes::Droit;
use crate::html::Html;
use crate::http::Reponse;
use crate::pages::{self, Contexte, Rubrique};
use crate::validations::{self, Demande, Operation};
use crate::{Utilisateur, Web, refus};

pub const ROUTE: &str = "/annuaire";
pub const ROUTE_REGLER: &str = "/annuaire/regler";
pub const ROUTE_ARRETER: &str = "/annuaire/arreter";
pub const ROUTE_ESSAYER: &str = "/annuaire/essayer";

/// Données de la page.
pub struct Vue<'a> {
    pub actif: Option<&'a Actif>,
    pub etat: Option<&'a Etat>,
    pub alertes: &'a [String],
    pub demandes: &'a [Demande],
    /// Empreinte de l'AC → sujet et échéance.
    pub resumes: &'a BTreeMap<String, String>,
    pub message: Option<(bool, &'a str)>,
}

fn ligne(c: &mut Html, terme: &'static str, valeur: &str) {
    c.b("<dt>").b(terme).b("</dt><dd>").t(valeur).b("</dd>");
}

struct Champ {
    nom: &'static str,
    libelle: &'static str,
    exemple: &'static str,
    aide: &'static str,
    max: usize,
    requis: bool,
}

fn champ(c: &mut Html, x: Champ, valeur: &str) {
    c.b("<div class=\"b-champ\"><label for=\"")
        .b(x.nom)
        .b("\">")
        .b(x.libelle)
        .b("</label><input class=\"b-saisie b-mono\" id=\"")
        .b(x.nom)
        .b("\" name=\"")
        .b(x.nom)
        .b("\" maxlength=\"")
        .n(x.max)
        .b("\" autocapitalize=\"none\" spellcheck=\"false\" placeholder=\"")
        .b(x.exemple)
        .b("\" value=\"")
        .t(valeur)
        .b(if x.requis { "\" required>" } else { "\">" });
    if !x.aide.is_empty() {
        c.b("<span class=\"b-aide\">").b(x.aide).b("</span>");
    }
    c.b("</div>");
}

fn bouton(c: &mut Html, ctx: &Contexte, route: &'static str, libelle: &'static str) {
    c.b("<form class=\"b-en-ligne\" method=\"post\" action=\"")
        .b(route)
        .b("\">");
    pages::csrf(c, ctx.csrf);
    c.b("<button class=\"b-btn\" type=\"submit\">")
        .b(libelle)
        .b("</button></form>");
}

/// Bouton « Synchroniser », aussi sur la page Utilisateurs.
pub(crate) fn synchroniser(c: &mut Html, ctx: &Contexte, retour: &'static str) {
    c.b("<form class=\"b-formulaire\" method=\"post\" action=\"/utilisateurs/synchroniser\">");
    pages::csrf(c, ctx.csrf);
    c.b("<input type=\"hidden\" name=\"retour\" value=\"")
        .b(retour)
        .b("\"><div class=\"b-champ\"><label><input type=\"checkbox\" name=\"departs\" value=\"oui\"> Confirmer les départs en nombre</label><span class=\"b-aide\">À cocher seulement si plus de la moitié des comptes doit vraiment partir : leur PIN est effacé.</span></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Synchroniser maintenant</button></div></form>");
}

fn formulaire(c: &mut Html, ctx: &Contexte, a: Option<&ConfigAnnuaire>) {
    let v = |f: fn(&ConfigAnnuaire) -> String| a.map(f).unwrap_or_default();
    c.b("<div class=\"b-carte\"><h2>")
        .b(if a.is_some() {
            "Changer le réglage"
        } else {
            "Relier un annuaire"
        })
        .b("</h2><form class=\"b-formulaire\" method=\"post\" action=\"")
        .b(ROUTE_REGLER)
        .b("\" autocomplete=\"off\">");
    pages::csrf(c, ctx.csrf);
    c.b("<div class=\"b-champ\"><label for=\"genre\">Type d'annuaire</label><select class=\"b-saisie\" id=\"genre\" name=\"genre\"><option value=\"active-directory\">Active Directory</option><option value=\"autre\"")
        .b(if a.is_some_and(|a| a.genre == Genre::Autre) {
            " selected"
        } else {
            ""
        })
        .b(">Autre annuaire LDAP</option></select></div>");
    let x = |nom, libelle, exemple, aide, max, requis| Champ {
        nom,
        libelle,
        exemple,
        aide,
        max,
        requis,
    };
    champ(
        c,
        x(
            "nom",
            "Nom du serveur",
            "dc1.exemple.fr",
            "Tel qu'il est écrit dans son certificat.",
            253,
            true,
        ),
        &v(|a| a.nom.clone()),
    );
    champ(
        c,
        x(
            "adresse",
            "Adresse IPv4",
            "10.0.0.5",
            "Dans le réseau d'administration du serveur Barbacane.",
            15,
            true,
        ),
        &v(|a| a.adresse.to_string()),
    );
    champ(
        c,
        x("port", "Port LDAPS", "636", "", 5, true),
        &a.map_or("636".into(), |a| a.port.to_string()),
    );
    c.b("<div class=\"b-champ\"><label for=\"ac\">Autorité de certification de l'annuaire (PEM)</label><textarea class=\"b-saisie b-mono\" id=\"ac\" name=\"ac\" rows=\"5\" placeholder=\"-----BEGIN CERTIFICATE-----\"></textarea><span class=\"b-aide\">")
        .b(if a.is_some() {
            "Vide : garder l'actuelle."
        } else {
            "Certificat de l'AC qui a signé celui de l'annuaire. Aucune autre ne sera acceptée."
        })
        .b("</span></div>");
    champ(
        c,
        x(
            "compte",
            "Compte de service",
            "CN=svc-barbacane,OU=Services,DC=exemple,DC=fr",
            "Un compte ordinaire, sans droit d'écriture, réservé à Barbacane.",
            512,
            true,
        ),
        &v(|a| a.compte.clone()),
    );
    c.b("<div class=\"b-champ\"><label for=\"mot_de_passe\">Mot de passe du compte de service</label><input class=\"b-saisie\" id=\"mot_de_passe\" name=\"mot_de_passe\" type=\"password\" maxlength=\"256\" autocomplete=\"new-password\"><span class=\"b-aide\">")
        .b(if a.is_some() {
            "Vide : garder l'actuel, si le serveur, l'autorité et le compte ne changent pas."
        } else {
            "Chiffré sur le serveur, jamais réaffiché."
        })
        .b("</span></div>");
    champ(
        c,
        x("base", "Où chercher", "DC=exemple,DC=fr", "", 512, true),
        &v(|a| a.base.clone()),
    );
    champ(
        c,
        x(
            "groupe",
            "Groupe des utilisateurs des bornes (conseillé)",
            "CN=Barbacane,OU=Groupes,DC=exemple,DC=fr",
            "Vide : tous les comptes trouvés. Active Directory : les groupes contenus comptent aussi ; un groupe principal, comme « Utilisateurs du domaine », ne marche pas.",
            512,
            false,
        ),
        &v(|a| a.groupe.clone()),
    );
    c.b("<details><summary>Réglages avancés</summary>");
    champ(
        c,
        x(
            "attribut",
            "Attribut de l'identifiant",
            "sAMAccountName",
            "Vide : sAMAccountName (Active Directory) ou uid.",
            64,
            false,
        ),
        &v(|a| a.attribut.clone()),
    );
    champ(
        c,
        x(
            "filtre",
            "Filtre LDAP",
            "(&amp;(objectClass=user)(department=Labo))",
            "Remplace le groupe. Vide : filtre calculé.",
            1024,
            false,
        ),
        &v(|a| a.filtre.clone()),
    );
    c.b("<div class=\"b-champ\"><label><input type=\"checkbox\" name=\"tls12\" value=\"oui\"")
        .b(if a.is_some_and(|a| a.tls12) {
            " checked"
        } else {
            ""
        })
        .b("> Accepter TLS 1.2 (annuaire ancien, avant Windows Server 2022)</label></div></details><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">")
        .b(if a.is_some() {
            "Demander le changement"
        } else {
            "Demander la liaison"
        })
        .b("</button></div></form></div>");
}

pub fn page(ctx: &Contexte, v: &Vue) -> String {
    let admin = ctx.peut(Droit::Administrer);
    let mut c = Html::new();
    if let Some((ok, m)) = v.message {
        pages::avis(
            &mut c,
            if ok { "b-avis--sain" } else { "b-avis--bloque" },
            m,
        );
    }
    for a in v.alertes {
        pages::avis(&mut c, "b-avis--alerte", a);
    }
    let config = v.actif.and_then(|a| a.config.as_ref());
    c.b("<div class=\"b-cartes\"><div class=\"b-carte\"><h2>État</h2>");
    match (v.actif, config) {
        (Some(a), Some(k)) => {
            c.b("<dl class=\"b-details\">");
            ligne(&mut c, "Annuaire", k.genre.libelle());
            ligne(&mut c, "Serveur", &format!("{} ({})", k.nom, k.cible()));
            ligne(&mut c, "Autorité", v.resumes.get(&k.ac).unwrap_or(&k.ac));
            ligne(&mut c, "Compte de service", &k.compte);
            ligne(&mut c, "Où chercher", &k.base);
            if k.filtre.is_empty() {
                ligne(
                    &mut c,
                    "Groupe",
                    if k.groupe.is_empty() {
                        "tous les comptes"
                    } else {
                        &k.groupe
                    },
                );
            } else {
                ligne(&mut c, "Filtre", &k.filtre);
            }
            ligne(
                &mut c,
                "Chiffrement",
                if k.tls12 {
                    "TLS 1.3, ou 1.2 si l'annuaire est ancien"
                } else {
                    "TLS 1.3"
                },
            );
            ligne(
                &mut c,
                "Réglé le, par",
                &format!("{} — {}", date_utc(a.regle_le), a.par),
            );
            match v.etat {
                None => ligne(&mut c, "Synchronisation", "pas encore faite"),
                Some(e) => {
                    ligne(
                        &mut c,
                        "Dernière tentative",
                        &pages::depuis(ctx.maintenant, e.le),
                    );
                    ligne(
                        &mut c,
                        "Dernière réussite",
                        &e.reussie_le.map_or_else(|| "aucune".into(), date_utc),
                    );
                    if let Some(b) = &e.bilan {
                        ligne(&mut c, "Résultat", &annuaire::phrase(b, e.desactives));
                    }
                }
            }
            c.b("</dl><p class=\"b-aide\">Synchronisation automatique toutes les heures.</p>");
            if admin {
                c.b("<div class=\"b-formulaire__actions\">");
                bouton(&mut c, ctx, ROUTE_ESSAYER, "Essayer sans rien changer");
                bouton(&mut c, ctx, ROUTE_ARRETER, "Demander l'arrêt");
                c.b("</div>");
            }
            if ctx.admin() {
                synchroniser(&mut c, ctx, "annuaire");
            }
        }
        _ => {
            c.b("<p>Aucun annuaire relié. Les comptes locaux se créent sur la <a href=\"/utilisateurs\">page Utilisateurs</a>.</p>");
        }
    }
    c.b("</div>");
    if admin {
        formulaire(&mut c, ctx, config);
    }
    c.b("</div>");
    crate::pages_comptes::demandes(&mut c, ctx, v.demandes, "annuaire");
    c.b("<p class=\"b-aide\">Barbacane lit seulement l'identifiant, l'identifiant stable et l'état de chaque compte. Aucun mot de passe d'utilisateur n'est lu ni demandé sur une borne : chacun garde un PIN propre à Barbacane. Annuaire injoignable : les comptes déjà connus et les comptes locaux continuent de marcher. Le pare-feu n'ouvre que l'adresse et le port validés.</p>");
    let mut actions = Html::new();
    actions.b("<a class=\"b-btn\" href=\"/utilisateurs\">Utilisateurs</a>");
    pages::coque(
        ctx,
        Rubrique::Utilisateurs,
        "Utilisateurs · annuaire",
        "Annuaire",
        actions,
        c,
    )
}

fn saisie(f: &BTreeMap<String, String>) -> Result<Saisie> {
    let champ = |k: &str| f.get(k).map(|v| v.trim().to_owned()).unwrap_or_default();
    Ok(Saisie {
        genre: match champ("genre").as_str() {
            "active-directory" => Genre::ActiveDirectory,
            "autre" => Genre::Autre,
            _ => anyhow::bail!("type d'annuaire inconnu"),
        },
        nom: champ("nom"),
        adresse: champ("adresse").parse().context("adresse IPv4 attendue")?,
        port: champ("port").parse().context("port 1–65535 attendu")?,
        ac: champ("ac"),
        compte: champ("compte"),
        // Sans rognage : un mot de passe peut finir par une espace.
        mot_de_passe: f.get("mot_de_passe").cloned().unwrap_or_default(),
        base: champ("base"),
        groupe: champ("groupe"),
        filtre: champ("filtre"),
        attribut: champ("attribut"),
        tls12: champ("tls12") == "oui",
    })
}

impl Web {
    pub(crate) fn page_annuaire(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
    ) -> Result<Reponse> {
        let s = self.stockage()?;
        let actif = annuaire::lire_actif(&s)?;
        let demandes: Vec<Demande> = validations::en_attente(&self.comptes, t)?
            .into_iter()
            .filter(|d| matches!(d.operation, Operation::ConfigurerAnnuaire { .. }))
            .collect();
        let resumes = actif
            .iter()
            .filter_map(|a| a.config.as_ref())
            .filter_map(|c| Some((c.ac.clone(), annuaire::resume_ac(&s, &c.ac)?)))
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
                    actif: actif.as_ref(),
                    etat: annuaire::lire_etat(&s)?.as_ref(),
                    alertes: &annuaire::alertes(&s, t),
                    demandes: &demandes,
                    resumes: &resumes,
                    message,
                },
            ),
        ))
    }

    /// POST de la page ; `None` si la route n'en est pas.
    pub(crate) fn post_annuaire(
        &self,
        chemin: &str,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Option<Reponse>> {
        if !chemin.starts_with("/annuaire/") {
            return Ok(None);
        }
        let a = u.acteur();
        let s = self.stockage()?;
        let demande = |op: Operation| -> Result<String> {
            let (nom, cible) = (op.nom(), op.cible());
            validations::demander(&self.comptes, op, &u.compte, t, |d| {
                self.auditer_web(
                    &a,
                    &crate::admin_comptes::action("demande", &[nom, &cible, d]),
                )
            })
            .map(|_| validations::message_demande(self.comptes.seul()).to_owned())
        };
        let r = match chemin {
            ROUTE_REGLER => saisie(f)
                .and_then(|x| annuaire::preparer(&s, x))
                .and_then(|c| {
                    let ac = annuaire::resume_ac(&s, &c.ac).unwrap_or_default();
                    demande(Operation::ConfigurerAnnuaire {
                        config: Some(Box::new(c)),
                        ac,
                    })
                }),
            ROUTE_ARRETER => demande(Operation::ConfigurerAnnuaire {
                config: None,
                ac: String::new(),
            }),
            ROUTE_ESSAYER => {
                self.auditer_web(&a, "essai-annuaire")?;
                annuaire::essayer(&s, t).map(|(b, d)| {
                    format!(
                        "Annuaire lu, rien n'a été changé. Une synchronisation donnerait : {}",
                        annuaire::phrase(&b, d)
                    )
                })
            }
            _ => return Ok(Some(refus(404, "Action introuvable."))),
        };
        Ok(Some(match r {
            Ok(m) => self.page_annuaire(u, t, Some((true, &m)))?,
            Err(e) => {
                let route = chemin.trim_start_matches('/').replace('/', "-");
                self.auditer_web(&a, &crate::admin_comptes::action("refus", &[&route, "-"]))?;
                self.page_annuaire(u, t, Some((false, &format!("Refusé : {e:#}"))))?
            }
        }))
    }
}
