//! Page « Supervision par Checkmk » (v2.15.0, `docs/suite/checkmk.md`), ouverte depuis la page Serveur.
//!
//! Lecture : administrateur et auditeur (droit « journal »). Réglage et arrêt : administrateur, avec la
//! double validation.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use barbacane_passerelle::outils::date_utc;
use barbacane_passerelle::syslog::{certificats, lire_borne};
use rustls::pki_types::CertificateDer;
use x509_parser::extensions::GeneralName;

use crate::checkmk::{self, Actif, ConfigCheckmk, ROUTE_LECTURE, Service};
use crate::comptes::Droit;
use crate::html::Html;
use crate::http::Reponse;
use crate::pages::{self, Contexte, Rubrique, avis, csrf, etat};
use crate::pages_comptes::{bouton, demandes};
use crate::validations::{self, Demande, Operation};
use crate::{Utilisateur, Web, refus, serveur};

pub const ROUTE: &str = "/checkmk";
const ROUTE_REGLER: &str = "/checkmk/regler";
const ROUTE_ARRETER: &str = "/checkmk/arreter";

/// À lancer sur Checkmk, compte du site : la clé y naît et y reste.
const COMMANDE_CLE: &str = "umask 077; mkdir -p ~/etc/barbacane && cd ~/etc/barbacane && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -keyout checkmk.key -out checkmk.csr -subj /CN=checkmk && cat checkmk.csr && openssl req -in checkmk.csr -outform DER | sha256sum | sed 's/..../& /g'";

pub struct Vue<'a> {
    pub actif: Option<&'a Actif>,
    /// Depuis le démarrage de la Console.
    pub derniere_lecture: Option<u64>,
    pub services: &'a [Service],
    /// Racine du serveur (PEM), publique.
    pub racine: &'a str,
    /// Commande de la règle Checkmk.
    pub commande: &'a str,
    pub demandes: &'a [Demande],
    pub message: Option<(bool, &'a str)>,
}

/// Ligne lancée par Checkmk. `$HOSTADDRESS$` : adresse de l'hôte Barbacane dans Checkmk.
pub fn commande(nom: &str, port: u16) -> String {
    format!(
        "curl --silent --show-error --fail --max-time 20 --noproxy '*' --cacert ~/etc/barbacane/racine.pem --cert ~/etc/barbacane/checkmk.pem --key ~/etc/barbacane/checkmk.key --resolve {nom}:{port}:$HOSTADDRESS$ https://{nom}:{port}{ROUTE_LECTURE}"
    )
}

fn ligne(c: &mut Html, terme: &'static str, valeur: &str) {
    c.b("<dt>").b(terme).b("</dt><dd>").t(valeur).b("</dd>");
}

/// Texte à recopier : une zone en lecture seule se sélectionne d'un Ctrl+A.
fn a_copier(c: &mut Html, id: &'static str, libelle: &'static str, texte: &str) {
    c.b("<div class=\"b-champ\"><label for=\"")
        .b(id)
        .b("\">")
        .b(libelle)
        .b("</label><textarea class=\"b-saisie\" id=\"")
        .b(id)
        .b("\" rows=\"5\" readonly spellcheck=\"false\">")
        .t(texte)
        .b("</textarea></div>");
}

fn formulaire(c: &mut Html, ctx: &Contexte, a: Option<&Actif>) {
    c.b("<div class=\"b-carte\"><h2>")
        .b(if a.is_some() {
            "Changer d'adresse ou de certificat"
        } else {
            "Autoriser Checkmk"
        })
        .b("</h2><form class=\"b-formulaire\" method=\"post\" action=\"")
        .b(ROUTE_REGLER)
        .b("\" autocomplete=\"off\">");
    csrf(c, ctx.csrf);
    c.b("<div class=\"b-champ\"><label for=\"adresse\">Adresse IPv4 du serveur Checkmk</label><input class=\"b-saisie b-mono\" id=\"adresse\" name=\"adresse\" maxlength=\"15\" autocapitalize=\"none\" spellcheck=\"false\" placeholder=\"10.0.0.5\" required value=\"")
        .t(&a.map(|a| a.adresse.to_string()).unwrap_or_default())
        .b("\"><span class=\"b-aide\">Dans le réseau d'administration. Aucune autre adresse ne pourra lire.</span></div><div class=\"b-champ\"><label for=\"demande\">Demande de certificat</label><textarea class=\"b-saisie\" id=\"demande\" name=\"demande\" rows=\"6\" maxlength=\"4096\" required spellcheck=\"false\" placeholder=\"-----BEGIN CERTIFICATE REQUEST-----\"></textarea><span class=\"b-aide\">Affichée sur Checkmk par la commande de l'étape 1.</span></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">")
        .b(if a.is_some() {
            "Demander le changement"
        } else {
            "Demander l'autorisation"
        })
        .b("</button></div></form></div>");
}

pub fn page(ctx: &Contexte, v: &Vue) -> String {
    let admin = ctx.peut(Droit::Administrer);
    let mut c = Html::new();
    if let Some((ok, m)) = v.message {
        avis(
            &mut c,
            if ok { "b-avis--sain" } else { "b-avis--bloque" },
            m,
        );
    }
    if !v.demandes.is_empty() {
        demandes(&mut c, ctx, v.demandes, "checkmk");
    }
    c.b("<div class=\"b-cartes\"><div class=\"b-carte\"><h2>État</h2>");
    match v.actif {
        None => {
            c.b("<p>");
            etat(&mut c, "hors", "Fermée");
            c.b("</p><p>Checkmk ne peut rien lire. Une fois autorisé, il lit l'état du serveur, sans pouvoir rien commander.</p>");
        }
        Some(a) => {
            c.b("<p>");
            etat(&mut c, "sain", "Ouverte en lecture seule");
            c.b("</p><dl class=\"b-details\">");
            ligne(&mut c, "Adresse autorisée", &a.adresse.to_string());
            ligne(
                &mut c,
                "Dernière lecture",
                &v.derniere_lecture.map_or_else(
                    || "aucune depuis le démarrage de la Console".into(),
                    |l| pages::depuis(ctx.maintenant, l),
                ),
            );
            ligne(&mut c, "Certificat jusqu'au", &date_utc(a.expire_le));
            ligne(
                &mut c,
                "Réglé le, par",
                &format!("{} — {}", date_utc(a.regle_le), a.par),
            );
            c.b("</dl>");
            if admin {
                c.b("<div>");
                bouton(&mut c, ctx, ROUTE_ARRETER, &[], "Demander l'arrêt", false);
                c.b("</div>");
            }
        }
    }
    c.b("<p class=\"b-aide\">Ni nom de personne, de borne ou de site, ni contenu du journal n'est transmis. Le certificat de Checkmk n'ouvre pas la Console.</p></div>");
    if admin {
        formulaire(&mut c, ctx, v.actif);
    }
    c.b("</div><div class=\"b-carte\"><h2>Mise en place sur Checkmk</h2><h3>1. Créer la clé</h3><p class=\"b-aide\">Dans un terminal du serveur Checkmk, sous le compte du site (<span class=\"b-mono\">omd su</span> suivi du nom du site). La clé ne quitte pas Checkmk. La commande affiche la demande de certificat, puis son empreinte.</p>");
    a_copier(&mut c, "cle", "Commande", COMMANDE_CLE);
    c.b("<h3>2. Autoriser</h3><p class=\"b-aide\">Collez la demande affichée dans « Demande de certificat », ");
    c.b(if ctx.seul {
        "comparez l'empreinte avec celle affichée sur Checkmk, puis confirmez avec votre mot de passe."
    } else {
        "puis faites valider : le second administrateur compare l'empreinte avec celle affichée sur Checkmk."
    });
    c.b("</p><h3>3. Déposer deux fichiers dans <span class=\"b-mono\">~/etc/barbacane</span></h3>");
    match v.actif {
        Some(a) => a_copier(&mut c, "certificat", "checkmk.pem", &a.certificat),
        None => {
            c.b("<p class=\"b-douce\">checkmk.pem s'affichera ici après la validation.</p>");
        }
    }
    a_copier(&mut c, "racine", "racine.pem", v.racine);
    c.b("<h3>4. Ajouter le serveur dans Checkmk</h3><p class=\"b-aide\">Créez un hôte avec l'adresse du serveur Barbacane, puis la règle « Individual program call instead of agent access » (Setup, Agents, Other integrations) pour ce seul hôte, avec cette ligne. Le serveur ne répond pas au ping : réglez aussi la règle « Host check command » de cet hôte sur « Use the state of the Check_MK service ».</p>");
    a_copier(&mut c, "ligne", "Command line to execute", v.commande);
    c.b("</div><h2>Ce que Checkmk lit</h2><div class=\"b-tableau-cadre\"><table class=\"b-tableau\"><thead><tr><th>Service</th><th>État</th><th>Détail</th></tr></thead><tbody>");
    // Fermée : le relevé du système n'est pas fait, ses deux lignes seraient de fausses alertes.
    for s in v
        .services
        .iter()
        .filter(|s| v.actif.is_some() || !checkmk::RELEVES.contains(&s.nom))
    {
        c.b("<tr><td>").b(s.nom).b("</td><td>");
        etat(
            &mut c,
            match s.etat {
                checkmk::OK => "sain",
                checkmk::ATTENTION => "alerte",
                checkmk::CRITIQUE => "bloque",
                _ => "hors",
            },
            checkmk::mot(s.etat),
        );
        c.b("</td><td>").t(&s.texte).b("</td></tr>");
    }
    c.b("</tbody></table></div>");
    if v.actif.is_none() {
        c.b("<p class=\"b-aide\">S'y ajouteront, une fois Checkmk autorisé : l'état des services et la place des disques.</p>");
    }
    let mut actions = Html::new();
    actions
        .b("<a class=\"b-btn\" href=\"")
        .b(serveur::ROUTE)
        .b("\">Serveur</a>");
    pages::coque(
        ctx,
        Rubrique::Serveur,
        "Serveur · supervision",
        "Supervision par Checkmk",
        actions,
        c,
    )
}

/// Premier nom DNS du certificat du serveur.
fn nom_serveur(der: &CertificateDer) -> Option<String> {
    let (_, x) = x509_parser::parse_x509_certificate(der).ok()?;
    let san = x.subject_alternative_name().ok()??;
    san.value.general_names.iter().find_map(|n| match n {
        GeneralName::DNSName(n) => Some((*n).to_owned()),
        _ => None,
    })
}

impl Web {
    /// Racine à déposer sur Checkmk et ligne de la règle.
    fn acces_checkmk(&self, console: Option<&str>) -> Result<(String, String)> {
        let chaine = lire_borne(&self.config.chaine_serveur, 64 * 1024)?
            .context("chaîne du serveur absente")?;
        let chaine = certificats(&chaine)?;
        let nom = nom_serveur(&chaine[0]).unwrap_or_else(|| "NOM-DU-SERVEUR".into());
        let port = console
            .and_then(|a| a.rsplit_once(':')?.1.parse().ok())
            .unwrap_or(self.config.port);
        let racine = match &self.config.racine {
            Some(f) => certificats(&lire_borne(f, 64 * 1024)?.context("racine absente")?)?,
            None => chaine,
        };
        let racine = racine.last().context("racine")?;
        Ok((
            format!(
                "-----BEGIN CERTIFICATE-----\n{}-----END CERTIFICATE-----\n",
                data_encoding::BASE64_MIME
                    .encode(racine)
                    .replace("\r\n", "\n")
            ),
            commande(&nom, port),
        ))
    }

    pub(crate) fn page_checkmk(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
    ) -> Result<Reponse> {
        let s = self.stockage()?;
        // Réglage illisible : la page reste ouverte, pour l'arrêter ou le refaire.
        let (actif, erreur) = match checkmk::lire_actif(&s) {
            Ok(a) => (a, None),
            Err(e) => (None, Some(format!("{e:#} : à refaire"))),
        };
        let console = barbacane_passerelle::sauvegarde::lire_etat(&s)
            .ok()
            .flatten()
            .and_then(|e| e.console);
        let (racine, commande) = self.acces_checkmk(console.as_deref())?;
        let demandes: Vec<Demande> = validations::en_attente(&self.comptes, t)?
            .into_iter()
            .filter(|d| matches!(d.operation, Operation::ConfigurerCheckmk { .. }))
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
                    derniere_lecture: Some(self.lectures.derniere.load(Ordering::Relaxed))
                        .filter(|l| *l > 0),
                    services: &checkmk::services(&s, actif.as_ref(), &self.echeances(), t),
                    racine: &racine,
                    commande: &commande,
                    demandes: &demandes,
                    message: message.or(erreur.as_deref().map(|e| (false, e))),
                },
            ),
        ))
    }

    /// POST de la page ; `None` si la route n'en est pas.
    pub(crate) fn post_checkmk(
        &self,
        chemin: &str,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Option<Reponse>> {
        if !chemin.starts_with("/checkmk/") {
            return Ok(None);
        }
        let a = u.acteur();
        let champ = |k: &str| f.get(k).map_or("", |v| v.trim());
        let demande = |config: Option<ConfigCheckmk>| -> Result<String> {
            let op = Operation::ConfigurerCheckmk { config };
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
            ROUTE_REGLER => {
                checkmk::preparer(champ("adresse"), champ("demande")).and_then(|c| demande(Some(c)))
            }
            ROUTE_ARRETER => demande(None),
            _ => return Ok(Some(refus(404, "Action introuvable."))),
        };
        Ok(Some(match r {
            Ok(m) => self.page_checkmk(u, t, Some((true, &m)))?,
            Err(e) => {
                let route = chemin.trim_start_matches('/').replace('/', "-");
                self.auditer_web(&a, &crate::admin_comptes::action("refus", &[&route, "-"]))?;
                self.page_checkmk(u, t, Some((false, &format!("Refusé : {e:#}"))))?
            }
        }))
    }
}
