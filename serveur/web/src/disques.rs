//! Page « Disques des bornes » (v2.5.0, administrateurs seulement ;
//! `docs/suite/chiffrement-bornes.md`).
//!
//! État du disque de chaque borne en ligne (chiffré LUKS2 et déverrouillé par son TPM, NON
//! chiffré : borne installée avant la 2.5.0 à réinstaller, ou inconnu : aucun dépôt) et clé de
//! secours déposée (toujours chiffrée pour la clé d'échange du TPM du serveur).
//!
//! Remise d'une clé de secours : **double validation** (mécanisme 2.2,
//! [`crate::validations::Operation::RemettreCleSecours`]) : un administrateur la demande, un
//! SECOND administrateur valide ; le service des clés (socket « console ») la déchiffre alors et
//! elle est remise au seul DEMANDEUR, en téléchargement unique valable une heure, jamais écrite
//! sur le disque du serveur. Consultation, demande, validation, refus et téléchargement sont
//! inscrits au journal d'audit (jamais la clé).

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use barbacane_passerelle::outils::date_utc;
use barbacane_passerelle::registre::{StatutBorne, Stockage};
use barbacane_passerelle::secours::{FicheSecours, Secours};

use crate::admin_comptes::{Contenu, action};
use crate::comptes::Droit;
use crate::html::Html;
use crate::http::Reponse;
use crate::pages::{self, Contexte, Rubrique};
use crate::validations::{self, Operation};
use crate::{Utilisateur, Web, refus};

pub const ROUTE: &str = "/disques";
pub const ROUTE_DEMANDER: &str = "/disques/demander";
pub const ROUTE_TELECHARGER: &str = "/disques/telecharger";
/// Validité de la remise d'une clé de secours au demandeur.
pub const REMISE_S: u64 = 3600;

/// Ligne affichée pour une borne.
pub struct LigneDisque {
    pub uuid: String,
    pub nom: String,
    pub site: String,
    pub active: bool,
    pub fiche: Option<FicheSecours>,
}

fn etat_disque(c: &mut Html, l: &LigneDisque) {
    match &l.fiche {
        None => {
            pages::etat(c, "hors", "Inconnu");
            c.b(" <span class=\"b-douce\">aucun dépôt (borne antérieure à la 2.5.0 ou jamais connectée)</span>");
        }
        Some(f) if !f.depot.disque_chiffre => {
            pages::etat(c, "alerte", "NON chiffré");
            c.b(" <span class=\"b-douce\">installée avant la 2.5.0 : réinstaller depuis l'ISO 2.5.0 (enrôlement conservé)</span>");
        }
        Some(_) => pages::etat(c, "sain", "Chiffré (LUKS2, TPM)"),
    }
}

pub fn page(
    ctx: &Contexte,
    lignes: &[LigneDisque],
    remises: &[(String, String)],
    demandes: &[validations::Demande],
    message: Option<(bool, &str)>,
) -> String {
    let mut c = Html::new();
    if let Some((ok, m)) = message {
        pages::avis(
            &mut c,
            if ok { "b-avis--sain" } else { "b-avis--bloque" },
            m,
        );
    }
    pages::avis(
        &mut c,
        "b-avis--alerte",
        "La clé de secours ouvre tout le disque d'une borne. Elle n'est remise qu'après la validation d'un SECOND administrateur, au seul demandeur, une seule fois : à saisir au démarrage de la borne puis à détruire.",
    );
    if !remises.is_empty() {
        c.b("<h2>Clés de secours à télécharger (une fois, 1 h)</h2><ul>");
        for (jeton, nom) in remises {
            c.b("<li>Borne <b>").t(nom).b("</b> ");
            c.b("<form class=\"b-en-ligne\" method=\"post\" action=\"")
                .t(ROUTE_TELECHARGER)
                .b("\">");
            pages::csrf(&mut c, ctx.csrf);
            c.b("<input type=\"hidden\" name=\"jeton\" value=\"")
                .t(jeton)
                .b("\"><button class=\"b-btn\" type=\"submit\">Télécharger la clé de secours</button></form></li>");
        }
        c.b("</ul>");
    }
    c.b("<h2>Demandes en attente d'un second administrateur</h2><div class=\"b-tableau-cadre\"><table class=\"b-tableau\"><thead><tr><th>Demande</th><th>Par</th><th>Le</th><th>Action</th></tr></thead><tbody>");
    if demandes.is_empty() {
        c.b("<tr><td class=\"b-vide\" colspan=\"4\">Aucune.</td></tr>");
    }
    for d in demandes {
        c.b("<tr><td>")
            .t(&d.operation.libelle())
            .b("</td><td>")
            .t(&d.par)
            .b("</td><td>")
            .t(&date_utc(d.le))
            .b("</td><td><form class=\"b-en-ligne\" method=\"post\" action=\"/validations/valider\">");
        pages::csrf(&mut c, ctx.csrf);
        c.b("<input type=\"hidden\" name=\"demande\" value=\"")
            .t(&d.id)
            .b("\"><button class=\"b-btn\" type=\"submit\">Valider (second administrateur)</button></form></td></tr>");
    }
    c.b("</tbody></table></div>");
    c.b("<h2>Bornes</h2><div class=\"b-tableau-cadre\"><table class=\"b-tableau\"><thead><tr><th>Borne</th><th>Site</th><th>Disque</th><th>Clé de secours</th><th>Action</th></tr></thead><tbody>");
    if lignes.is_empty() {
        c.b("<tr><td class=\"b-vide\" colspan=\"5\">Aucune borne enrôlée.</td></tr>");
    }
    for l in lignes {
        c.b("<tr><td><b>").t(&l.nom).b("</b>");
        if !l.active {
            c.b(" <span class=\"b-douce\">(révoquée)</span>");
        }
        c.b("<br><span class=\"b-mono b-douce\">")
            .t(&l.uuid)
            .b("</span></td><td>")
            .t(&l.site)
            .b("</td><td>");
        etat_disque(&mut c, l);
        c.b("</td><td>");
        let chiffree = l
            .fiche
            .as_ref()
            .filter(|f| f.depot.disque_chiffre)
            .and_then(|f| Some((f, f.depot.luks_uuid.as_deref()?)));
        match chiffree {
            Some((f, luks)) => {
                c.b("déposée le ")
                    .t(&date_utc(f.recu_le))
                    .b("<br><span class=\"b-mono b-douce\">LUKS ")
                    .t(luks)
                    .b("</span>");
            }
            None => {
                c.b("—");
            }
        }
        c.b("</td><td>");
        if chiffree.is_some() {
            c.b("<form class=\"b-en-ligne\" method=\"post\" action=\"")
                .t(ROUTE_DEMANDER)
                .b("\">");
            pages::csrf(&mut c, ctx.csrf);
            c.b("<input type=\"hidden\" name=\"borne\" value=\"")
                .t(&l.uuid)
                .b("\"><button class=\"b-btn\" type=\"submit\">Demander la clé de secours</button></form>");
        }
        c.b("</td></tr>");
    }
    c.b("</tbody></table></div>");
    pages::coque(
        ctx,
        Rubrique::Disques,
        "Disques des bornes",
        "Disques des bornes",
        Html::new(),
        c,
    )
}

impl Web {
    fn stockage_registre(&self) -> Result<Stockage> {
        Stockage::ouvrir_config(&self.passerelle)
    }

    fn lignes_disques(&self) -> Result<Vec<LigneDisque>> {
        let s = self.stockage_registre()?;
        let sec = Secours::ouvrir(&s)?;
        let mut v: Vec<LigneDisque> = s
            .lire()?
            .bornes
            .into_iter()
            .map(|b| -> Result<LigneDisque> {
                Ok(LigneDisque {
                    fiche: sec.fiche(&b.uuid)?,
                    active: b.statut == StatutBorne::Active,
                    uuid: b.uuid,
                    nom: b.nom,
                    site: b.site,
                })
            })
            .collect::<Result<_>>()?;
        v.sort_by(|a, b| (&a.site, &a.nom).cmp(&(&b.site, &b.nom)));
        Ok(v)
    }

    /// Remises de clés de secours en attente pour `u` : (jeton, nom de la borne).
    fn remises_secours(&self, u: &Utilisateur, t: u64) -> Vec<(String, String)> {
        let m = self.remises.lock().unwrap_or_else(|e| e.into_inner());
        let noms: BTreeMap<String, String> = self
            .lignes_disques()
            .unwrap_or_default()
            .into_iter()
            .map(|l| (l.uuid, l.nom))
            .collect();
        m.iter()
            .filter(|(_, x)| {
                x.expire_le > t
                    && x.pour == u.acteur()
                    && matches!(x.contenu, Contenu::CleSecours(_))
            })
            .map(|(j, x)| {
                (
                    j.clone(),
                    noms.get(&x.identifiant)
                        .cloned()
                        .unwrap_or_else(|| x.identifiant.clone()),
                )
            })
            .collect()
    }

    /// Déchiffre la clé de secours d'une borne (exécution d'une demande validée) : fichier
    /// texte à remettre au demandeur. Socket « console » du service des clés seulement.
    pub(crate) fn ouvrir_cle_secours(
        &self,
        borne: &str,
        nom: &str,
        demandeur: &str,
        validateur: &str,
        t: u64,
    ) -> Result<zeroize::Zeroizing<String>> {
        let s = self.stockage_registre()?;
        let f = Secours::ouvrir(&s)?
            .fiche(borne)?
            .context("aucune clé de secours déposée pour cette borne")?;
        let (Some(luks), Some(cle)) = (f.depot.luks_uuid.as_deref(), f.depot.cle.as_ref()) else {
            bail!("disque de la borne non chiffré : aucune clé de secours");
        };
        let client = self
            .config
            .client_cles()
            .context("service des clés absent : ouverture impossible")?;
        let clair = client.ouvrir_secours(luks, cle)?;
        let site = s
            .lire()?
            .bornes
            .into_iter()
            .find(|b| b.uuid == borne)
            .map(|b| b.site)
            .unwrap_or_default();
        Ok(zeroize::Zeroizing::new(format!(
            "Barbacane — CLÉ DE SECOURS du disque de la borne {nom} (site {site})\n\
             Borne : {borne}\n\
             Disque (LUKS2) : {luks}\n\
             Clé créée le {} (heure de la borne) ; déposée le {}\n\
             Remise à web:{demandeur} le {}, après validation par {validateur} (double validation).\n\
             \n\
             {}\n\
             \n\
             À saisir au démarrage de la borne quand son TPM ne déverrouille plus le disque\n\
             (« Please enter passphrase / recovery key »), puis re-sceller le disque au TPM\n\
             (mode administrateur de la borne) : une nouvelle clé de secours est alors créée et\n\
             déposée, celle-ci devient inutilisable. DÉTRUIRE CE FICHIER après usage.\n",
            date_utc(f.depot.cree_le),
            date_utc(f.recu_le),
            date_utc(t),
            clair.as_str(),
        )))
    }

    pub(crate) fn page_disques(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
    ) -> Result<Reponse> {
        if !u.role.peut(Droit::Administrer) {
            return Ok(refus(403, "Page réservée aux administrateurs."));
        }
        self.auditer_web(&u.acteur(), "consultation-disques")?;
        let lignes = self.lignes_disques()?;
        let demandes: Vec<_> = validations::en_attente(&self.comptes, t)?
            .into_iter()
            .filter(|d| matches!(d.operation, Operation::RemettreCleSecours { .. }))
            .collect();
        let statut = if message.is_some_and(|(ok, _)| !ok) {
            400
        } else {
            200
        };
        Ok(Reponse::html(
            statut,
            page(
                &u.contexte(t),
                &lignes,
                &self.remises_secours(u, t),
                &demandes,
                message,
            ),
        ))
    }

    /// POST de la rubrique ; `None` si la route n'en est pas.
    pub(crate) fn post_disques(
        &self,
        chemin: &str,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Option<Reponse>> {
        if !chemin.starts_with("/disques/") {
            return Ok(None);
        }
        if !u.role.peut(Droit::Administrer) {
            return Ok(Some(refus(403, "Rôle non autorisé.")));
        }
        let champ = |k: &str| f.get(k).map(String::as_str).unwrap_or("").trim();
        let a = u.acteur();
        match chemin {
            ROUTE_DEMANDER => {
                let borne = champ("borne");
                let r = (|| -> Result<String> {
                    let l = self
                        .lignes_disques()?
                        .into_iter()
                        .find(|l| l.uuid == borne)
                        .context("borne inconnue")?;
                    if !l.fiche.as_ref().is_some_and(|f| f.depot.disque_chiffre) {
                        bail!("aucune clé de secours déposée pour cette borne");
                    }
                    let op = Operation::RemettreCleSecours {
                        borne: l.uuid.clone(),
                        nom: l.nom.clone(),
                    };
                    let (nom, cible) = (op.nom(), op.cible());
                    validations::demander(&self.comptes, op, &u.compte, t, |d| {
                        self.auditer_web(&a, &action("demande", &[nom, &cible, d]))
                    })?;
                    Ok(format!(
                        "Demande enregistrée pour la borne {} : un SECOND administrateur doit la valider (1 h) ; la clé vous sera alors remise ici.",
                        l.nom
                    ))
                })();
                Ok(Some(match r {
                    Ok(m) => self.page_disques(u, t, Some((true, &m)))?,
                    Err(e) => {
                        let cible = if barbacane_protocole::passage::uuid_valide(borne) {
                            borne
                        } else {
                            "-"
                        };
                        self.auditer_web(&a, &action("refus", &["disques-demander", cible]))?;
                        self.page_disques(u, t, Some((false, &format!("Refusé : {e:#}"))))?
                    }
                }))
            }
            ROUTE_TELECHARGER => {
                let Some(r) = self.retirer_remise_de(
                    champ("jeton"),
                    u,
                    |c| matches!(c, Contenu::CleSecours(_)),
                    t,
                ) else {
                    self.auditer_web(&a, "cle-secours-refusee")?;
                    return Ok(Some(refus(
                        404,
                        "Aucune clé de secours à vous remettre : demande non validée par un second administrateur, déjà téléchargée, expirée (1 h) ou remise à un autre administrateur.",
                    )));
                };
                let Contenu::CleSecours(texte) = r.contenu else {
                    return Ok(Some(refus(404, "Remise introuvable.")));
                };
                self.auditer_web(&a, &action("cle-secours-telechargee", &[&r.identifiant]))?;
                let mut rep = Reponse::texte(200, "");
                rep.type_contenu = "text/plain; charset=utf-8";
                rep.corps = texte.as_bytes().to_vec();
                rep.entetes.push((
                    "Content-Disposition",
                    format!("attachment; filename=\"cle-secours-{}.txt\"", r.identifiant),
                ));
                Ok(Some(rep))
            }
            _ => Ok(Some(refus(404, "Page introuvable."))),
        }
    }
}
