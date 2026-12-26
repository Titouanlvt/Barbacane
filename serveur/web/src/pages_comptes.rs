//! Pages « Comptes » (comptes de la Console, demandes de double validation) et « Mot de passe ».
//! Fonctions pures : données en entrée, HTML en sortie (`docs/suite/comptes-administrateurs.md`).

use crate::comptes::{BaseComptes, Compte, Droit, MOT_DE_PASSE_MIN, PHRASE_DE_PASSE_MIN, ROLES};
use crate::html::Html;
use crate::pages::{self, Contexte, Rubrique, avis, csrf, etat};
use crate::validations::{DUREE_S, Demande};

/// Secrets remis UNE fois après une création, une réinitialisation ou une émission.
pub struct Remise<'a> {
    pub identifiant: &'a str,
    pub mdp_provisoire: Option<&'a str>,
    /// Mot de passe du `.p12` (absent : certificat seul) et jeton du téléchargement unique.
    pub certificat: Option<(Option<&'a str>, &'a str)>,
}

pub struct VueComptes<'a> {
    pub base: &'a BaseComptes,
    pub demandes: &'a [Demande],
    pub demandes_quarantaine: usize,
    pub ca_presente: bool,
    /// Numéros des comptes dont le PIN de borne est à refaire.
    pub pins_a_refaire: &'a std::collections::BTreeSet<u64>,
    pub message: Option<(bool, &'a str)>,
    pub remise: Option<Remise<'a>>,
    /// Mots de passe provisoires à récupérer par ce compte : (jeton, identifiant).
    pub a_recuperer: &'a [(String, String)],
}

pub(crate) fn bouton(
    c: &mut Html,
    ctx: &Contexte,
    route: &'static str,
    champs: &[(&str, &str)],
    libelle: &str,
    danger: bool,
) {
    c.b("<form class=\"b-en-ligne\" method=\"post\" action=\"")
        .b(route)
        .b("\">");
    csrf(c, ctx.csrf);
    for (k, v) in champs {
        c.b("<input type=\"hidden\" name=\"")
            .t(k)
            .b("\" value=\"")
            .t(v)
            .b("\">");
    }
    c.b(if danger {
        "<button class=\"b-btn b-btn--petit b-btn--danger\" type=\"submit\">"
    } else {
        "<button class=\"b-btn b-btn--petit\" type=\"submit\">"
    })
    .t(libelle)
    .b("</button></form> ");
}

/// Demande de certificat du titulaire ; `requise` : seule façon de remplir ce formulaire.
fn champ_demande(c: &mut Html, id: &'static str, requise: bool) {
    c.b("<div class=\"b-champ\"><label for=\"")
        .b(id)
        .b(if requise {
            "\">Demande de certificat du titulaire (PEM, clé P-256)"
        } else {
            "\">Clé déjà sur une carte à puce ou une clé de sécurité : demande de certificat (PEM) ; vide sinon"
        })
        .b("</label><textarea class=\"b-saisie b-mono\" id=\"")
        .b(id)
        .b("\" name=\"demande_certificat\" rows=\"4\" maxlength=\"4096\" spellcheck=\"false\" placeholder=\"-----BEGIN CERTIFICATE REQUEST-----\"")
        .b(if requise { " required" } else { "" })
        .b("></textarea></div>");
}

fn remise(c: &mut Html, ctx: &Contexte, r: &Remise) {
    c.b("<div class=\"b-carte\"><h2>À remettre à ")
        .t(r.identifiant)
        .b(" — affiché une seule fois</h2>");
    avis(
        c,
        "b-avis--alerte",
        "Notez ces éléments maintenant : ils ne sont conservés nulle part (seul le hachage Argon2id du mot de passe l'est) et ne seront plus affichés. Remettez le certificat et ses deux mots de passe par des canaux séparés.",
    );
    if let Some(m) = r.mdp_provisoire {
        c.b(
            "<p>Mot de passe provisoire (à changer à la première connexion) : <b class=\"b-mono\">",
        )
        .t(m)
        .b("</b></p>");
    }
    if let Some((None, jeton)) = r.certificat {
        c.b("<p>Certificat de la clé du titulaire : ni clé ni mot de passe dedans. Le titulaire l'importe sur son support.</p>");
        bouton(
            c,
            ctx,
            "/comptes/p12",
            &[("jeton", jeton)],
            "Télécharger le certificat (.pem, une seule fois)",
            false,
        );
    }
    if let Some((Some(mdp), jeton)) = r.certificat {
        c.b("<p>Mot de passe du fichier .p12 : <b class=\"b-mono\">")
            .t(mdp)
            .b("</b></p>");
        bouton(
            c,
            ctx,
            "/comptes/p12",
            &[("jeton", jeton)],
            "Télécharger le certificat (.p12, une seule fois)",
            false,
        );
    }
    c.b("</div>");
}

fn ligne(c: &mut Html, ctx: &Contexte, k: &Compte, ca: bool, pin_a_refaire: bool) {
    c.b("<tr><td class=\"b-mono\">")
        .t(&k.identifiant)
        .b("</td><td>")
        .b(k.role.libelle())
        .b("</td><td class=\"b-etat-long\">");
    if !k.actif {
        etat(c, "hors", "Désactivé");
    } else if k.changer_mot_de_passe {
        etat(c, "cours", "Mot de passe à changer");
    } else {
        etat(c, "sain", "Actif");
    }
    if let Some(p) = &k.pin_borne {
        c.b("<br><span class=\"b-douce\">PIN de borne du ")
            .date(p.defini_le)
            .b(if k.administre_les_bornes() {
                "</span>"
            } else {
                " (inactif : rôle ou compte)</span>"
            });
    } else if pin_a_refaire {
        c.b("<br>");
        etat(c, "bloque", "PIN de borne à refaire par son titulaire");
    }
    c.b("</td><td class=\"b-coupe\">");
    match (&k.empreinte_certificat, &k.serie_certificat) {
        (None, _) => {
            etat(c, "alerte", "Aucun");
        }
        (Some(e), s) => {
            c.b("<span class=\"b-mono\" title=\"SHA-256\">")
                .t(&e[..16])
                .b("…</span>");
            if let Some(s) = s {
                c.b("<br><span class=\"b-douce\">série ").t(s).b("</span>");
            }
            if let Some(x) = k.certificat_expire_le {
                c.b("<br><span class=\"b-douce\">expire le ")
                    .date(x)
                    .b("</span>");
            }
        }
    }
    c.b("</td><td>");
    match k.dernier_acces {
        Some(d) => {
            c.date(d);
        }
        None => {
            c.b("Jamais");
        }
    }
    c.b("<br><span class=\"b-douce\">créé par ")
        .t(&k.cree_par)
        .b("</span></td><td>");
    if ctx.peut(Droit::Administrer) {
        c.b("<div class=\"b-actions b-actions--compte\">");
        let id = k.identifiant.as_str();
        if k.actif {
            bouton(
                c,
                ctx,
                "/comptes/desactiver",
                &[("identifiant", id)],
                "Désactiver",
                false,
            );
        } else {
            bouton(
                c,
                ctx,
                "/comptes/reactiver",
                &[("identifiant", id)],
                "Réactiver…",
                false,
            );
        }
        c.b("<form class=\"b-en-ligne b-en-ligne--choix\" method=\"post\" action=\"/comptes/role\">");
        csrf(c, ctx.csrf);
        c.b("<input type=\"hidden\" name=\"identifiant\" value=\"")
            .t(id)
            .b("\"><select class=\"b-saisie\" name=\"role\" aria-label=\"Rôle\">");
        for r in ROLES {
            c.b("<option value=\"").b(r.nom()).b("\"");
            if r == k.role {
                c.b(" selected");
            }
            c.b(">").b(r.libelle()).b("</option>");
        }
        c.b("</select> <button class=\"b-btn b-btn--petit\" type=\"submit\">Changer le rôle</button></form> ");
        if id != ctx.compte {
            if ctx.seul {
                bouton_confirme(
                    c,
                    ctx,
                    "/comptes/reinitialiser",
                    &[("identifiant", id)],
                    "Réinitialiser le mot de passe",
                );
            } else {
                bouton(
                    c,
                    ctx,
                    "/comptes/reinitialiser",
                    &[("identifiant", id)],
                    "Réinitialiser le mot de passe",
                    false,
                );
            }
        }
        if ca {
            bouton(
                c,
                ctx,
                "/comptes/emettre",
                &[("identifiant", id)],
                "Nouveau certificat…",
                false,
            );
        }
        if k.empreinte_certificat.is_some() {
            bouton(
                c,
                ctx,
                "/comptes/revoquer",
                &[("identifiant", id)],
                "Révoquer le certificat…",
                true,
            );
        }
        if k.pin_borne.is_some() {
            bouton(
                c,
                ctx,
                "/comptes/retirer-pin",
                &[("identifiant", id)],
                "Retirer le PIN de borne",
                true,
            );
        }
        bouton(
            c,
            ctx,
            "/comptes/supprimer",
            &[("identifiant", id)],
            "Supprimer…",
            true,
        );
        c.b("</div>");
    }
    c.b("</td></tr>");
}

/// Formulaire d'une action confirmée par le mot de passe de l'administrateur.
pub(crate) fn bouton_confirme(
    c: &mut Html,
    ctx: &Contexte,
    route: &'static str,
    champs: &[(&str, &str)],
    libelle: &str,
) {
    c.b("<form class=\"b-en-ligne b-en-ligne--choix\" method=\"post\" action=\"")
        .b(route)
        .b("\" autocomplete=\"off\">");
    csrf(c, ctx.csrf);
    for (k, v) in champs {
        c.b("<input type=\"hidden\" name=\"")
            .t(k)
            .b("\" value=\"")
            .t(v)
            .b("\">");
    }
    c.b("<input class=\"b-saisie\" name=\"mot_de_passe\" type=\"password\" required maxlength=\"256\" aria-label=\"Votre mot de passe\" placeholder=\"Votre mot de passe\"> <button class=\"b-btn b-btn--petit\" type=\"submit\">")
        .t(libelle)
        .b("</button></form> ");
}

/// Validation d'une demande : par un second administrateur, ou par son auteur avec son mot de
/// passe quand la double validation est désactivée.
pub(crate) fn bouton_valider(
    c: &mut Html,
    ctx: &Contexte,
    route: &'static str,
    champs: &[(&str, &str)],
    par: &str,
) {
    if par != ctx.compte {
        bouton(
            c,
            ctx,
            route,
            champs,
            "Valider (second administrateur)",
            false,
        );
    } else if ctx.seul {
        bouton_confirme(c, ctx, route, champs, "Confirmer");
    } else {
        c.b("<span class=\"b-douce\">Votre demande : un autre administrateur doit la valider.</span>");
    }
}

pub(crate) fn titre_demandes(c: &mut Html, ctx: &Contexte) {
    c.b(if ctx.seul {
        "<h2>Demandes à confirmer</h2>"
    } else {
        "<h2>Demandes en attente d'un second administrateur</h2>"
    });
}

/// Demandes en attente et leur décision ; `retour` : page affichée ensuite (vide : Comptes).
pub(crate) fn demandes(c: &mut Html, ctx: &Contexte, v: &[Demande], retour: &str) {
    titre_demandes(c, ctx);
    c.b("<div class=\"b-tableau-cadre\"><table class=\"b-tableau b-tableau--pile\"><thead><tr><th>Action</th><th>Demandée par</th><th>Le</th><th>Expire</th><th>Décision</th></tr></thead><tbody>");
    if v.is_empty() {
        c.b("<tr><td class=\"b-vide\" colspan=\"5\">Aucune.</td></tr>");
    }
    for d in v {
        c.b("<tr><td>")
            .t(&d.operation.libelle())
            .b("</td><td class=\"b-mono b-net\" data-titre=\"Demandée par\">")
            .t(&d.par)
            .b("</td><td data-titre=\"Le\">")
            .date(d.le)
            .b("</td><td data-titre=\"Expire\">")
            .date(d.le + DUREE_S)
            .b("</td><td>");
        if ctx.peut(Droit::Administrer) {
            let champs = [("demande", d.id.as_str()), ("retour", retour)];
            c.b("<div class=\"b-actions\">");
            bouton_valider(c, ctx, "/validations/valider", &champs, &d.par);
            bouton(c, ctx, "/validations/annuler", &champs, "Annuler", false);
            c.b("</div>");
        }
        c.b("</td></tr>");
    }
    c.b("</tbody></table></div>");
}

pub fn comptes(ctx: &Contexte, v: &VueComptes) -> String {
    let mut c = Html::new();
    if let Some((ok, m)) = v.message {
        avis(
            &mut c,
            if ok { "b-avis--sain" } else { "b-avis--bloque" },
            m,
        );
    }
    if let Some(r) = &v.remise {
        remise(&mut c, ctx, r);
    }
    if !v.a_recuperer.is_empty() {
        c.b("<div class=\"b-carte\"><h2>Remises en attente</h2><p>Mot de passe provisoire d'un compte dont vous avez demandé la création (son certificat a été remis au validateur) :</p>");
        for (jeton, id) in v.a_recuperer {
            bouton(
                &mut c,
                ctx,
                "/comptes/remise",
                &[("jeton", jeton)],
                &format!("Afficher le mot de passe provisoire de {id} (une fois)"),
                false,
            );
        }
        c.b("</div>");
    }
    demandes(&mut c, ctx, v.demandes, "");
    if v.demandes_quarantaine > 0 {
        c.b("<p>")
            .t(&crate::pages::nombre(
                v.demandes_quarantaine,
                "demande de la quarantaine attend aussi",
                "demandes de la quarantaine attendent aussi",
            ))
            .b(" : <a href=\"/quarantaine\">page Quarantaine</a>.</p>");
    }
    c.b("<h2>Comptes</h2><div class=\"b-tableau-cadre\"><table class=\"b-tableau\"><thead><tr><th>Compte</th><th>Rôle</th><th>État</th><th>Certificat</th><th>Dernier accès</th><th>Actions</th></tr></thead><tbody>");
    for k in &v.base.comptes {
        ligne(
            &mut c,
            ctx,
            k,
            v.ca_presente,
            v.pins_a_refaire.contains(&k.numero),
        );
    }
    c.b("</tbody></table></div>");
    if ctx.peut(Droit::Administrer) {
        c.b("<div class=\"b-carte\"><h2>Créer un compte</h2><form class=\"b-formulaire\" method=\"post\" action=\"/comptes/creer\" autocomplete=\"off\">");
        csrf(&mut c, ctx.csrf);
        c.b("<div class=\"b-champ\"><label for=\"identifiant\">Identifiant</label><input class=\"b-saisie b-mono\" id=\"identifiant\" name=\"identifiant\" required maxlength=\"32\" pattern=\"[a-z0-9._\\-]{1,32}\" placeholder=\"admin-02\" autocapitalize=\"none\" spellcheck=\"false\"></div><div class=\"b-champ\"><label for=\"role\">Rôle</label><select class=\"b-saisie\" id=\"role\" name=\"role\">");
        for r in ROLES {
            c.b("<option value=\"")
                .b(r.nom())
                .b("\">")
                .b(r.libelle())
                .b("</option>");
        }
        c.b("</select></div>");
        champ_demande(&mut c, "demande-creation", false);
        c.b("<div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Demander la création</button></div></form>");
        if !v.ca_presente {
            avis(
                &mut c,
                "b-avis--alerte",
                "La clé de la CA des administrateurs n'est pas sur ce serveur : la Console ne peut pas émettre de certificat (création et nouveau certificat refusés).",
            );
        }
        c.b("</div>");
        if v.ca_presente {
            c.b("<div class=\"b-carte\"><h2>Certificat sur carte à puce ou clé de sécurité</h2><p>La clé naît sur le support de son titulaire et n'en sort pas. Il vous donne sa demande de certificat ; le serveur lui rend un certificat, sans fichier .p12. L'ancien certificat du compte est révoqué.</p><form class=\"b-formulaire\" method=\"post\" action=\"/comptes/emettre\" autocomplete=\"off\">");
            csrf(&mut c, ctx.csrf);
            c.b("<div class=\"b-champ\"><label for=\"compte-support\">Compte</label><select class=\"b-saisie\" id=\"compte-support\" name=\"identifiant\">");
            for k in &v.base.comptes {
                c.b("<option>").t(&k.identifiant).b("</option>");
            }
            c.b("</select></div>");
            champ_demande(&mut c, "demande-support", true);
            c.b("<p class=\"b-aide\">La Console vérifie que le titulaire détient la clé. Elle ne peut pas vérifier que la clé est vraiment sur un support matériel : c'est à l'organisme de s'en assurer.</p><div class=\"b-formulaire__actions\"><button class=\"b-btn\" type=\"submit\">Demander le certificat</button></div></form></div>");
        }
    }
    c.b("<p class=\"b-aide\">Double validation : création, suppression, réactivation, passage au rôle administrateur, émission et révocation de certificat, révocation de toutes les bornes d'un site, activation et export de la quarantaine. Une demande expire après 1 h et ne peut pas être validée par son auteur, sauf en mode administrateur seul (page Serveur), où il la confirme avec son mot de passe. Autre exception : tant qu'il n'existe qu'UN administrateur utilisable, il crée seul le second administrateur (inscrit au journal). Désactivation et rétrogradation d'un compte, réinitialisation d'un mot de passe, désactivation de la quarantaine : un seul administrateur (sens sûr, journalisé), jamais contre le dernier administrateur.</p>");
    pages::coque(
        ctx,
        Rubrique::Comptes,
        "Comptes",
        "Comptes de la Console",
        Html::new(),
        c,
    )
}

/// Changement de mot de passe (page seule, sans navigation : aussi pendant le changement forcé).
pub fn mot_de_passe(ctx: &Contexte, force: bool, message: Option<(bool, &str)>) -> String {
    let mut h = Html::new();
    pages::tete(&mut h, "Mot de passe");
    h.b("<body class=\"b-page\"><main class=\"b-seul\"><div class=\"b-carte\"><div class=\"b-seul__marque\">")
        .b(pages::SYMBOLE)
        .b(" Barbacane</div><h1 class=\"b-carte__titre\">Changer le mot de passe</h1><p class=\"b-douce\">Compte <b>")
        .t(ctx.compte)
        .b("</b>.</p>");
    if force {
        avis(
            &mut h,
            "b-avis--alerte",
            "Mot de passe provisoire : choisissez votre mot de passe avant d'utiliser la Console.",
        );
    }
    if let Some((ok, m)) = message {
        avis(
            &mut h,
            if ok { "b-avis--sain" } else { "b-avis--bloque" },
            m,
        );
    }
    h.b("<form class=\"b-formulaire\" method=\"post\" action=\"/mot-de-passe\" autocomplete=\"off\">");
    csrf(&mut h, ctx.csrf);
    h.b("<div class=\"b-champ\"><label for=\"actuel\">Mot de passe actuel</label><input class=\"b-saisie\" id=\"actuel\" name=\"actuel\" type=\"password\" required maxlength=\"256\"></div><div class=\"b-champ\"><label for=\"nouveau\">Nouveau mot de passe</label><input class=\"b-saisie\" id=\"nouveau\" name=\"nouveau\" type=\"password\" required maxlength=\"256\"></div><div class=\"b-champ\"><label for=\"confirmation\">Confirmation</label><input class=\"b-saisie\" id=\"confirmation\" name=\"confirmation\" type=\"password\" required maxlength=\"256\"></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Changer</button></div></form><p class=\"b-aide\">")
        .n(MOT_DE_PASSE_MIN)
        .b(" caractères au moins, 3 types parmi minuscules, majuscules, chiffres et autres (ou une phrase de passe de ")
        .n(PHRASE_DE_PASSE_MIN)
        .b(" caractères), sans votre identifiant.</p>");
    if !force {
        h.b("<p><a href=\"/tableau\">Retour au tableau de bord</a></p>");
    }
    h.b("<form class=\"b-en-ligne\" method=\"post\" action=\"/deconnexion\">");
    csrf(&mut h, ctx.csrf);
    h.b("<button class=\"b-btn b-btn--discret\" type=\"submit\">Se déconnecter</button></form></div></main></body></html>");
    h.fin()
}

/// Page « PIN de borne » (v2.6.0) : le PIN personnel qui ouvre le mode administrateur des bornes
/// en ligne. `defini_le` : date du PIN en place ; `autorise` : le compte administre les bornes.
pub fn pin_borne(
    ctx: &Contexte,
    defini_le: Option<u64>,
    autorise: bool,
    a_refaire: bool,
    message: Option<(bool, &str)>,
) -> String {
    let mut h = Html::new();
    pages::tete(&mut h, "PIN de borne");
    h.b("<body class=\"b-page\"><main class=\"b-seul\"><div class=\"b-carte\"><div class=\"b-seul__marque\">")
        .b(pages::SYMBOLE)
        .b(" Barbacane</div><h1 class=\"b-carte__titre\">PIN de borne</h1><p class=\"b-douce\">Compte <b>")
        .t(ctx.compte)
        .b("</b>. Ce PIN personnel de 6 chiffres ouvre le mode administrateur des bornes en ligne, à votre nom : chaque action faite sur une borne est inscrite au journal d'audit avec votre identifiant. Il n'est jamais affiché ni conservé : seule son empreinte (Argon2id poivré) est envoyée aux bornes.</p>");
    if let Some((ok, m)) = message {
        avis(
            &mut h,
            if ok { "b-avis--sain" } else { "b-avis--bloque" },
            m,
        );
    }
    match defini_le {
        Some(d) => {
            h.b("<p>PIN en place, défini le ").date(d).b(".</p>");
        }
        None if a_refaire => avis(
            &mut h,
            "b-avis--bloque",
            "PIN à refaire : le serveur a été réinstallé puis restauré, les bornes n'acceptent plus l'ancien. Choisissez-en un ci-dessous.",
        ),
        None => {
            h.b("<p>Aucun PIN de borne défini.</p>");
        }
    }
    if autorise {
        h.b("<form class=\"b-formulaire\" method=\"post\" action=\"/pin-borne\" autocomplete=\"off\">");
        csrf(&mut h, ctx.csrf);
        h.b("<div class=\"b-champ\"><label for=\"actuel\">Mot de passe de la Console</label><input class=\"b-saisie\" id=\"actuel\" name=\"actuel\" type=\"password\" required maxlength=\"256\"></div><div class=\"b-champ\"><label for=\"nouveau\">Nouveau PIN (6 chiffres)</label><input class=\"b-saisie\" id=\"nouveau\" name=\"nouveau\" type=\"password\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" required maxlength=\"6\"></div><div class=\"b-champ\"><label for=\"confirmation\">Confirmation</label><input class=\"b-saisie\" id=\"confirmation\" name=\"confirmation\" type=\"password\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" required maxlength=\"6\"></div><div class=\"b-formulaire__actions\"><button class=\"b-btn b-btn--principal\" type=\"submit\">Enregistrer le PIN</button></div></form><p class=\"b-aide\">Ni suite (123456, 987654) ni chiffre répété. Les bornes reçoivent le changement au plus tard une minute après leur prochain battement ; une borne déconnectée plus de 7 jours n'accepte plus aucun PIN.</p>");
        if defini_le.is_some() {
            h.b("<form class=\"b-en-ligne\" method=\"post\" action=\"/pin-borne/retirer\">");
            csrf(&mut h, ctx.csrf);
            h.b("<button class=\"b-btn b-btn--danger\" type=\"submit\">Retirer mon PIN de borne</button></form>");
        }
    } else {
        avis(
            &mut h,
            "b-avis--alerte",
            "Seuls les comptes administrateur et opérateur actifs, avec un certificat, administrent les bornes.",
        );
    }
    h.b("<p><a href=\"/tableau\">Retour au tableau de bord</a></p></div></main></body></html>");
    h.fin()
}
