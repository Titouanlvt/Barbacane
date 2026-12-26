//! Préréglages (Standard, NIS 2 et ISO 27001, Diffusion Restreinte) et comparaison de la
//! configuration réelle avec les textes (v2.10.0, `docs/suite/preregles.md`).
//!
//! Un préréglage ne change que ce qui ne peut pas bloquer une borne en service : durée des
//! journaux et sauvegardes. Le reste est montré comme écart, avec l'endroit où le régler.
//! Références : études E1 et E2. Rien ici ne vaut conformité, certification ni homologation.

use anyhow::Result;
use barbacane_audit::conservation::Profil;
use barbacane_protocole::utilisateurs::{EntreeNonEnrolees, ModeUtilisateurs};
use serde::Serialize;

use crate::conservation;
use crate::registre::{Alerte, StatutBorne, Stockage};
use crate::sauvegarde::{self, EtatServeur, GARDER_DEFAUT, Plan, Reglage};
use crate::syslog;
use crate::utilisateurs::Utilisateurs;

/// Durée posée par les préréglages « nis2 » et « dr ».
const JOURS: u32 = 365;

/// Présent dans `administrateurs/` : double validation désactivée (mode administrateur seul).
pub const FICHIER_SEUL: &str = "administrateur-seul";

/// À joindre à toute comparaison.
pub const AVERTISSEMENT: &str = "Réglages alignés sur les textes cités, d'après les études E1 et E2. Barbacane n'est ni certifié, ni qualifié, ni agréé : c'est l'organisme qui est contrôlé, certifié ou homologué.";

fn plan_defaut() -> Plan {
    Plan {
        frequence: "quotidien".into(),
        heure: "02:30".into(),
        garder: GARDER_DEFAUT,
    }
}

/// Ce que le préréglage changerait, en clair (vide : rien).
pub fn apercu(s: &Stockage, profil: Profil) -> Result<Vec<String>> {
    let mut v = Vec::new();
    let actuel = Profil::lire(s.dossier())?;
    if actuel != profil {
        v.push(format!(
            "Profil du serveur : {} au lieu de {}",
            profil.libelle(),
            actuel.libelle()
        ));
    }
    if profil != Profil::Standard
        && let Some(r) = conservation::lire(s)?
        && r.jours < JOURS
    {
        v.push(format!(
            "Journaux gardés {JOURS} jours au lieu de {}",
            r.jours
        ));
    }
    if !matches!(sauvegarde::lire(s)?, Reglage::Actif(_)) {
        let p = plan_defaut();
        v.push(format!(
            "Sauvegarde chaque jour à {}, {} gardées par support",
            p.heure, p.garder
        ));
    }
    Ok(v)
}

/// Applique le préréglage ; renvoie ce qui a changé. Rejouable sans effet.
pub fn appliquer(
    s: &Stockage,
    profil: Profil,
    acteur: &str,
    par: &str,
    t: u64,
) -> Result<Vec<String>> {
    let faits = apercu(s, profil)?;
    if profil != Profil::Standard {
        let r = conservation::lire_ou_initialiser(s, t, par)?;
        if r.jours < JOURS {
            conservation::changer(s, JOURS, t, acteur, par)?;
        }
    }
    conservation::definir_profil(s, profil, t, acteur)?;
    if !matches!(sauvegarde::lire(s)?, Reglage::Actif(_)) {
        sauvegarde::regler(s, Some(&plan_defaut()), acteur)?;
    }
    Ok(faits)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Constat {
    Respecte,
    Ecart,
    /// Ne relève pas du logiciel.
    Organisme,
}

#[derive(Debug, Clone, Serialize)]
pub struct Controle {
    pub point: String,
    /// Texte et article, tels que cités dans les études E1 et E2.
    pub reference: &'static str,
    pub constat: Constat,
    pub detail: String,
    /// Page de la Console où agir.
    pub lien: Option<&'static str>,
}

/// Ce que le registre ne sait pas lui-même.
pub struct Faits<'a> {
    pub etat: Option<&'a EtatServeur>,
    /// Administrateurs pouvant se connecter.
    pub administrateurs: usize,
    /// Double validation désactivée.
    pub seul: bool,
}

struct Liste {
    profil: Profil,
    v: Vec<Controle>,
}

impl Liste {
    /// `refs` : référence pour NIS 2 et ISO, puis pour le DR ; vide : non demandé par ce texte.
    fn ajouter(
        &mut self,
        point: &str,
        refs: [&'static str; 2],
        ok: bool,
        detail: impl Into<String>,
        lien: Option<&'static str>,
    ) {
        let reference = match self.profil {
            Profil::Standard => "recommandé",
            Profil::Nis2 => refs[0],
            Profil::Dr => refs[1],
        };
        if reference.is_empty() {
            return;
        }
        self.v.push(Controle {
            point: point.into(),
            reference,
            constat: if ok {
                Constat::Respecte
            } else {
                Constat::Ecart
            },
            detail: detail.into(),
            lien: lien.filter(|_| !ok),
        });
    }

    fn organisme(&mut self, point: &str, reference: &'static str, detail: &str) {
        self.v.push(Controle {
            point: point.into(),
            reference,
            constat: Constat::Organisme,
            detail: detail.into(),
            lien: None,
        });
    }
}

/// Compare la configuration réelle au texte du profil.
pub fn controles(s: &Stockage, profil: Profil, f: &Faits, t: u64) -> Result<Vec<Controle>> {
    let mut l = Liste {
        profil,
        v: Vec::new(),
    };
    let reg = s.lire()?;
    let base = Utilisateurs::ouvrir(s)?.lire()?;
    let vide = EtatServeur::default();
    let etat = f.etat.unwrap_or(&vide);

    // ── Accès
    l.ajouter(
        "Double validation des actions sensibles",
        ["ISO 27001 5.3", "ANSSI, administration sécurisée"],
        !f.seul && f.administrateurs >= 2,
        if f.seul {
            "désactivée : mode administrateur seul".to_owned()
        } else {
            format!("active, {} administrateur(s)", f.administrateurs)
        },
        Some("/comptes"),
    );
    l.ajouter(
        "Comptes nominatifs, certificat et mot de passe",
        ["ReCyF 10.A et 11.A ; ISO 27001 5.16 et 8.5", "II 901"],
        true,
        "imposés par la Console",
        None,
    );

    // ── Journaux
    let jours = conservation::lire(s)?.map_or(JOURS, |r| r.jours);
    l.ajouter(
        "Durée de conservation des journaux",
        [
            "ReCyF 20.5 ; ISO 27001 8.15",
            "II 901, EXP-CONS-JOUR : douze mois",
        ],
        jours >= if profil == Profil::Dr { 365 } else { 180 },
        format!("{jours} jours"),
        Some("/journal"),
    );
    let export = syslog::lire_actif(s)?.and_then(|a| a.config);
    l.ajouter(
        "Copie des journaux sur un collecteur",
        [
            "ReCyF 20.4 ; ISO 27001 8.15 et 8.16",
            "ANSSI, journalisation",
        ],
        export.as_ref().is_some_and(|c| !c.mode.clair()),
        match &export {
            None => "export Syslog désactivé",
            Some(c) if c.mode.clair() => "export en clair : choisir TLS",
            Some(_) => "export chiffré",
        },
        Some("/journal"),
    );
    l.ajouter(
        "Heure de référence",
        ["ISO 27001 8.17", "ANSSI, journalisation"],
        etat.source_heure.is_some(),
        etat.source_heure.as_ref().map_or_else(
            || "horloge du serveur, réglée à la main".to_owned(),
            |h| format!("serveur {h}"),
        ),
        None,
    );

    let integrite = etat.integrite.as_ref();
    let alerte = sauvegarde::alerte_integrite(integrite, t);
    l.ajouter(
        "Fichiers du serveur contrôlés chaque jour",
        ["ReCyF 18 ; ISO 27001 8.9", "ANSSI, GNU/Linux"],
        integrite.is_some() && alerte.is_none(),
        alerte.unwrap_or_else(|| match integrite {
            Some(i) => format!("intacts le {}", crate::outils::date_utc(i.le)),
            None => "aucun contrôle encore transmis".into(),
        }),
        Some("/serveur"),
    );

    // ── Continuité
    let alertes = sauvegarde::alertes(&sauvegarde::lire(s)?, f.etat, t);
    l.ajouter(
        "Sauvegardes planifiées et réussies",
        ["ReCyF 13 ; ISO 27001 8.13", "maintien en condition"],
        f.etat.is_some() && alertes.is_empty() && etat.derniere_reussie().is_some(),
        alertes
            .first()
            .cloned()
            .unwrap_or_else(|| match etat.derniere_reussie() {
                Some(r) => format!("dernière le {}", crate::outils::date_utc(r.le)),
                None => "aucune sauvegarde réussie".into(),
            }),
        Some("/serveur"),
    );

    // ── Bornes et supports
    let actives: Vec<_> = reg
        .bornes
        .iter()
        .filter(|b| b.statut == StatutBorne::Active)
        .collect();
    let sites = |garder: &dyn Fn(&crate::utilisateurs::ReglageSite) -> bool| -> Vec<String> {
        let mut v: Vec<String> = actives
            .iter()
            .map(|b| b.site.clone())
            .chain(base.sites.keys().cloned())
            .filter(|x| garder(&base.reglage(x)))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let liste = |v: &[String], ok: &str| {
        if v.is_empty() {
            ok.to_owned()
        } else {
            format!("site(s) concerné(s) : {}", v.join(", "))
        }
    };
    let anonymes = sites(&|r| r.mode == ModeUtilisateurs::Aucun);
    l.ajouter(
        "Utilisateur des bornes identifié",
        ["ReCyF 10.A ; ISO 27001 5.16", "II 901, traces nominatives"],
        anonymes.is_empty(),
        liste(&anonymes, "sur tous les sites"),
        Some("/sites"),
    );
    let ouverts = sites(&|r| r.entree_non_enrolees == EntreeNonEnrolees::Autorisee);
    l.ajouter(
        "Seules les clés USB enrôlées sont acceptées",
        ["ReCyF 9.5 ; ISO 27001 7.10", "II 901, supports amovibles"],
        ouverts.is_empty(),
        liste(&ouverts, "sur tous les sites"),
        Some("/sites"),
    );
    let reseau = crate::reseau::lire(s);
    let seul_si = matches!(&reseau, Ok(r) if !r.gere);
    l.ajouter(
        "Adresses des bornes",
        [
            "ReCyF 7.B, 9.1 et 9.3 ; ISO 27001 8.20 et 8.22",
            "II 901, EXP-CI-ACCRES et EXP-CI-OS",
        ],
        match &reseau {
            Ok(r) => !r.gere || profil != Profil::Dr,
            Err(_) => false,
        },
        match (&reseau, profil) {
            (Err(_), _) => "réglage illisible",
            _ if seul_si => "données par le SI ; aucun service DHCP sur ce serveur",
            (_, Profil::Dr) => "données par ce serveur : service de plus à justifier au dossier d'homologation, ou à rendre au SI",
            _ => "données par ce serveur aux seuls équipements déclarés ; réseau réservé aux bornes nécessaire",
        },
        Some("/serveur/reseau"),
    );
    let installation = crate::installation::lire(s);
    l.ajouter(
        "Installation des bornes par clé USB seulement",
        [
            "ReCyF 7.B et 9.1 ; ISO 27001 8.9 et 8.19",
            "II 901, intégrité des logiciels installés",
        ],
        matches!(&installation, Ok(r) if !r.active),
        match &installation {
            Err(_) => "réglage illisible".into(),
            Ok(r) if r.active => format!(
                "installation par le réseau activée (HTTPS Boot). {} Risque à accepter au dossier d'homologation, ou option à désactiver",
                crate::installation::RISQUE
            ),
            Ok(_) => "installation par le réseau désactivée".into(),
        },
        Some("/serveur/installation"),
    );
    let perimees = reg
        .supervision(t)
        .iter()
        .filter(|b| b.alertes.contains(&Alerte::Signatures))
        .count();
    l.ajouter(
        "Antivirus des bornes à jour",
        [
            "ReCyF 5.B.2 ; ISO 27001 8.7",
            "II 901, maintien en condition",
        ],
        perimees == 0,
        if perimees == 0 {
            "aucune borne connectée en retard".into()
        } else {
            format!("{perimees} borne(s) en retard")
        },
        Some("/tableau"),
    );
    if etat.mode == "test" {
        l.ajouter(
            "Certificats de production",
            ["ISO 27001 8.24", "II 901"],
            false,
            "serveur en mode TEST",
            None,
        );
    }

    // ── Limites connues du logiciel (E1, E2)
    l.ajouter(
        "Plusieurs moteurs antivirus",
        ["", "ANSSI, sas et stations blanches (FS5)"],
        false,
        "ClamAV livré, règles YARA à fournir ; deuxième antivirus facultatif sur les bornes (2.12.0), non fourni",
        None,
    );
    l.ajouter(
        "Disque des bornes hors ligne chiffré",
        ["", "ANSSI, sas et stations blanches (FS6)"],
        false,
        "chiffré depuis la 2.12.0 si le poste a un TPM 2.0 ; à vérifier sur chaque borne, page Disque",
        None,
    );
    if profil == Profil::Standard {
        l.v.retain(|c| !c.detail.contains("2.12.0"));
    }

    // ── Organisme
    if s.dossier().join("checkmk/actif.json").exists() {
        l.organisme(
            "Serveur Checkmk autorisé à lire l'état",
            "ANSSI, administration sécurisée",
            "il entre dans le périmètre à protéger, et à homologuer en DR ; à fermer sans besoin (page Serveur, Supervision par Checkmk)",
        );
    }
    match profil {
        Profil::Standard => {}
        Profil::Nis2 => {
            l.organisme(
                "Gouvernance, analyse de risques, fournisseurs",
                "ReCyF 1 à 4 ; ISO 27001 chapitres 4 à 10",
                "à tenir par l'organisme, hors du logiciel",
            );
            l.organisme(
                "Déclaration des incidents",
                "loi NIS 2, art. 17 ; ISO 27001 5.24 à 5.28",
                "24 h, 72 h, puis rapport final : modèle dans le manuel",
            );
            l.organisme(
                "Essai annuel de restauration et copie hors site",
                "ReCyF 13",
                "faire tourner deux supports et en garder un ailleurs",
            );
            l.organisme(
                "Revue annuelle des comptes",
                "ReCyF 10.C",
                "la page Comptes donne le dernier accès de chacun",
            );
        }
        Profil::Dr => {
            l.organisme(
                "Homologation avant la mise en service",
                "II 901",
                "décision de l'autorité d'homologation de l'organisme",
            );
            l.organisme(
                "Produits de sécurité agréés",
                "II 901",
                "Barbacane n'est ni agréé ni qualifié : à accepter ou à compenser par l'autorité",
            );
            // La Console ne sait pas où est née une clé : constat laissé à l'organisme.
            l.organisme(
                "Certificats d'administrateur sur carte à puce",
                "II 901, EXP-ID-AUTH",
                "possible depuis la page Comptes, sans fichier .p12 : à vérifier pour chaque administrateur",
            );
            l.organisme(
                "Postes d'administration dédiés",
                "II 901 ; ANSSI",
                "n'ouvrir la Console que depuis ces postes",
            );
            l.organisme(
                "Locaux, personnes, besoin d'en connaître",
                "II 901",
                "à tenir par l'organisme, hors du logiciel",
            );
        }
    }
    Ok(l.v)
}

/// État daté à joindre à un dossier d'homologation ou à un audit (Markdown).
pub fn document(profil: Profil, v: &[Controle], logiciel: &str, par: &str, t: u64) -> String {
    let nombre = |c: Constat| v.iter().filter(|x| x.constat == c).count();
    let mut s = format!(
        "# État des réglages de Barbacane\n\n\
         - Texte de référence : {}\n- Date : {}\n- Version du serveur : {logiciel}\n- Établi par : {par}\n\
         - Bilan : {} point(s) respecté(s), {} écart(s), {} à la charge de l'organisme\n\n{AVERTISSEMENT}\n\n\
         | Point | Référence | Constat | Détail |\n|---|---|---|---|\n",
        profil.libelle(),
        crate::outils::date_utc(t),
        nombre(Constat::Respecte),
        nombre(Constat::Ecart),
        nombre(Constat::Organisme),
    );
    for c in v {
        let constat = match c.constat {
            Constat::Respecte => "respecté",
            Constat::Ecart => "ÉCART",
            Constat::Organisme => "organisme",
        };
        // Un nom de site ne contient ni « | » ni saut de ligne ; le reste est du texte fixe.
        s.push_str(&format!(
            "| {} | {} | {constat} | {} |\n",
            c.point,
            c.reference,
            c.detail.replace('|', "/")
        ));
    }
    s.push_str(
        "\nIGI 1300 : non couverte. Ce texte concerne le classifié ; seule la borne autonome hors ligne pourrait \
         être étudiée pour ce niveau, sur décision de l'autorité d'homologation.\n",
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constat(v: &[Controle], p: &str) -> Constat {
        v.iter().find(|c| c.point.starts_with(p)).unwrap().constat
    }

    #[test]
    fn preregle_dr_applique_puis_compare() {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(d.path()).unwrap();
        let t = 1_000_000_000;
        conservation::lire_ou_initialiser(&s, t, "x").unwrap();
        conservation::changer(&s, 200, t, "x", "x").unwrap();
        assert_eq!(apercu(&s, Profil::Dr).unwrap().len(), 3);
        assert_eq!(appliquer(&s, Profil::Dr, "x", "x", t).unwrap().len(), 3);
        assert!(apercu(&s, Profil::Dr).unwrap().is_empty());
        assert_eq!(conservation::lire(&s).unwrap().unwrap().jours, 365);
        // Retour au profil standard : la durée et le plan restent.
        assert_eq!(
            appliquer(&s, Profil::Standard, "x", "x", t).unwrap().len(),
            1
        );
        assert_eq!(conservation::lire(&s).unwrap().unwrap().jours, 365);

        let f = Faits {
            etat: None,
            administrateurs: 1,
            seul: true,
        };
        let v = controles(&s, Profil::Dr, &f, t).unwrap();
        assert_eq!(constat(&v, "Double validation"), Constat::Ecart);
        assert_eq!(constat(&v, "Durée"), Constat::Respecte);
        assert_eq!(constat(&v, "Sauvegardes"), Constat::Ecart);
        assert_eq!(constat(&v, "Plusieurs moteurs"), Constat::Ecart);
        assert_eq!(constat(&v, "Homologation"), Constat::Organisme);
        assert!(!v.iter().any(|c| c.point.contains("Checkmk")));
        std::fs::create_dir(s.dossier().join("checkmk")).unwrap();
        std::fs::write(s.dossier().join("checkmk/actif.json"), "{}").unwrap();
        let v = controles(&s, Profil::Dr, &f, t).unwrap();
        assert_eq!(constat(&v, "Serveur Checkmk"), Constat::Organisme);
        let d = document(Profil::Dr, &v, "2.10.0", "admin:x", t);
        assert!(d.contains("| ÉCART |") && d.contains("2001-09-09") && d.contains("2.10.0"));
        // Limites propres au DR absentes des autres profils.
        for p in [Profil::Standard, Profil::Nis2] {
            let v = controles(&s, p, &f, t).unwrap();
            assert!(!v.iter().any(|c| c.point.contains("moteurs")), "{p:?}");
        }
        // Aucun texte ne promet une conformité.
        for p in barbacane_audit::conservation::PROFILS {
            for c in controles(&s, p, &f, t).unwrap() {
                let x = format!("{} {}", c.point, c.detail).to_lowercase();
                assert!(!x.contains("conforme") && !x.contains("certifié "), "{x}");
            }
        }
    }
}
