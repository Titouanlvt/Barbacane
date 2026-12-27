//! Profils de sécurité de la borne autonome et comparaison avec les textes (v2.12.0).
//!
//! Un profil aligne des réglages. Il ne rend pas « conforme » et n'autorise rien : l'homologation
//! porte sur un système et se prononce chez l'organisme (docs/suite/profils-borne.md).

use crate::{Ctx, Enrolled};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profil {
    #[default]
    Standard,
    Nis2,
    Dr,
    Igi1300,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Choix {
    profil: Profil,
}

const FICHIER: &str = "profil.json";
/// Affiché à l'écran et en tête de chaque comparaison exportée.
pub const AVERTISSEMENT: &str = "Un profil aligne des réglages. Il ne vaut ni agrément, ni homologation, et n'autorise pas à traiter des informations classifiées.";

impl Profil {
    /// Antivirus redémarré après chaque passage (ANSSI PG-076) obligatoire.
    pub fn antivirus_neuf(self) -> bool {
        self == Profil::Igi1300
    }

    pub fn nom(self) -> &'static str {
        match self {
            Profil::Standard => "Standard",
            Profil::Nis2 => "NIS 2 et ISO 27001",
            Profil::Dr => "Diffusion Restreinte",
            Profil::Igi1300 => "Préparation IGI 1300",
        }
    }

    /// Durée de conservation la plus courte admise par le profil.
    pub fn minimum_annees(self) -> u64 {
        match self {
            Profil::Igi1300 => 5,
            _ => 1,
        }
    }

    /// Borne réservée à l'entrée : ports et clés imposés, fonctions réduites.
    pub fn entree_seule(self) -> bool {
        self == Profil::Igi1300
    }

    /// Un compte par administrateur obligatoire : rien d'autre à faire avec le PIN partagé.
    pub fn comptes_nominatifs(self) -> bool {
        self == Profil::Igi1300
    }

    /// Identifiant et PIN de l'utilisateur obligatoires avant chaque transfert.
    pub fn identification(self) -> bool {
        self == Profil::Igi1300
    }

    /// Clés de sortie enrôlées obligatoires.
    pub fn sorties_enrolees(self) -> bool {
        self == Profil::Igi1300
    }
}

impl Ctx {
    pub fn profil(&self) -> Profil {
        self.read_json::<Choix>(FICHIER).profil
    }

    /// Applique le profil : ne raccourcit jamais une durée, ne désactive jamais une protection.
    pub fn set_profil(&self, v: &Value) -> Result<String> {
        if crate::serveur::Liaison::ouvrir(self)?.is_some() {
            bail!("borne en ligne : les préréglages se choisissent dans la Console du serveur");
        }
        let p: Profil = serde_json::from_value(v.clone())
            .ok()
            .context("profil inconnu")?;
        if self.conservation() < p.minimum_annees() {
            self.set_conservation(p.minimum_annees())?;
        }
        let mut e: Enrolled = self.read_json("enroles.json");
        let mut m = format!("Profil « {} » appliqué.", p.nom());
        if p.sorties_enrolees()
            && !e.mode
            && e.keys.iter().any(|k| crate::usage::sens(k) == "sortie")
        {
            e.mode = true;
            self.write_json("enroles.json", &e)?;
        }
        if p.entree_seule() {
            if !self.entree_seule() {
                self.set_entree_seule(true)?;
            }
            if self.etat_usage(&e)["manque"] != json!([]) {
                m += " Aucun transfert avant d'avoir réglé « Clés et ports ».";
            }
        }
        if p.antivirus_neuf() && !self.antivirus_neuf() {
            self.set_antivirus_neuf(true)?;
        }
        if p.identification() && !self.identification() {
            self.exiger_identification()?;
        }
        let ancien = self.profil();
        self.write_json(FICHIER, &Choix { profil: p })?;
        log::info!(
            "profil de sécurité : {} (avant : {})",
            p.nom(),
            ancien.nom()
        );
        if p.comptes_nominatifs() && self.nombre_comptes() == 0 {
            m += " Créez d'abord votre compte : « Administrateurs ».";
        }
        if p.identification() && self.etat_identification()["utilisateurs"] == 0 {
            m += " Créez les utilisateurs : « Utilisateurs ».";
        }
        Ok(m)
    }

    /// Le profil actif interdit-il d'accepter toute clé en sortie ?
    pub fn exiger_sorties_enrolees(&self) -> Result<()> {
        if self.profil().sorties_enrolees() {
            bail!(
                "le profil « {} » n'accepte que des clés de sortie enrôlées",
                self.profil().nom()
            );
        }
        Ok(())
    }

    /// Comparaison du profil actif avec l'état de la borne : `constat` vaut « respecte », « ecart »
    /// (réglage à faire), « logiciel » (la borne ne sait pas le faire) ou « organisme ».
    pub fn etat_profil(&self, etat: &Value) -> Value {
        let p = self.profil();
        json!({
            "profil": p,
            "nom": p.nom(),
            "avertissement": AVERTISSEMENT,
            "points": points(p, etat, now_jours(etat), self.conf.update_pubkey.is_file()),
        })
    }

    /// Document daté joint à l'export.
    pub fn comparaison_md(&self, etat: &Value) -> String {
        let pr = &etat["profil"];
        let mut t = format!(
            "# Comparaison avec les textes : profil « {} »\n\nBorne autonome Barbacane {}, le {}.\n\n**{AVERTISSEMENT}**\n\n| Point | Constat | Détail | Référence |\n|---|---|---|---|\n",
            pr["nom"].as_str().unwrap_or_default(),
            env!("CARGO_PKG_VERSION"),
            etat["heure"]["locale"].as_str().unwrap_or_default(),
        );
        for x in pr["points"].as_array().into_iter().flatten() {
            let s = |k: &str| x[k].as_str().unwrap_or_default();
            t += &format!(
                "| {} | {} | {} | {} |\n",
                s("titre"),
                constat_lisible(s("constat")),
                s("detail"),
                s("reference")
            );
        }
        t
    }
}

fn constat_lisible(c: &str) -> &'static str {
    match c {
        "respecte" => "respecté",
        "ecart" => "écart : à régler sur la borne",
        "logiciel" => "manque dans le logiciel",
        _ => "à la charge de l'organisme",
    }
}

/// Jours depuis le dernier export confirmé.
fn now_jours(etat: &Value) -> Option<i64> {
    etat["journaux"]["dernier_export"]
        .as_i64()
        .map(|d| (crate::now() - d).max(0) / 86400)
}

/// Délai au-delà duquel la comparaison signale un export à faire.
const EXPORT_JOURS: i64 = 90;
const SIGNATURES_JOURS: u64 = 7;

fn points(p: Profil, etat: &Value, export: Option<i64>, cle_maj: bool) -> Vec<Value> {
    let igi = p == Profil::Igi1300;
    let mut v = Vec::new();
    // Les paragraphes cités sont ceux de l'IGI 1300 (étude E3) : seulement avec ce profil.
    let mut point = |titre: &str, constat: &str, detail: String, reference: &str| {
        let reference = if igi { reference } else { "" };
        v.push(
            json!({"titre": titre, "constat": constat, "detail": detail, "reference": reference}),
        );
    };
    let ou = |ok: bool| if ok { "respecte" } else { "ecart" };

    let annees = etat["journaux"]["annees"].as_u64().unwrap_or(0);
    let min = p.minimum_annees();
    point(
        "Durée des journaux et rapports",
        ou(annees >= min),
        format!(
            "{annees} an(s), {min} demandé(s) par le profil ; rien d'ancien n'est supprimé avant d'avoir été exporté"
        ),
        "IGI 1300 §6.6.4.2",
    );
    point(
        "Export régulier des journaux",
        ou(export.is_some_and(|j| j <= EXPORT_JOURS) && etat["journaux"]["alerte"].is_null()),
        match export {
            Some(j) => {
                format!("dernier export il y a {j} jour(s), {EXPORT_JOURS} au plus conseillés")
            }
            None => "aucun export fait".into(),
        },
        "IGI 1300 §6.6.4.2",
    );
    point(
        "Trace de chaque transfert",
        "respecte",
        "date, clé source, clé de sortie, opération et résultat, dans le rapport et au journal"
            .into(),
        "IGI 1300 §6.8.2",
    );
    let (mode, n) = (
        etat["enrolled_mode"] == true,
        etat["enrolled"].as_array().map_or(0, |v| {
            v.iter()
                .filter(|k| crate::usage::sens(k) == "sortie")
                .count()
        }),
    );
    point(
        "Clés de sortie enrôlées seulement",
        ou(mode),
        if mode {
            format!("{n} clé(s) admise(s), reconnues à leur numéro de série (copiable)")
        } else {
            "toute clé est acceptée en sortie".into()
        },
        "IGI 1300 §6.8.1",
    );
    let age = etat["signatures_age_days"].as_u64();
    point(
        "Signatures antivirales récentes",
        ou(age.is_some_and(|a| a <= SIGNATURES_JOURS)),
        age.map_or("base absente ou illisible".into(), |a| {
            format!("{a} jour(s)")
        }),
        "IGI 1300 §6.8",
    );
    point(
        "Mises à jour signées, sans rien ressortir de la borne",
        ou(cle_maj),
        if cle_maj {
            "signature et version vérifiées ; préparation à partir de l'ISO de la borne".into()
        } else {
            "clé publique de signature absente".to_string()
        },
        "IGI 1300 §6.6.5 et §6.8",
    );
    point(
        "Aucun réseau",
        "respecte",
        "borne autonome : pare-feu fermé, services réseau masqués".into(),
        "IGI 1300 §6.7.2",
    );

    let exigee = etat["identification"]["exigee"] == true;
    let utilisateurs = etat["identification"]["utilisateurs"].as_u64().unwrap_or(0);
    point(
        "Utilisateur identifié à chaque transfert",
        ou(exigee && utilisateurs > 0),
        match (exigee, utilisateurs) {
            (false, _) => "transferts anonymes : à activer dans « Utilisateurs »".into(),
            (true, 0) => "aucun utilisateur créé : aucun transfert possible".into(),
            (true, n) => format!(
                "{n} utilisateur(s) ; identifiant et PIN avant chaque transfert, nom dans le rapport et au journal"
            ),
        },
        "IGI 1300 §6.8.2",
    );
    point(
        "Compte administrateur individuel",
        ou(etat["pin_mode"] == "local"),
        match etat["comptes"].as_u64().unwrap_or(0) {
            0 => "PIN partagé : créer un compte par personne (Administrateurs)".into(),
            1 => "un seul compte : en créer un par personne, deux au moins".to_string(),
            n => format!("{n} comptes ; actions inscrites au nom de chacun"),
        },
        "IGI 1300 §6.6.1 et §6.6.3.1",
    );
    point(
        "Journaux exportés signés",
        ou(etat["signature_export"].is_string()),
        etat["signature_export"].as_str().map_or(
            "clé de signature absente : redémarrer la borne".into(),
            |e| format!("exports numérotés, chaînés et signés ; empreinte de la borne : {e}"),
        ),
        "IGI 1300 §6.6.4.3",
    );
    let second = etat["second_moteur"].as_str();
    point(
        "Plusieurs moteurs antivirus",
        ou(second.is_some()),
        {
            let yara = match etat["yara_rules"].as_u64() {
                None | Some(0) => String::new(),
                Some(n) => format!(", avec {n} règle(s) YARA"),
            };
            second.map_or(
                format!("ClamAV{yara}, seul antivirus fourni ; deuxième antivirus facultatif"),
                |n| format!("ClamAV et {n}{yara}"),
            )
        },
        "ANSSI PG-076",
    );
    let neuf = etat["antivirus_neuf"] == true;
    point(
        "Antivirus remis à neuf entre deux passages",
        ou(neuf),
        if neuf {
            "redémarré au retour à l'accueil".into()
        } else {
            "gardé chargé : réglage dans « Limites d'analyse »".to_string()
        },
        "ANSSI PG-076",
    );
    if igi {
        let u = &etat["usage"];
        let seule = u["entree_seule"] == true;
        let manque: Vec<_> = u["manque"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        point(
            "Borne dédiée à l'entrée",
            ou(seule && manque.is_empty()),
            match (seule, manque.is_empty()) {
                (false, _) => "à activer dans « Clés et ports »".into(),
                (true, false) => format!("reste à enrôler ou désigner : {}", manque.join(", ")),
                (true, true) => "ports par rôle et clés d'entrée enrôlées imposés".into(),
            },
            "IGI 1300 §6.8.2",
        );
        point(
            "Fonctions indispensables seulement",
            ou(seule),
            if seule {
                "« Blanchir », gravure et clés démarrables désactivés".into()
            } else {
                "« Blanchir », gravure et clés démarrables présents".to_string()
            },
            "IGI 1300 §6.6.2",
        );
    }

    point(
        "Heure exacte",
        "organisme",
        "réglage tracé sur la borne ; contrôle périodique contre une source de confiance".into(),
        "IGI 1300 §6.6.4.1",
    );
    // Défense en profondeur seulement : LUKS2 n'est pas agréé (docs/suite/chiffrement-bornes.md §6).
    let disque = &etat["disque"];
    let chiffre = disque["chiffre"] == true && disque["tpm"] == true;
    point(
        "Disque de la borne chiffré",
        ou(chiffre && disque["secours"] == true),
        match (disque["chiffre"].as_bool(), chiffre) {
            (Some(true), true) if disque["secours"] == true => {
                "chiffré et scellé au TPM, clé de secours créée ; défense en profondeur".into()
            }
            (Some(true), true) => "chiffré, mais clé de secours à créer".into(),
            (Some(true), false) => "chiffré, à sceller de nouveau au TPM".into(),
            (Some(false), _) => {
                "en clair : réinstaller sur un poste avec TPM 2.0 et démarrage UEFI".into()
            }
            _ => "état inconnu".to_string(),
        },
        "",
    );
    point(
        "Protection agréée du disque",
        "organisme",
        "le chiffrement de la borne n'est pas agréé : produit agréé, ou disque extractible rangé au coffre".into(),
        "IGI 1300, annexe 30",
    );
    if igi {
        point(
            "Point de connexion agréé, ou dérogation",
            "organisme",
            "échange par clé interdit par principe entre classifié et non classifié".into(),
            "IGI 1300 §6.8.2",
        );
    }
    point(
        "Analyse de risques et homologation",
        "organisme",
        "décision de l'autorité d'homologation, à renouveler".into(),
        "IGI 1300 §6.1",
    );
    point(
        "Locaux et scellés",
        "organisme",
        "lieu protégé, boîtier scellé".into(),
        "IGI 1300 §6.4",
    );
    point(
        "Personnes",
        "organisme",
        "habilitation, formation, revue annuelle des droits".into(),
        "IGI 1300 §6.6.3.1",
    );
    point(
        "Marquage et destruction des supports",
        "organisme",
        "clés, disque de la borne et journaux exportés".into(),
        "IGI 1300 §7.1.2 et §7.5",
    );
    v
}
