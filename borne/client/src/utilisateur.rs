//! Identification des utilisateurs, et politique USB du site d'une borne en ligne
//! (`docs/suite/serveur-utilisateurs.md` §4).
//!
//! Borne autonome : `etat["identification"]`, option décochée par défaut
//! (`docs/suite/utilisateurs-borne-autonome.md`). Borne en ligne : tout part de `etat["serveur"]["politique"]`, publié par admind uniquement quand
//! `/etc/barbacane/agent.toml` existe ET que l'agent a reçu une politique. Sans elle (borne
//! hors ligne v1, ou politique jamais reçue), chaque fonction rend la réponse de la v1 :
//! aucun écran d'identification, toute clé acceptée (seul le mode « clés enrôlées » local de
//! la v1 s'applique, inchangé).

use barbacane_parcours::proto::common::UsbDevice;
use barbacane_protocole::utilisateurs::{ModeUtilisateurs, PolitiqueSite, Sens};
use serde_json::Value;

/// Étapes de l'écran d'identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Etape {
    Identifiant,
    Pin,
    /// PIN initial accepté : choix du nouveau PIN (puis confirmation)
    NouveauPin,
    Confirmation,
}

/// Politique du site (None : v1).
pub fn politique(etat: Option<&Value>) -> Option<PolitiqueSite> {
    let p = etat?.get("serveur")?.get("politique")?;
    if p.is_null() {
        return None;
    }
    serde_json::from_value(p.clone()).ok()
}

/// Mode exigeant un écran d'identification (None : v1, ou mode Aucun).
pub fn identification(etat: Option<&Value>) -> Option<ModeUtilisateurs> {
    if exigee_ici(etat) {
        return Some(ModeUtilisateurs::Authentification);
    }
    politique(etat)
        .map(|p| p.mode)
        .filter(|m| *m != ModeUtilisateurs::Aucun)
}

/// Borne autonome qui identifie ses utilisateurs (Administration → Utilisateurs).
pub fn exigee_ici(etat: Option<&Value>) -> bool {
    etat.is_some_and(|e| e["identification"]["exigee"] == true)
}

/// Identification exigée, personne à identifier : aucun transfert possible.
pub fn aucun_utilisateur(etat: Option<&Value>) -> bool {
    exigee_ici(etat) && etat.is_some_and(|e| e["identification"]["utilisateurs"] == 0)
}

/// Borne autonome : lecture des badges activée.
pub fn badge(etat: Option<&Value>) -> bool {
    exigee_ici(etat) && etat.is_some_and(|e| e["identification"]["badge"] == true)
}

fn autorise(etat: Option<&Value>, d: &UsbDevice, sens: Sens) -> bool {
    match politique(etat) {
        None => true,
        Some(p) => {
            // Disque optique : aucun identifiant de fabricant ni de série.
            if barbacane_parcours::est_optique(d) {
                return sens == Sens::Entree
                    && p.entree_non_enrolees
                        == barbacane_protocole::utilisateurs::EntreeNonEnrolees::Autorisee;
            }
            p.autorise(&format!("{:04x}", d.vendorid), &d.serial, sens)
        }
    }
}

/// Clé source acceptée par la politique du site (toujours vrai en v1).
pub fn entree_autorisee(etat: Option<&Value>, d: &UsbDevice) -> bool {
    autorise(etat, d, Sens::Entree)
}

/// Sortie de fichiers (copie, gravure) autorisée vers ce support (toujours vrai en v1).
/// Le blanchiment n'est pas concerné (décision du 21/11).
pub fn sortie_autorisee(etat: Option<&Value>, d: &UsbDevice) -> bool {
    autorise(etat, d, Sens::Sortie)
}

/// Une politique impose la sortie vers une clé enrôlée (gravure impossible) ; faux en v1.
pub fn sortie_restreinte(etat: Option<&Value>) -> bool {
    politique(etat).is_some()
}

/// Même clé (fabricant, produit, numéro de série) qu'une ligne de la liste enrôlée.
pub fn meme_cle(k: &Value, d: &UsbDevice) -> bool {
    k["vendorid"].as_u64() == Some(u64::from(d.vendorid))
        && k["productid"].as_u64() == Some(u64::from(d.productid))
        && k["serial"].as_str() == Some(d.serial.as_str())
}

/// Borne autonome réservée à l'entrée (Administration → Clés et ports).
pub fn entree_seule(etat: Option<&Value>) -> bool {
    etat.is_some_and(|e| e["usage"]["entree_seule"] == true)
}

/// Pourquoi une borne réservée à l'entrée n'accepte pas cette source (None : acceptée).
pub fn refus_entree_seule(etat: Option<&Value>, d: &UsbDevice) -> Option<String> {
    let e = etat.filter(|_| entree_seule(etat))?;
    let manque: Vec<_> = e["usage"]["manque"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !manque.is_empty() {
        return Some(format!(
            "Borne réservée à l'entrée, réglage à terminer par l'administrateur (Clés et ports) : {}.",
            manque.join(", ")
        ));
    }
    if barbacane_parcours::est_optique(d) {
        return Some(
            "Cette borne n'accepte pas les disques : utilisez une clé d'entrée enrôlée.".into(),
        );
    }
    let cles = e["enrolled"].as_array().into_iter().flatten();
    (!cles.filter(|k| k["sens"] == "entree").any(|k| meme_cle(k, d)))
        .then(|| "Cette clé n'est pas une clé d'entrée enrôlée. Retirez-la ; si besoin, prévenez votre administrateur.".into())
}

/// Message de refus d'une vérification (réponse minimale du serveur).
pub fn message_refus(mode: ModeUtilisateurs, attente_s: Option<u64>) -> String {
    match attente_s {
        Some(s) => format!(
            "Borne bloquée après trop d'essais : réessayez dans {} min.",
            s.div_ceil(60).max(1)
        ),
        None if mode == ModeUtilisateurs::Authentification => "Identifiant ou PIN refusé.".into(),
        None => "Identifiant refusé.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cle(v: u32, serie: &str) -> UsbDevice {
        UsbDevice {
            vendorid: v,
            serial: serie.into(),
            ..Default::default()
        }
    }

    fn etat(mode: &str, entree: &str) -> Value {
        json!({"serveur": {"agent": {}, "politique": {
            "version": 1, "site": "site-1", "mode": mode, "version_politique": 3,
            "entree_non_enrolees": entree,
            "cles": [{"fabricant": "0781", "serie": "4C530001", "entree": true, "sortie": true}],
            "heure_serveur": 1}}})
    }

    #[test]
    fn hors_ligne_comportement_v1() {
        // Borne hors ligne (sans agent.toml) : état v1, sans « serveur ».
        let v1 = json!({"pin_set": true, "enrolled_mode": false, "enrolled": []});
        // Borne en ligne sans politique reçue : comme la v1.
        let sans = json!({"serveur": {"agent": {}, "politique": null}});
        for e in [None, Some(&v1), Some(&sans)] {
            assert!(politique(e).is_none());
            assert!(identification(e).is_none(), "aucun écran d'identification");
            assert!(entree_autorisee(e, &cle(0x1234, "X")));
            assert!(sortie_autorisee(e, &cle(0x1234, "X")));
            assert!(sortie_autorisee(e, &barbacane_parcours::optique("CD")));
            assert!(!sortie_restreinte(e));
        }
    }

    #[test]
    fn borne_autonome_qui_identifie() {
        let e = |exigee: bool, n: u32, b: bool| json!({"identification": {"exigee": exigee, "utilisateurs": n, "badge": b}});
        let non = e(false, 3, true);
        assert!(identification(Some(&non)).is_none() && !badge(Some(&non)));
        assert!(!aucun_utilisateur(Some(&e(false, 0, false))));
        let oui = e(true, 1, true);
        assert_eq!(
            identification(Some(&oui)),
            Some(ModeUtilisateurs::Authentification)
        );
        assert!(badge(Some(&oui)) && !aucun_utilisateur(Some(&oui)));
        assert!(aucun_utilisateur(Some(&e(true, 0, false))));
    }

    #[test]
    fn borne_reservee_a_l_entree() {
        let c = cle(0x0781, "E1");
        let cles = json!([
            {"vendorid": 0x0781, "productid": 0, "serial": "E1", "sens": "entree"},
            {"vendorid": 0x0781, "productid": 0, "serial": "S1", "sens": "sortie"},
            {"vendorid": 0x0781, "productid": 0, "serial": "V1"},
        ]);
        let e = |actif: bool, manque: Value| json!({"enrolled": cles, "usage": {"entree_seule": actif, "manque": manque}});
        let refus = |e: &Value, d: &UsbDevice| refus_entree_seule(Some(e), d);
        assert!(refus(&e(false, json!(["x"])), &cle(1, "X")).is_none());
        let oui = e(true, json!([]));
        assert!(refus(&oui, &c).is_none());
        // Clé de sortie (même enrôlée avant la 2.13.0), inconnue, ou disque : refusés.
        for d in ["S1", "V1", "X"].map(|s| cle(0x0781, s)) {
            assert!(refus(&oui, &d).is_some(), "{}", d.serial);
        }
        assert!(refus(&oui, &barbacane_parcours::optique("CD")).is_some());
        let a_finir = refus(&e(true, json!(["le port d'entrée"])), &c).unwrap();
        assert!(a_finir.contains("le port d'entrée"));
    }

    #[test]
    fn politique_appliquee() {
        let e = etat("aucun", "interdite");
        assert!(
            identification(Some(&e)).is_none(),
            "mode Aucun : pas d'écran"
        );
        assert!(
            !entree_autorisee(Some(&e), &cle(0x1234, "X")),
            "non enrôlée refusée"
        );
        assert!(entree_autorisee(Some(&e), &cle(0x0781, "4c530001")));
        assert!(!sortie_autorisee(Some(&e), &cle(0x1234, "X")));
        assert!(sortie_autorisee(Some(&e), &cle(0x0781, "4C530001")));
        assert!(!sortie_autorisee(
            Some(&e),
            &barbacane_parcours::optique("CD")
        ));
        assert!(!entree_autorisee(
            Some(&e),
            &barbacane_parcours::optique("CD")
        ));
        let e = etat("authentification", "autorisee");
        assert_eq!(
            identification(Some(&e)),
            Some(ModeUtilisateurs::Authentification)
        );
        assert!(entree_autorisee(Some(&e), &cle(0x1234, "X")));
        assert!(entree_autorisee(
            Some(&e),
            &barbacane_parcours::optique("CD")
        ));
        // Politique invalide (schéma strict) : ignorée.
        let mut faux = etat("identification", "autorisee");
        faux["serveur"]["politique"]["inconnu"] = json!(1);
        assert!(politique(Some(&faux)).is_none());
    }

    #[test]
    fn messages() {
        use ModeUtilisateurs::*;
        assert_eq!(
            message_refus(Authentification, None),
            "Identifiant ou PIN refusé."
        );
        assert_eq!(message_refus(Identification, None), "Identifiant refusé.");
        assert!(message_refus(Authentification, Some(900)).contains("15 min"));
    }
}
