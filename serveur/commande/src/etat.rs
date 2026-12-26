//! État du serveur et étapes de mise en service restantes.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::Result;
use barbacane_passerelle::outils::{ecrire_atomique, maintenant};
use barbacane_passerelle::sauvegarde::{EtatServeur, Integrite};
use serde::Serialize;
use serde_json::{Value, json};

use crate::outils::{CONF, DONNEES, MAISON, REGISTRE, lire, registre, registre_entree, reglages};
use crate::sauvegarde::{self, Memoire};

pub const CLE_SECOURS: &str = "/root/cle-de-secours-luks.txt";
const MARQUES: &str = "mise-en-service";
const RAPPEL: &str = "/run/barbacane-a-faire";

/// Étapes possibles, pour contrôler que le guide les connaît toutes.
#[cfg(test)]
pub const CLES_ETAPES: &[&str] = &[
    "serveur.cle-secours",
    "serveur.heure",
    "configuration.appliquer",
    "prereglage.appliquer",
    "serveur.maj-cle",
    "borne.maj-cle",
    "pki.deposer",
    "pki.premier-administrateur",
    "console.second-administrateur",
    "sauvegarde.destinataire",
    "sauvegarde.exporter-signature",
    "sauvegarde.preparer-support",
    "sauvegarde.planifier",
    "sauvegarde.lancer",
];

/// Une étape de la mise en service. `cle` : même nom que l'action qui la fait.
#[derive(Debug, Clone, Serialize)]
pub struct Etape {
    pub cle: &'static str,
    pub titre: &'static str,
    pub fait: bool,
}

/// Retient qu'une étape sans trace sur le serveur a été faite (heure vérifiée, clé copiée).
pub fn marquer(nom: &str) -> Result<()> {
    let d = Path::new(DONNEES).join(MARQUES);
    std::fs::create_dir_all(&d)?;
    std::fs::write(d.join(nom), "")?;
    Ok(())
}

fn marque(nom: &str) -> bool {
    Path::new(DONNEES).join(MARQUES).join(nom).exists()
}

fn non_vide(chemin: &str) -> bool {
    std::fs::metadata(chemin).is_ok_and(|m| m.len() > 0)
}

/// Administrateurs actifs de la Console (0 : aucun compte).
pub fn administrateurs() -> usize {
    let Ok(o) = std::fs::read(format!("{REGISTRE}/administrateurs/comptes.json")) else {
        // Compte créé à la console, pas encore repris par la Console.
        return usize::from(non_vide(&format!("{MAISON}/web/comptes")));
    };
    compter_administrateurs(&o)
}

fn compter_administrateurs(json: &[u8]) -> usize {
    let v: Value = serde_json::from_slice(json).unwrap_or_default();
    v["comptes"].as_array().map_or(0, |c| {
        c.iter()
            .filter(|c| c["role"] == "administrateur" && c["actif"] == true)
            .count()
    })
}

pub fn etapes() -> Result<Vec<Etape>> {
    let r = reglages()?;
    let source = r.get("SOURCE_HEURE").is_some_and(|s| !s.is_empty());
    let admins = administrateurs();
    let m = Memoire::lire()?;
    let conf = format!("{CONF}/configuration.toml");
    let mut v = vec![
        (
            "serveur.cle-secours",
            "Clé de secours du disque rangée au coffre",
            !Path::new(CLE_SECOURS).exists(),
        ),
        (
            "serveur.heure",
            "Date et heure vérifiées",
            source || marque("heure") || admins > 0,
        ),
    ];
    if Path::new(&conf).exists() {
        v.push((
            "configuration.appliquer",
            "Fichier de réglages relu et appliqué (celui de l'ISO : /etc/barbacane-serveur/configuration.toml, ou un autre)",
            crate::configuration::une_appliquee(),
        ));
    }
    v.extend([
        (
            "prereglage.appliquer",
            "Préréglage choisi : standard, NIS 2 ou DR",
            Path::new(&format!("{REGISTRE}/profil")).exists(),
        ),
        (
            "serveur.maj-cle",
            "Clé publique des mises à jour du serveur",
            Path::new(&format!("{CONF}/cle-maj-serveur.pub")).exists(),
        ),
        (
            "borne.maj-cle",
            "Clé publique des mises à jour des bornes",
            Path::new(&format!("{REGISTRE}/maj/cle-bornes.pub")).exists(),
        ),
        (
            "pki.deposer",
            "Certificats de l'organisme : lancer d'abord pki.demandes, puis signer hors ligne (cérémonie)",
            non_vide(&format!("{MAISON}/pki/chaine.pem")),
        ),
        (
            "pki.premier-administrateur",
            "Premier administrateur de la Console",
            admins > 0,
        ),
        (
            "console.second-administrateur",
            "Second administrateur, créé dans la Console",
            admins > 1,
        ),
        (
            "sauvegarde.destinataire",
            "Certificat de la clé de sauvegarde",
            sauvegarde::destinataire().is_file(),
        ),
        (
            "sauvegarde.exporter-signature",
            "Clé publique de signature copiée hors du serveur",
            marque("signature"),
        ),
        (
            "sauvegarde.preparer-support",
            "Support de sauvegarde",
            !m.supports.is_empty(),
        ),
        (
            "sauvegarde.planifier",
            "Sauvegardes planifiées",
            // Le préréglage pose un plan dès le départ : sans support, rien n'est encore sauvegardé.
            !m.supports.is_empty() && registre(&["sauvegarde-plan"])?["etat"] != "absent",
        ),
        (
            "sauvegarde.lancer",
            "Première sauvegarde réussie",
            m.supports.iter().any(|s| s.derniere.is_some()),
        ),
    ]);
    Ok(v.into_iter()
        .map(|(cle, titre, fait)| Etape { cle, titre, fait })
        .collect())
}

fn fichier(chemin: &str) -> String {
    std::fs::read_to_string(chemin)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Ligne écrite par `barbacane-integrite` : contrôle, référence, écarts.
fn analyser_integrite(l: &str) -> Option<Integrite> {
    let mut n = l.split(' ').map(|x| x.parse().ok());
    Some(Integrite {
        le: n.next()??,
        reference: n.next()??,
        ecarts: n.next()??,
    })
}

pub fn lire_etat() -> Result<EtatServeur> {
    let r = reglages()?;
    let m = Memoire::lire()?;
    Ok(EtatServeur {
        le: maintenant(),
        version: fichier("/usr/share/barbacane-serveur/logiciel"),
        mode: fichier(&format!("{CONF}/mode")),
        profil: registre(&["profil"])?["profil"]
            .as_str()
            .unwrap_or_default()
            .into(),
        source_heure: r.get("SOURCE_HEURE").filter(|s| !s.is_empty()).cloned(),
        console: r
            .get("IP_ADMIN")
            .zip(r.get("PORT_ADMIN"))
            .map(|(a, p)| format!("{}:{p}", a.split('/').next().unwrap_or_default())),
        a_faire: etapes()?
            .into_iter()
            .filter(|e| !e.fait)
            .map(|e| e.titre.into())
            .collect(),
        destinataire: sauvegarde::destinataire().is_file(),
        supports: m.supports,
        echec: m.echec,
        maj: crate::maj::memoire(),
        integrite: analyser_integrite(&fichier(&format!("{DONNEES}/integrite/etat"))),
    })
}

/// Transmet l'état à la Console.
pub fn publier() -> Result<EtatServeur> {
    let e = lire_etat()?;
    registre_entree(&["etat-serveur"], Some(&serde_json::to_vec(&e)?))?;
    // Rappel à la connexion (/etc/profile.d/barbacane.sh) : titres seulement, lisibles de tous.
    let mut t = e.a_faire.join("\n");
    if !t.is_empty() {
        t.push('\n');
    }
    ecrire_atomique(Path::new(RAPPEL), t.as_bytes())?;
    std::fs::set_permissions(RAPPEL, std::fs::Permissions::from_mode(0o644))?;
    Ok(e)
}

/// Rapport complet pour `serveur.etat`.
pub fn rapport(complet: bool) -> Result<Value> {
    let e = lire_etat()?;
    let services: serde_json::Map<String, Value> = [
        "nftables",
        "barbacane-cles",
        "chrony",
        "barbacane-sauvegarde.timer",
    ]
    .iter()
    .map(|u| {
        let s = lire(&["systemctl", "is-active", u], None).map(|s| s.texte.trim().to_owned());
        ((*u).to_owned(), json!(s.unwrap_or_default()))
    })
    .collect();
    let mut v = serde_json::to_value(&e)?;
    v["etapes"] = json!(etapes()?);
    v["services"] = Value::Object(services);
    v["prochaine_sauvegarde"] = json!(sauvegarde::prochaine());
    if complet {
        let s = lire(&["barbacane-serveur-etat"], None)?;
        v["alertes_systeme"] = json!(s.code);
        v["detail"] = json!(s.texte.lines().collect::<Vec<_>>());
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn administrateurs_actifs() {
        let j = br#"{"comptes":[{"role":"administrateur","actif":true},{"role":"administrateur","actif":false},{"role":"operateur","actif":true}]}"#;
        assert_eq!(compter_administrateurs(j), 1);
        assert_eq!(compter_administrateurs(b"x"), 0);
    }

    #[test]
    fn integrite_transmise() {
        let i = analyser_integrite("20 10 3").unwrap();
        assert_eq!((i.le, i.reference, i.ecarts), (20, 10, 3));
        assert_eq!(analyser_integrite(""), None);
        assert_eq!(analyser_integrite("20 x 3"), None);
    }
}
