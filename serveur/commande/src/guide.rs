//! `sudo barbacane` sans argument : les étapes de la mise en service, une par une. Texte simple,
//! lisible sur une console de 80 colonnes. Chaque étape lance la même action que la commande.

use anyhow::Result;
use serde_json::Value;

use crate::actions::{ACTIONS, Options};
use crate::outils::{demander, exiger_terminal};
use crate::{en_ligne, etat, faire, texte, usb};

/// Question posée avant une action : option, texte, réponse proposée.
type Question = (&'static str, &'static str, &'static str);

/// Aide et questions d'une étape. Sans questions ni action : à faire ailleurs.
fn etape(cle: &str) -> (&'static str, &'static [Question]) {
    match cle {
        "serveur.cle-secours" => (
            "Cette clé ouvre le disque si le TPM ou la carte mère change. Elle va s'afficher :\n\
             recopiez-la sur papier, retapez-la, puis rangez le papier au coffre.",
            &[],
        ),
        "serveur.heure" => (
            "Le serveur donne l'heure à toutes les bornes. Laissez vide si l'heure affichée est juste.",
            &[("regler", "Nouvelle date (AAAA-MM-JJ HH:MM:SS)", "")],
        ),
        "configuration.appliquer" => (
            "Un fichier de configuration accompagne l'ISO. Relisez les changements ci-dessous.",
            &[(
                "fichier",
                "Fichier",
                "/etc/barbacane-serveur/configuration.toml",
            )],
        ),
        "prereglage.appliquer" => (
            "Règle la durée des journaux et les sauvegardes : standard, nis2 (NIS 2 et ISO 27001)\n\
             ou dr (Diffusion Restreinte). Se change ensuite dans la Console.",
            &[("profil", "Préréglage", "standard")],
        ),
        "serveur.maj-cle" => (
            "Clé PUBLIQUE qui vérifiera les mises à jour du serveur. Branchez la clé USB qui la contient.",
            &[("fichier", "Fichier", "usb:maj-serveur.pub")],
        ),
        "borne.maj-cle" => (
            "Clé PUBLIQUE qui vérifiera les mises à jour des bornes. Branchez la clé USB qui la contient.",
            &[("fichier", "Fichier", "usb:barbacane-maj.pub")],
        ),
        "pki.deposer" => (
            "1. Cette étape copie d'abord les demandes de certificat sur la clé USB (dossier demandes).\n\
             2. Faites la cérémonie sur le poste hors ligne (manuel, 10.5).\n\
             3. Revenez ici avec la clé : ses certificats signés seront installés.",
            &[("dossier", "Dossier des certificats signés", "usb:signes")],
        ),
        "pki.premier-administrateur" => (
            "Crée votre compte de la Console et son certificat, écrit sur la clé USB.",
            &[
                ("identifiant", "Identifiant (a-z, 0-9, . _ -)", ""),
                ("dossier", "Dossier du certificat", "usb:"),
            ],
        ),
        "console.second-administrateur" => (
            "À faire dans la Console, page Comptes. Si vous êtes seul, la page Serveur permet de\n\
             désactiver la double validation (mode administrateur seul).",
            &[],
        ),
        "sauvegarde.destinataire" => (
            "Certificat de la clé de sauvegarde, créé sur un poste hors ligne (manuel, 10.8).\n\
             La clé privée ne vient jamais sur le serveur.",
            &[("fichier", "Fichier", "usb:destinataire.pem")],
        ),
        "sauvegarde.exporter-signature" => (
            "Copie sur la clé USB ce qui permettra de vérifier les sauvegardes et le journal.",
            &[("dossier", "Dossier", "usb:coffre")],
        ),
        "sauvegarde.preparer-support" => (
            "Branchez le disque ou la clé USB des sauvegardes. TOUT son contenu sera effacé.",
            &[
                ("disque", "Disque (/dev/…)", ""),
                ("nom", "Nom du support", "coffre-1"),
            ],
        ),
        "sauvegarde.planifier" => (
            "Le support doit rester branché à l'heure choisie.",
            &[
                ("frequence", "Fréquence (quotidien, lundi…)", "quotidien"),
                ("heure", "Heure (HH:MM)", "02:30"),
            ],
        ),
        "sauvegarde.lancer" => ("Sauvegarde sur les supports branchés.", &[]),
        _ => ("", &[]),
    }
}

fn oui(question: &str) -> Result<bool> {
    let r = demander(&format!("{question} (o/n) : "))?.to_lowercase();
    Ok(r == "o" || r == "oui")
}

fn lancer(nom: &str, o: &Options) -> Result<Value> {
    let a = ACTIONS
        .iter()
        .find(|a| a.nom == nom)
        .ok_or_else(|| anyhow::anyhow!("action absente : {nom}"))?;
    faire(a, o)
}

fn options(v: &[(&str, &str)]) -> Options {
    Options {
        valeurs: v.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect(),
        simuler: false,
    }
}

/// Fait une étape ; faux : la personne a renoncé.
fn faire_etape(cle: &str) -> Result<bool> {
    let (aide, questions) = etape(cle);
    println!("\n{aide}\n");
    if cle == "console.second-administrateur" {
        return Ok(false);
    }
    if cle == "pki.deposer" && oui("Copier maintenant les demandes de certificat sur la clé USB ?")?
    {
        texte(
            &lancer("pki.demandes", &options(&[("dossier", "usb:demandes")]))?,
            "  ",
        );
        println!(
            "Clé USB prête : retirez-la et faites la cérémonie. Reprise avec « sudo barbacane »."
        );
        return Ok(false);
    }
    if cle == "serveur.heure" {
        texte(&lancer(cle, &options(&[]))?, "  ");
    }
    if cle == "sauvegarde.preparer-support" {
        for d in usb::disques()? {
            println!("  {}", d.libelle());
        }
    }
    let mut o = options(&[]);
    for (nom, question, defaut) in questions {
        let invite = if defaut.is_empty() {
            format!("{question} : ")
        } else {
            format!("{question} [{defaut}] : ")
        };
        let r = demander(&invite)?;
        let r = if r.is_empty() {
            (*defaut).to_owned()
        } else {
            r
        };
        if !r.is_empty() {
            o.valeurs.insert((*nom).into(), r);
        } else if cle == "serveur.heure" {
            o.valeurs.insert("verifiee".into(), String::new());
        } else {
            return Ok(false);
        }
    }
    // Ce qui efface ou change plusieurs réglages est d'abord montré.
    match cle {
        "sauvegarde.preparer-support" => {
            o.simuler = true;
            println!("  {}", en_ligne(&lancer(cle, &o)?));
            let d = o.valeurs["disque"].clone();
            if demander(&format!("Retapez {d} pour l'effacer : "))? != d {
                return Ok(false);
            }
            o.simuler = false;
            o.valeurs.insert("confirmer".into(), d);
        }
        "configuration.appliquer" => {
            let v = lancer("configuration.verifier", &o)?;
            texte(&v, "  ");
            if !oui("Appliquer ces changements ?")? {
                return Ok(false);
            }
            o.valeurs
                .insert("confirmer".into(), en_ligne(&v["confirmer"]));
        }
        "prereglage.appliquer" => {
            texte(&lancer("prereglage.apercu", &o)?, "  ");
            if !oui("Appliquer ce préréglage ?")? {
                return Ok(false);
            }
        }
        _ => {}
    }
    texte(&lancer(cle, &o)?, "  ");
    Ok(true)
}

pub fn ouvrir() -> Result<()> {
    exiger_terminal()?;
    let mut passees: Vec<&str> = Vec::new();
    loop {
        let v = etat::etapes()?;
        println!("\n  BARBACANE, mise en service du serveur\n");
        for (i, e) in v.iter().enumerate() {
            println!(
                "  {:>2}. [{}] {}",
                i + 1,
                if e.fait { "x" } else { " " },
                e.titre
            );
        }
        let Some(e) = v.iter().find(|e| !e.fait && !passees.contains(&e.cle)) else {
            println!(
                "\n  {}\n  Toutes les actions : sudo barbacane chercher",
                if v.iter().all(|e| e.fait) {
                    "Tout est fait."
                } else {
                    "Le reste se fait plus tard : relancez « sudo barbacane »."
                }
            );
            return Ok(());
        };
        println!("\n  Étape suivante : {}", e.titre);
        let r = demander("  Entrée : la faire   numéro : une autre   p : passer   q : quitter > ")?;
        let choisie = match r.as_str() {
            "" => e,
            "p" => {
                passees.push(e.cle);
                continue;
            }
            "q" => return Ok(()),
            n => match n
                .parse::<usize>()
                .ok()
                .and_then(|n| v.get(n.wrapping_sub(1)))
            {
                Some(e) => e,
                None => continue,
            },
        };
        let suite = match faire_etape(choisie.cle) {
            Ok(true) => "Fait.".to_owned(),
            Ok(false) => {
                passees.push(choisie.cle);
                "Étape laissée pour plus tard.".to_owned()
            }
            Err(x) => format!("Non fait : {x:#}"),
        };
        println!("\n  {suite}");
        demander("  Entrée pour continuer ")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Chaque question vise une option de l'action, et rien d'obligatoire n'est oublié.
    #[test]
    fn questions_et_actions() {
        for nom in etat::CLES_ETAPES {
            let (aide, q) = etape(nom);
            assert!(!aide.is_empty(), "{nom} sans aide");
            assert!(aide.lines().all(|l| l.chars().count() <= 100), "{nom}");
            let Some(a) = ACTIONS.iter().find(|a| a.nom == *nom) else {
                assert_eq!(*nom, "console.second-administrateur");
                continue;
            };
            for (o, _, _) in q {
                assert!(a.options.iter().any(|x| x.nom == *o), "{nom} --{o}");
            }
            for o in a.options.iter().filter(|o| o.obligatoire) {
                assert!(q.iter().any(|(n, _, _)| *n == o.nom), "{nom} --{}", o.nom);
            }
        }
    }
}
