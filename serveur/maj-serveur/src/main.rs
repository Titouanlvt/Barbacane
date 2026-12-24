//! `barbacane-maj-serveur` : mises à jour signées du serveur, hors ligne (`docs/suite/maj-serveur.md`).

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, bail};
use barbacane_maj_serveur::{Issue, Serveur};

const USAGE: &str = "usage : barbacane-maj-serveur (root)
  verifier PAQUET.bms       contrôle le paquet et sa signature, sans rien changer
  manifeste PAQUET.bms      mêmes contrôles, manifeste du paquet en JSON
  appliquer PAQUET.bms      met le serveur à jour ; retour automatique en cas d'échec
  revenir --confirmer [--restaurer-donnees]   revient à la version précédente
  etat                      versions installée et précédente
  cle FICHIER.pub           pose la première clé publique des mises à jour du serveur
  reprendre                 (démarrage) annule une opération interrompue";

fn executer(args: &[&str]) -> Result<()> {
    // Racine de substitution : essais seulement (jamais d'effet sur le système réel).
    let racine = std::env::var_os("BARBACANE_RACINE_ESSAI").unwrap_or_else(|| "/".into());
    if racine == "/" {
        // SAFETY : geteuid n'a ni argument ni échec.
        if unsafe { libc::geteuid() } != 0 {
            bail!("à lancer avec sudo");
        }
        if Path::new("/etc/pve").exists() {
            bail!("REFUS : hôte Proxmox VE");
        }
        if !Path::new("/etc/barbacane-serveur/serveur.conf").is_file() {
            bail!("pas un serveur Barbacane");
        }
    }
    let s = Serveur::new(racine);
    match args {
        ["verifier", p] => {
            let m = s.verifier(Path::new(p))?;
            println!(
                "Paquet authentique : serveur {} (version {}, du {}), {} fichier(s) ; s'installe à partir de la {}.",
                m.logiciel,
                m.version,
                m.date,
                m.fichiers.len(),
                m.depuis_min
            );
        }
        ["manifeste", p] => {
            let m = s.verifier(Path::new(p))?;
            println!("{}", serde_json::to_string(&m)?);
        }
        ["appliquer", p] => {
            let Issue::Appliquee {
                version,
                redemarrer,
            } = s.appliquer(Path::new(p))?;
            println!("Serveur à jour (version {version}).");
            if redemarrer {
                println!(
                    "REDÉMARRER le serveur pour terminer (noyau ou bibliothèques) : sudo reboot"
                );
            }
        }
        ["revenir", "--confirmer", reste @ ..]
            if reste.is_empty() || *reste == ["--restaurer-donnees"] =>
        {
            println!("Serveur revenu à la {}.", s.revenir(!reste.is_empty())?);
            println!("Les paquets Debian mis à jour restent à leur nouvelle version.");
        }
        ["etat"] => {
            let e = s.etat()?;
            println!("logiciel : {}", e.logiciel);
            match e.version {
                0 => println!("mise à jour : aucune depuis l'installation"),
                v => println!("mise à jour : version {v}"),
            }
            match &e.precedente {
                Some(p) => println!(
                    "retour possible : {}{}",
                    p.logiciel,
                    if p.donnees_lisibles {
                        " (données gardées)"
                    } else {
                        " (données du jour de la mise à jour)"
                    }
                ),
                None => println!("retour possible : non"),
            }
            if s.interrompue()? {
                println!(
                    "ALERTE : opération interrompue, lancer « barbacane-maj-serveur reprendre »"
                );
            }
        }
        ["cle", f] => {
            s.deposer_cle(Path::new(f))?;
            println!("Clé des mises à jour du serveur posée.");
        }
        ["reprendre"] => {
            if !s.reprendre()? {
                println!("Aucune opération interrompue.");
            }
        }
        _ => bail!(USAGE),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match executer(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("barbacane-maj-serveur : {e:#}");
            ExitCode::FAILURE
        }
    }
}
