//! `barbacane-agent [FICHIER_DE_CONFIGURATION]` (défaut : `/etc/barbacane/agent.toml`).
//!
//! Outils du service root `barbacane-secours` (v2.5.0, clé de secours du disque ; aucune
//! entrée réseau, sortie sur la sortie standard) :
//! - `barbacane-agent verifier-cle-secours CONFIG DEMANDE` : vérifie la clé d'échange remise
//!   par le serveur (chaîne sous la CA épinglée, attestation) et affiche sa clé publique (hex) ;
//! - `barbacane-agent sceller-secours CLÉ_HEX UUID_LUKS` : lit la sortie de
//!   `systemd-cryptenroll --recovery-key` sur l'entrée standard, affiche le dépôt chiffré ;
//! - `barbacane-agent depot-non-chiffre` : dépôt « disque NON chiffré ».
//!
//! Boucle sans fin : un cycle (jeton, demande, retrait, renouvellement, battement), puis
//! attente. Toute erreur est publiée dans `etat.json` ; seule une configuration invalide
//! (CA non conforme à l'empreinte épinglée, schéma faux) empêche de démarrer.
#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::Result;
use barbacane_agent::Agent;
use barbacane_agent::coffre::CoffreFichier;
use barbacane_agent::config::Config;

fn outil(args: &[String]) -> Result<bool> {
    use barbacane_agent::secours;
    use std::io::Read;
    let maintenant = barbacane_agent::maintenant();
    match args {
        [c, conf, demande] if c == "verifier-cle-secours" => {
            let config = Config::lire(std::path::Path::new(conf))?;
            let o = std::fs::read(demande)?;
            anyhow::ensure!(o.len() as u64 <= secours::TAILLE_MAX, "demande trop grosse");
            let spki = secours::verifier_cle(&config, &o, rustls::pki_types::UnixTime::now())?;
            println!("{}", hex::encode(spki));
        }
        [c, spki, luks] if c == "sceller-secours" => {
            let mut sortie = zeroize::Zeroizing::new(String::new());
            std::io::stdin().take(4096).read_to_string(&mut sortie)?;
            let d = secours::sceller_depot(&hex::decode(spki)?, luks, &sortie, maintenant)?;
            println!("{}", serde_json::to_string(&d)?);
        }
        [c] if c == "depot-non-chiffre" => {
            println!(
                "{}",
                serde_json::to_string(&secours::depot_non_chiffre(maintenant))?
            );
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if outil(&args)? {
        return Ok(());
    }
    let chemin: PathBuf = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| "/etc/barbacane/agent.toml".into());
    let config = Config::lire(&chemin)?;
    let coffre = CoffreFichier::nouveau(&config.etat);
    eprintln!(
        "agent : serveur {} (enrôlement {}, service {}), CA serveur épinglée {}",
        config.adresse, config.port_enrolement, config.port_service, config.empreinte_ca_serveur
    );
    // Relais des vérifications d'utilisateurs (admind → serveur), sur son propre fil : un
    // échec de la socket n'arrête pas l'agent (la borne fonctionne alors comme la v1).
    let relais = barbacane_agent::utilisateurs::Relais::nouveau(
        &config,
        CoffreFichier::nouveau(&config.etat),
    )?;
    let execution = config.execution.clone();
    std::thread::spawn(move || {
        if let Err(e) = relais.servir(&execution) {
            eprintln!("agent : relais utilisateurs indisponible : {e:#}");
        }
    });
    let mut agent = Agent::nouveau(config, coffre)?;
    loop {
        let attente = agent.cycle();
        std::thread::sleep(attente);
    }
}
