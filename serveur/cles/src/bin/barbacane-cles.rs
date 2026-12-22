//! Service et outil des clés du serveur (`docs/suite/cles-tpm.md`).
//!
//! ```text
//! barbacane-cles servir CONFIG                     service (compte barbacane-cles, systemd)
//! barbacane-cles initialiser CONFIG [CLÉ…]         crée les clés absentes (TPM) ; toutes par défaut
//! barbacane-cles importer CONFIG CLÉ FICHIER [--garder]   reprend une clé PEM ou un secret de 32 octets
//!                                                  (2.3.0, PKI de test) puis EFFACE le fichier
//! barbacane-cles reprendre-crl CONFIG bornes|administrateurs CRL.pem   révocations déjà publiées
//! barbacane-cles etat CONFIG                       clés présentes (nature, origine, empreinte)
//! barbacane-cles demande CONFIG CLÉ CN [NOM…]      demande de certificat (cérémonie) ; par le service,
//!                                                  ou directement si le service est arrêté (installation)
//! barbacane-cles publique CONFIG CLÉ               clé publique PEM (idem)
//! barbacane-cles crl CONFIG bornes|administrateurs  nouvelle CRL (PEM), socket « console » (barbacane-svc)
//! barbacane-cles administrateur CONFIG IDENT JOURS CLÉ_PUBLIQUE.pem   certificat d'administrateur
//!                                                  (premier compte, socket « console », barbacane-svc)
//! barbacane-cles appel SOCKET JSON                 requête brute sur une socket (preuves : refus par rôle)
//! barbacane-cles essai-emission SOCKET CSR.pem     demande d'émission d'un certificat de borne
//!                                                  « essai » (preuve : refusée sur la socket « passerelle »)
//! barbacane-cles signer CONFIG CLÉ FICHIER         signature DER (audit, sauvegarde), par le service
//! ```
#![forbid(unsafe_code)]

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use barbacane_cles::ac::EtatCrl;
use barbacane_cles::magasin::{CLES, Magasin, Usage, usage};
use barbacane_cles::service::{Config, Mode, Role, Service, ecouter};
use barbacane_cles::{Client, QuelleCa, effacer_fichier};

const USAGE: &str = "usage : barbacane-cles (servir CONFIG | initialiser CONFIG [CLÉ…] | importer CONFIG CLÉ FICHIER [--garder] | reprendre-crl CONFIG bornes|administrateurs CRL.pem | etat CONFIG | demande CONFIG CLÉ CN [NOM…] | publique CONFIG CLÉ | signer CONFIG CLÉ FICHIER | crl CONFIG bornes|administrateurs | administrateur CONFIG IDENT JOURS CLÉ_PUBLIQUE.pem | appel SOCKET JSON | essai-emission SOCKET CSR.pem)";

/// Service joignable ? Sinon (installation, service arrêté) : magasin ouvert directement.
fn service_actif(c: &Config) -> bool {
    std::os::unix::net::UnixStream::connect(c.socket(Role::Racine)).is_ok()
}

fn quelle(ca: &str) -> Result<QuelleCa> {
    Ok(match ca {
        "bornes" => QuelleCa::Bornes,
        "administrateurs" => QuelleCa::Administrateurs,
        _ => bail!("{USAGE}"),
    })
}

/// PEM « PUBLIC KEY » → SubjectPublicKeyInfo DER.
fn depem_publique(texte: &str) -> Result<Vec<u8>> {
    let b: String = texte
        .lines()
        .skip_while(|l| l.trim() != "-----BEGIN PUBLIC KEY-----")
        .skip(1)
        .take_while(|l| l.trim() != "-----END PUBLIC KEY-----")
        .collect();
    Ok(data_encoding::BASE64.decode(b.trim().as_bytes())?)
}

fn pem(etiquette: &str, der: &[u8]) -> String {
    let b = data_encoding::BASE64.encode(der);
    let mut s = format!("-----BEGIN {etiquette}-----\n");
    for l in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(l).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(&format!("-----END {etiquette}-----\n"));
    s
}

/// Magasin ouvert directement par l'outil (installation, état) : dossier de travail PROPRE à ce
/// processus, jamais celui du service (ses contextes ne sont pas touchés).
fn magasin(c: &Config) -> Result<Magasin> {
    let mut c = c.clone();
    c.travail = std::env::temp_dir().join(format!("barbacane-cles-outil-{}", std::process::id()));
    Magasin::ouvrir(&c.magasin, c.moteur()?)
}

fn executer(args: &[String]) -> Result<ExitCode> {
    match args {
        [c, conf] if c == "servir" => {
            let config = Config::lire(Path::new(conf))?;
            if config.mode == Mode::Test {
                eprintln!(
                    "barbacane-cles : MODE TEST{} : certificats de la PKI de TEST acceptés",
                    if config.tcti.is_none() {
                        " SANS TPM (clés en clair, essais seulement)"
                    } else {
                        ""
                    }
                );
            }
            let s = Arc::new(Service::nouveau(config)?);
            let etat = s.magasin.etat()?;
            eprintln!(
                "barbacane-cles : prêt ({} clé(s) : {})",
                etat.len(),
                etat.iter()
                    .map(|d| format!("{}={:?}", d.nom, d.nature))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            for f in ecouter(s)? {
                let _ = f.join();
            }
        }
        [c, conf, cles @ ..] if c == "initialiser" => {
            let config = Config::lire(Path::new(conf))?;
            let m = magasin(&config)?;
            let noms: Vec<&str> = if cles.is_empty() {
                CLES.iter().map(|(n, _)| *n).collect()
            } else {
                cles.iter().map(String::as_str).collect()
            };
            for n in noms {
                usage(n)?;
                if m.fiche_presente(n) {
                    println!("{n} : déjà présente");
                    continue;
                }
                let d = m.creer(n, false)?;
                println!(
                    "{n} : créée ({:?}, {:?}){}",
                    d.nature,
                    d.origine,
                    d.empreinte
                        .map(|e| format!(", empreinte {e}"))
                        .unwrap_or_default()
                );
            }
        }
        [c, conf, cle, fichier, reste @ ..] if c == "importer" => {
            let garder = match reste {
                [] => false,
                [g] if g == "--garder" => true,
                _ => bail!("{USAGE}"),
            };
            let config = Config::lire(Path::new(conf))?;
            let m = magasin(&config)?;
            let f = Path::new(fichier);
            let d = match usage(cle)? {
                Usage::Secret => m.importer_secret(cle, &std::fs::read(f)?)?,
                Usage::Signature(_) => m.importer_cle(cle, &std::fs::read_to_string(f)?)?,
                Usage::Echange => {
                    bail!("« {cle} » : clé d'échange née dans le TPM, jamais importée")
                }
            };
            if !garder {
                effacer_fichier(f).with_context(|| format!("effacement de {fichier}"))?;
            }
            println!(
                "{cle} : reprise ({:?}){}{}",
                d.nature,
                d.empreinte
                    .map(|e| format!(", empreinte {e}"))
                    .unwrap_or_default(),
                if garder { "" } else { ", fichier effacé" }
            );
        }
        [c, conf, ca, crl] if c == "reprendre-crl" => {
            let config = Config::lire(Path::new(conf))?;
            let q = quelle(ca)?;
            let etat = EtatCrl::depuis_crl(&std::fs::read(crl)?)?;
            let n = etat.entrees.len();
            let s = Service::nouveau(config)?;
            s.reprendre_crl(q, &etat)?;
            println!("CRL {ca} reprise : n° {}, {n} révocation(s)", etat.numero);
        }
        [c, conf] if c == "etat" => {
            let config = Config::lire(Path::new(conf))?;
            let m = magasin(&config)?;
            println!(
                "mode {} ; moteur {}",
                config.mode.nom(),
                if m.avec_tpm() { "tpm" } else { "fichiers" }
            );
            for d in m.etat()? {
                println!(
                    "{}\t{:?}\t{:?}\t{}",
                    d.nom,
                    d.nature,
                    d.origine,
                    d.empreinte.unwrap_or_else(|| "(secret)".into())
                );
            }
        }
        [c, conf, cle, cn, noms @ ..] if c == "demande" => {
            let config = Config::lire(Path::new(conf))?;
            let pem = if service_actif(&config) {
                Client::new(&config.socket(Role::Racine)).demande(cle, cn, noms)?
            } else {
                barbacane_cles::service::construire_demande(
                    &Arc::new(magasin(&config)?),
                    cle,
                    cn,
                    noms,
                )?
            };
            print!("{pem}");
        }
        [c, conf, cle] if c == "publique" => {
            let config = Config::lire(Path::new(conf))?;
            let spki = if service_actif(&config) {
                Client::new(&config.socket(Role::Racine)).publique(cle)?
            } else {
                magasin(&config)?.publique(cle)?
            };
            print!("{}", pem("PUBLIC KEY", &spki));
        }
        [c, conf, ca] if c == "crl" => {
            let config = Config::lire(Path::new(conf))?;
            print!(
                "{}",
                Client::new(&config.socket(Role::Console)).crl(quelle(ca)?, &[], 0)?
            );
        }
        [c, conf, ident, jours, publique] if c == "administrateur" => {
            let config = Config::lire(Path::new(conf))?;
            let spki = depem_publique(&std::fs::read_to_string(publique)?)?;
            let cert = Client::new(&config.socket(Role::Console)).emettre_administrateur(
                &spki,
                ident,
                jours.parse().context("JOURS : entier attendu")?,
            )?;
            print!("{}", cert.pem);
        }
        [c, conf, cle, fichier] if c == "signer" => {
            let config = Config::lire(Path::new(conf))?;
            let sig =
                Client::new(&config.socket(Role::Racine)).signer(cle, &std::fs::read(fichier)?)?;
            std::io::stdout().write_all(&sig)?;
        }
        [c, socket, csr] if c == "essai-emission" => {
            let cert = Client::new(Path::new(socket)).emettre_borne(
                &std::fs::read_to_string(csr)?,
                "essai",
                "essai",
                "00000000-0000-4000-8000-000000000000",
            )?;
            print!("{}", cert.pem);
        }
        [c, socket, json] if c == "appel" => {
            let r: barbacane_cles::protocole::Requete =
                serde_json::from_str(json).context("requête JSON")?;
            let mut s = std::os::unix::net::UnixStream::connect(socket)
                .with_context(|| format!("socket {socket}"))?;
            barbacane_cles::protocole::ecrire(&mut s, &r)?;
            let rep: barbacane_cles::protocole::Reponse = barbacane_cles::protocole::lire(&mut s)?;
            println!("{}", serde_json::to_string(&rep)?);
            if matches!(rep, barbacane_cles::protocole::Reponse::Erreur { .. }) {
                return Ok(ExitCode::from(1));
            }
        }
        _ => {
            eprintln!("{USAGE}");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = executer(&args);
    let _ = std::fs::remove_dir_all(
        std::env::temp_dir().join(format!("barbacane-cles-outil-{}", std::process::id())),
    );
    match r {
        Ok(c) => c,
        Err(e) => {
            eprintln!("barbacane-cles : ÉCHEC : {e:#}");
            ExitCode::FAILURE
        }
    }
}
