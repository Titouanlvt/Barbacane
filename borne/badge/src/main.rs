//! Service `barbacane-badge` : numéro du badge posé sur le lecteur, et rien d'autre
//! (`docs/suite/utilisateurs-borne-autonome.md` §4).
//!
//! Chaque connexion à la socket reçoit l'état en JSON puis est fermée : aucune requête n'est lue.
//! Seul barbacane-admind (root) peut s'y connecter. Le numéro n'est jamais journalisé.

use std::ffi::{CStr, CString};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use pcsc::{Context, Disposition, Protocols, ReaderState, Scope, ShareMode, State};
use serde_json::json;

/// Début du nom PC/SC des lecteurs acceptés : ACR122U (072f:2200) et ACR1252U (072f:223b, 072f:223e).
/// L'espace final écarte l'ACR1252IMP.
const LECTEURS: [&str; 2] = ["ACS ACR122U", "ACS ACR1252 "];
/// « Get Data » de PC/SC partie 3 : numéro (UID) de la carte sans contact.
const LIRE_NUMERO: [u8; 5] = [0xFF, 0xCA, 0, 0, 0];
const ATTENTE: Duration = Duration::from_secs(1);

#[derive(Debug, Default, Clone, PartialEq)]
struct Etat {
    lecteur: bool,
    numero: Option<String>,
    illisible: bool,
    /// Change à chaque pose et à chaque retrait
    pose: u64,
}

fn accepte(nom: &CStr, debuts: &[String]) -> bool {
    let nom = nom.to_string_lossy();
    // Emplacement du module de sécurité de l'ACR1252U : pas un badge.
    !nom.contains("SAM") && debuts.iter().any(|d| nom.starts_with(d.as_str()))
}

/// Réponse de la carte : numéro de 4, 7 ou 10 octets (ISO 14443-3) suivi de 90 00.
fn numero(reponse: &[u8]) -> Option<String> {
    let n = reponse.strip_suffix(&[0x90, 0x00])?;
    ([4, 7, 10].contains(&n.len()) && n.iter().any(|o| *o != 0)).then(|| hex::encode(n))
}

fn lire(ctx: &Context, lecteur: &CStr) -> Result<String> {
    let carte = ctx.connect(lecteur, ShareMode::Shared, Protocols::ANY)?;
    let mut tampon = [0u8; pcsc::MAX_BUFFER_SIZE];
    let r = numero(carte.transmit(&LIRE_NUMERO, &mut tampon)?).context("réponse inattendue");
    let _ = carte.disconnect(Disposition::LeaveCard);
    r
}

fn maintenant() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Suit les lecteurs jusqu'à la première erreur de PC/SC (pcscd arrêté, lecteur débranché).
fn suivre(debuts: &[String], etat: &Mutex<Etat>) -> Result<()> {
    let ctx = Context::establish(Scope::System).context("pcscd")?;
    let mut suivis: Vec<ReaderState> = Vec::new();
    loop {
        let noms: Vec<CString> = ctx
            .list_readers_owned()?
            .into_iter()
            .filter(|n| accepte(n, debuts))
            .collect();
        if !suivis
            .iter()
            .map(ReaderState::name)
            .eq(noms.iter().map(CString::as_c_str))
        {
            log::info!("lecteurs de badge : {noms:?}");
            suivis = noms
                .into_iter()
                .map(|n| ReaderState::new(n, State::UNAWARE))
                .collect();
            *etat.lock().unwrap() = Etat {
                lecteur: !suivis.is_empty(),
                pose: maintenant(),
                ..Default::default()
            };
        }
        if suivis.is_empty() {
            std::thread::sleep(ATTENTE);
            continue;
        }
        match ctx.get_status_change(ATTENTE, &mut suivis) {
            Err(pcsc::Error::Timeout) => continue,
            r => r?,
        }
        for s in &mut suivis {
            let nouveau = s.event_state();
            let change = nouveau.contains(State::CHANGED);
            let present = nouveau.contains(State::PRESENT);
            s.sync_current_state();
            if !change {
                continue;
            }
            // Badge posé de travers ou lecteur occupé : trois essais, tant qu'il est là.
            let lu = present.then(|| {
                (0..3).find_map(|i| {
                    if i > 0 {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    lire(&ctx, s.name())
                        .inspect_err(|e| log::warn!("badge non lu : {e:#}"))
                        .ok()
                })
            });
            *etat.lock().unwrap() = Etat {
                lecteur: true,
                illisible: lu == Some(None),
                numero: lu.flatten(),
                pose: maintenant(),
            };
        }
    }
}

fn main() -> Result<()> {
    env_logger::init();
    let mut socket = "/run/barbacane-badge/badge.sock".to_string();
    let mut debuts = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next().with_context(|| format!("valeur de {a}"))?;
        match a.as_str() {
            "--socket" => socket = v,
            // Essais avec un lecteur simulé
            "--lecteur" => debuts.push(v),
            _ => bail!("option inconnue : {a}"),
        }
    }
    if debuts.is_empty() {
        debuts = LECTEURS.map(String::from).to_vec();
    }
    let _ = std::fs::remove_file(&socket);
    let l = UnixListener::bind(&socket).with_context(|| socket.clone())?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let etat = Arc::new(Mutex::new(Etat::default()));
    let e = etat.clone();
    std::thread::spawn(move || {
        let mut derniere = String::new();
        loop {
            if let Err(x) = suivre(&debuts, &e) {
                *e.lock().unwrap() = Etat::default();
                let x = format!("{x:#}");
                if x != derniere {
                    log::warn!("lecteur de badge : {x}");
                    derniere = x;
                }
            }
            std::thread::sleep(ATTENTE);
        }
    });
    for s in l.incoming() {
        let e = etat.lock().unwrap().clone();
        let r = json!({"lecteur": e.lecteur, "numero": e.numero, "illisible": e.illisible, "pose": e.pose});
        if let Err(x) = s.and_then(|mut s| s.write_all(r.to_string().as_bytes())) {
            log::warn!("réponse : {x}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lecteurs_acceptes() {
        let d = LECTEURS.map(String::from);
        for (nom, attendu) in [
            (c"ACS ACR122U PICC Interface 00 00", true),
            (
                c"ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC] 00 00",
                true,
            ),
            (c"ACS ACR1252 Reader [ACR1252 Reader PICC] 01 00", true),
            (
                c"ACS ACR1252 Dual Reader [ACR1252 Dual Reader SAM] 00 01",
                false,
            ),
            (c"ACS ACR1252IMP 1S CL Reader 00 00", false),
            (c"Virtual PCD 00 00", false),
            (c"QEMU QEMU USB CCID 00 00", false),
        ] {
            assert_eq!(accepte(nom, &d), attendu, "{nom:?}");
        }
    }

    #[test]
    fn reponses_de_la_carte() {
        assert_eq!(numero(&[4, 1, 2, 3, 0x90, 0]).as_deref(), Some("04010203"));
        assert!(numero(&[4, 1, 2, 3, 4, 5, 6, 0x90, 0]).is_some());
        for r in [
            &[][..],
            &[0x90, 0],
            &[0x63, 0],
            &[1, 2, 3, 0x90, 0],
            &[0, 0, 0, 0, 0x90, 0],
            &[4, 1, 2, 3, 0x6A, 0x81],
            &[7; 200],
        ] {
            assert!(numero(r).is_none(), "{r:?}");
        }
    }
}
