//! Clés du serveur Barbacane dans le TPM 2.0 (v2.4.0, `docs/suite/cles-tpm.md`).
//!
//! - [`tpm`] : outils `tpm2-tools` (TPM générique, gestionnaire de ressources du noyau) ;
//! - [`magasin`] : fiches des clés (blocs du TPM, jamais de clé privée en clair en production) ;
//! - [`ac`] : CA émettrices (bornes, administrateurs), profils fixés, CRL qui ne fait que grossir ;
//! - [`secrets`] : pseudonymes, PIN Argon2id poivrés, enveloppes de quarantaine ;
//! - [`service`] / [`client`] : le service `barbacane-cles` (seul utilisateur du TPM) et ses
//!   appelants (passerelle, Console, exportateur Syslog, outils root).
#![forbid(unsafe_code)]

pub mod ac;
pub mod client;
pub mod magasin;
pub mod outils;
pub mod protocole;
pub mod secrets;
pub mod service;
pub mod tpm;

pub use client::Client;
pub use protocole::QuelleCa;
pub use service::{Mode, Role};

/// Effacement d'un fichier de clé de la 2.3.0 après sa reprise : réécrit (zéros puis aléa,
/// synchronisés), tronqué puis supprimé. Limite (documentée) : sur un système de fichiers
/// journalisé ou un disque SSD, d'anciennes copies peuvent subsister dans des blocs libérés ;
/// elles restent sous le chiffrement LUKS2 du disque.
pub fn effacer_fichier(chemin: &std::path::Path) -> anyhow::Result<()> {
    use std::io::{Seek, Write};
    let n = std::fs::metadata(chemin)?.len() as usize;
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(chemin)?;
        f.write_all(&vec![0u8; n])?;
        f.sync_all()?;
        f.rewind()?;
        let mut alea = vec![0u8; n];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut alea)
            .map_err(|_| anyhow::anyhow!("aléa"))?;
        f.write_all(&alea)?;
        f.sync_all()?;
        f.set_len(0)?;
        f.sync_all()?;
    }
    std::fs::remove_file(chemin)?;
    if let Some(d) = chemin.parent() {
        std::fs::File::open(d)?.sync_all()?;
    }
    Ok(())
}
