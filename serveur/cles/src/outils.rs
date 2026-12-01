//! Petits outils (aléa, empreintes, temps, écriture atomique).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ring::rand::{SecureRandom, SystemRandom};

/// Octets aléatoires du système ; panique sans aléa (rien de sûr n'est possible).
pub fn aleatoire<const N: usize>() -> [u8; N] {
    let mut o = [0u8; N];
    SystemRandom::new()
        .fill(&mut o)
        .expect("aléa du système indisponible");
    o
}

pub fn sha256_hex(octets: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, octets))
}

/// Numéro de série normalisé : hexadécimal minuscule sans octet nul de tête.
pub fn serie_hex(brut: &[u8]) -> String {
    let debut = brut
        .iter()
        .position(|o| *o != 0)
        .unwrap_or(brut.len().saturating_sub(1));
    hex::encode(&brut[debut..])
}

pub fn maintenant() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Écriture atomique (fichier temporaire 0600, fsync, renommage, fsync du dossier).
pub fn ecrire_atomique(chemin: &Path, octets: &[u8]) -> Result<()> {
    let dossier = chemin.parent().context("chemin sans dossier")?;
    let tmp = dossier.join(format!(
        ".{}.{}.tmp",
        chemin.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
        hex::encode(aleatoire::<6>())
    ));
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("création de {}", tmp.display()))?;
        f.write_all(octets)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, chemin).with_context(|| format!("écriture de {}", chemin.display()))?;
    std::fs::File::open(dossier)?.sync_all()?;
    Ok(())
}

/// Signature ECDSA DER → format fixe r‖s (`taille` octets par entier), celui du journal d'audit.
pub fn der_vers_fixe(der: &[u8], taille: usize) -> anyhow::Result<Vec<u8>> {
    use x509_parser::der_parser::ber::BerObjectContent;
    let (reste, o) = x509_parser::der_parser::der::parse_der(der)
        .map_err(|_| anyhow::anyhow!("signature DER illisible"))?;
    if !reste.is_empty() {
        anyhow::bail!("signature DER : octets en trop");
    }
    let BerObjectContent::Sequence(v) = o.content else {
        anyhow::bail!("signature DER : séquence attendue");
    };
    if v.len() != 2 {
        anyhow::bail!("signature DER : deux entiers attendus");
    }
    let mut sortie = Vec::with_capacity(2 * taille);
    for e in v {
        let octets = e
            .as_slice()
            .map_err(|_| anyhow::anyhow!("signature DER : entier"))?;
        let octets = match octets.iter().position(|b| *b != 0) {
            Some(p) => &octets[p..],
            None => &[][..],
        };
        if octets.len() > taille {
            anyhow::bail!("signature DER : entier trop long");
        }
        sortie.extend(std::iter::repeat_n(0u8, taille - octets.len()));
        sortie.extend_from_slice(octets);
    }
    Ok(sortie)
}
