//! Exports signés et chaînés (`docs/suite/export-signe.md`).
//!
//! Chaque borne crée sa clé Ed25519, qui ne la quitte jamais. Un export porte un manifeste (format
//! de `sha256sum -c`) : numéro, empreinte du manifeste précédent, empreinte de chaque fichier. Il
//! est signé au format minisign : vérifiable sans Barbacane.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD};
use blake2::{Blake2b512, Digest};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::Sha256;

use crate::Ctx;

/// Graine de la clé privée (32 octets, 0600).
const CLE: &str = "signature-export.cle";
pub const MANIFESTE: &str = "manifeste.sha256";
pub const PUBLIQUE: &str = "borne.pub";

pub struct Cle(Ed25519KeyPair);

fn paire(graine: &[u8]) -> Result<Cle> {
    Ed25519KeyPair::from_seed_unchecked(graine)
        .map(Cle)
        .map_err(|e| anyhow!("clé de signature des exports : {e}"))
}

impl Cle {
    fn publique(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    /// Affichée sur la borne, à comparer à celle de l'export : 32 chiffres hexadécimaux.
    pub fn empreinte(&self) -> String {
        let h = hex::encode_upper(&Sha256::digest(self.publique())[..16]);
        let groupes: Vec<_> = (0..8).map(|i| &h[i * 4..i * 4 + 4]).collect();
        groupes.join("-")
    }

    /// Numéro de clé de minisign : 8 octets libres.
    fn numero(&self) -> [u8; 8] {
        let mut n = [0; 8];
        n.copy_from_slice(&Sha256::digest(self.publique())[..8]);
        n
    }

    pub fn publique_minisign(&self) -> String {
        let o = [b"Ed".as_slice(), &self.numero(), self.publique()].concat();
        format!(
            "untrusted comment: borne Barbacane {}\n{}\n",
            self.empreinte(),
            STANDARD.encode(o)
        )
    }

    pub fn signer(&self, message: &[u8], commentaire: &str) -> String {
        let s = self.0.sign(&Blake2b512::digest(message));
        let globale = self.0.sign(&[s.as_ref(), commentaire.as_bytes()].concat());
        format!(
            "untrusted comment: export d'une borne Barbacane\n{}\ntrusted comment: {commentaire}\n{}\n",
            STANDARD.encode([b"ED".as_slice(), &self.numero(), s.as_ref()].concat()),
            STANDARD.encode(globale)
        )
    }
}

impl Ctx {
    /// Clé de la borne, si elle existe et se lit.
    pub fn cle_export(&self) -> Option<Cle> {
        paire(&std::fs::read(self.path(CLE)).ok()?).ok()
    }

    /// Clé de la borne, créée au premier besoin. Une clé abîmée est remplacée (nouvelle empreinte) :
    /// ne plus pouvoir exporter ferait perdre des journaux.
    pub fn creer_cle_export(&self) -> Result<Cle> {
        if let Some(c) = self.cle_export() {
            return Ok(c);
        }
        let mut graine = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(graine.as_mut()).map_err(|e| anyhow!("{e}"))?;
        std::fs::create_dir_all(&self.conf.state_dir)?;
        let tmp = self.path(".signature-export.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(graine.as_ref())?;
        f.sync_all()?;
        std::fs::rename(&tmp, self.path(CLE)).context("clé de signature des exports")?;
        let c = paire(graine.as_ref())?;
        log::warn!(
            "nouvelle clé de signature des exports, empreinte {}",
            c.empreinte()
        );
        Ok(c)
    }

    /// Écrit la clé publique, le manifeste et sa signature dans l'export `out`, déjà complet.
    /// Renvoie l'empreinte du manifeste, que l'export suivant citera.
    pub fn signer_export(
        &self,
        out: &Path,
        numero: u64,
        precedent: Option<&str>,
    ) -> Result<String> {
        let cle = self.creer_cle_export()?;
        let mut fichiers = Vec::new();
        lister(out, "", &mut fichiers)?;
        fichiers.sort();
        let mut m = format!(
            "# Barbacane, export signé, format 1\n# borne {}\n# numero {numero}\n# date {}\n# precedent {}\n",
            cle.empreinte(),
            jiff::Timestamp::now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            precedent.unwrap_or("aucun")
        );
        for n in fichiers {
            let mut h = Sha256::new();
            std::io::copy(
                &mut std::fs::File::open(out.join(&n))?,
                &mut HachageEcrit(&mut h),
            )?;
            m += &format!("{}  {n}\n", hex::encode(h.finalize()));
        }
        std::fs::write(out.join(PUBLIQUE), cle.publique_minisign())?;
        std::fs::write(out.join(MANIFESTE), &m)?;
        std::fs::write(
            out.join(format!("{MANIFESTE}.minisig")),
            cle.signer(m.as_bytes(), &format!("export {numero}")),
        )?;
        Ok(hex::encode(Sha256::digest(m)))
    }
}

struct HachageEcrit<'a>(&'a mut Sha256);

impl Write for HachageEcrit<'_> {
    fn write(&mut self, o: &[u8]) -> std::io::Result<usize> {
        self.0.update(o);
        Ok(o.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn lister(d: &Path, prefixe: &str, v: &mut Vec<String>) -> Result<()> {
    for e in std::fs::read_dir(d)? {
        let e = e?;
        let n = format!("{prefixe}{}", e.file_name().to_string_lossy());
        if e.file_type()?.is_dir() {
            lister(&e.path(), &format!("{n}/"), v)?;
        } else {
            v.push(n);
        }
    }
    Ok(())
}
