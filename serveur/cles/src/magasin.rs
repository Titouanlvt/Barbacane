//! Magasin des clés du serveur (`/var/lib/barbacane-cles`, compte `barbacane-cles` seul).
//!
//! Une fiche JSON par clé. Production (moteur TPM) : la fiche ne contient que des blocs du TPM
//! (chiffrés et authentifiés par la clé primaire, inutilisables ailleurs) et la clé publique ;
//! **aucune clé privée ni aucun secret en clair** (`docs/suite/cles-tpm.md` §2). Le moteur
//! « fichiers » (secrets en clair dans la fiche) n'existe que pour les essais et n'est accepté
//! qu'en mode test explicite (`service::Config`).
//!
//! Choix par clé (justification : `docs/suite/cles-tpm.md` §3) :
//! - signature P-256 (TLS du serveur, client Syslog) : **née dans le TPM** ;
//! - signature P-384 (CA bornes, CA administrateurs, audit, sauvegardes) : née dans le TPM si
//!   celui-ci connaît P-384 (facultative dans le profil PC Client), sinon tirée par le service
//!   et **scellée** sous la clé primaire (descellée en mémoire du service seulement) ;
//! - clés importées (migration 2.3.0) : `tpm2_import` (sans politique de duplication : non
//!   exportables), ou scellées si la courbe manque ;
//! - secrets de 32 octets (poivre des PIN, clé des pseudonymes, clé de quarantaine) : scellés,
//!   descellés en mémoire du service seulement ; les calculs (Argon2id, HMAC, AES-GCM) sont
//!   faits par le service, le secret ne lui sort jamais ;
//! - clé d'échange ECDH P-256 `secours` (v2.5.0, clés de secours des bornes) : **née dans le
//!   TPM**, déchiffrement seulement (`tpm2_ecdhzgen`), jamais exportable.
//!
//! Pas de politique liée aux PCR sur ces objets : le disque qui les porte est déjà scellé au
//! PCR 7 (LUKS2) ; une politique PCR par objet ferait perdre les CA et le poivre à la première
//! mise à jour du micrologiciel, sans protection supplémentaire contre un attaquant root sur
//! le système démarré (qui utilise le TPM dans l'état mesuré attendu).

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::outils::{aleatoire, maintenant};
use crate::tpm::{Blocs, Courbe, Tpm};

/// Usage de chaque nom de clé (liste fermée).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    Signature(Courbe),
    Secret,
    /// Clé d'échange ECDH P-256 (déchiffrement des clés de secours des bornes, v2.5.0).
    Echange,
}

/// Les clés du serveur (2.4.0).
pub const CLES: &[(&str, Usage)] = &[
    ("serveur", Usage::Signature(Courbe::P256)),
    ("ca-bornes", Usage::Signature(Courbe::P384)),
    ("ca-administrateurs", Usage::Signature(Courbe::P384)),
    ("audit", Usage::Signature(Courbe::P384)),
    ("sauvegarde", Usage::Signature(Courbe::P384)),
    ("syslog-client", Usage::Signature(Courbe::P256)),
    ("pseudonyme", Usage::Secret),
    ("poivre-pin", Usage::Secret),
    ("quarantaine", Usage::Secret),
    // v2.5.0 : clés de secours du disque des bornes, chiffrées pour cette clé.
    ("secours", Usage::Echange),
];

pub fn usage(nom: &str) -> Result<Usage> {
    CLES.iter()
        .find(|(n, _)| *n == nom)
        .map(|(_, u)| *u)
        .with_context(|| format!("clé inconnue « {nom} »"))
}

/// Où vit la partie secrète.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Nature {
    /// Clé de signature dans le TPM (née ou importée) : jamais extractible.
    Tpm,
    /// Clé PKCS#8 ou secret scellés sous la clé primaire (descellés en mémoire du service).
    Scellee,
    /// ESSAIS SEULEMENT : en clair dans la fiche.
    Fichier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origine {
    /// Tirée par le TPM (`sensitivedataorigin`).
    NeeDansLeTpm,
    /// Tirée par le service (aléa du système) puis scellée.
    TireeParLeService,
    /// Reprise d'un fichier de la version 2.3.0 (migration).
    Importee,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fiche {
    version: u8,
    nom: String,
    nature: Nature,
    origine: Origine,
    cree_le: u64,
    /// SubjectPublicKeyInfo DER (hex) des clés de signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publique: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tpm_public: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tpm_prive: Option<String>,
    /// ESSAIS SEULEMENT (nature `fichier`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clair: Option<String>,
}

/// Moteur des clés.
pub enum Moteur {
    Tpm(Tpm),
    /// Essais sans TPM (mode test explicite seulement).
    Fichiers,
}

enum Chargee {
    Tpm {
        courbe: Courbe,
        spki: Vec<u8>,
    },
    Logicielle {
        paire: Box<EcdsaKeyPair>,
        spki: Vec<u8>,
    },
    Secret(Zeroizing<[u8; 32]>),
    /// Clé d'échange dans le TPM.
    TpmEchange {
        spki: Vec<u8>,
    },
    /// ESSAIS SEULEMENT (moteur « fichiers ») : clé d'échange PKCS#8 en mémoire ; l'ECDH est
    /// calculé par `openssl pkeyutl -derive` (ring n'a pas d'ECDH à clé statique).
    LogicielleEchange {
        pkcs8: Zeroizing<Vec<u8>>,
        spki: Vec<u8>,
    },
}

/// Description publique d'une clé (`barbacane-cles etat`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DescriptionCle {
    pub nom: String,
    pub nature: Nature,
    pub origine: Origine,
    pub cree_le: u64,
    /// SHA-256 de la clé publique (signature) ; absent pour un secret.
    pub empreinte: Option<String>,
}

pub struct Magasin {
    dossier: PathBuf,
    moteur: Moteur,
    chargees: Mutex<BTreeMap<String, Arc<Chargee>>>,
}

const PREFIXE_P256: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";
const PREFIXE_P384: &str = "3076301006072a8648ce3d020106052b81040022036200";

/// SubjectPublicKeyInfo d'un point non compressé.
pub fn spki(courbe: Courbe, point: &[u8]) -> Vec<u8> {
    let p = match courbe {
        Courbe::P256 => PREFIXE_P256,
        Courbe::P384 => PREFIXE_P384,
    };
    let mut v = hex::decode(p).expect("préfixe");
    v.extend_from_slice(point);
    v
}

/// Point non compressé d'un SubjectPublicKeyInfo P-256/P-384 (contrôle strict).
pub fn point(courbe: Courbe, spki: &[u8]) -> Result<Vec<u8>> {
    let (p, n) = match courbe {
        Courbe::P256 => (PREFIXE_P256, 65),
        Courbe::P384 => (PREFIXE_P384, 97),
    };
    let p = hex::decode(p).expect("préfixe");
    if spki.len() != p.len() + n || !spki.starts_with(&p) || spki[p.len()] != 4 {
        bail!("clé publique inattendue (courbe {courbe:?} attendue)");
    }
    Ok(spki[p.len()..].to_vec())
}

fn alg_ring(c: Courbe) -> &'static ring::signature::EcdsaSigningAlgorithm {
    match c {
        Courbe::P256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
        Courbe::P384 => &ECDSA_P384_SHA384_ASN1_SIGNING,
    }
}

fn condense(c: Courbe, message: &[u8]) -> Vec<u8> {
    let a = match c {
        Courbe::P256 => &ring::digest::SHA256,
        Courbe::P384 => &ring::digest::SHA384,
    };
    ring::digest::digest(a, message).as_ref().to_vec()
}

/// Courbe d'une clé PKCS#8 (DER) ECDSA.
fn courbe_pkcs8(der: &[u8]) -> Result<Courbe> {
    let r = SystemRandom::new();
    if EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der, &r).is_ok() {
        return Ok(Courbe::P256);
    }
    if EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, der, &r).is_ok() {
        return Ok(Courbe::P384);
    }
    bail!("clé PKCS#8 ECDSA P-256 ou P-384 attendue")
}

/// PEM « PRIVATE KEY » (PKCS#8) → DER.
pub fn pkcs8_der(pem: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut dans = false;
    let mut b64 = Zeroizing::new(String::new());
    for l in pem.lines() {
        let l = l.trim();
        if l == "-----BEGIN PRIVATE KEY-----" {
            dans = true;
        } else if l == "-----END PRIVATE KEY-----" {
            if !dans {
                break;
            }
            return Ok(Zeroizing::new(
                data_encoding::BASE64
                    .decode(b64.as_bytes())
                    .context("PEM : base64")?,
            ));
        } else if dans {
            b64.push_str(l);
        }
    }
    bail!("PEM « PRIVATE KEY » (PKCS#8) attendu")
}

fn pem_pkcs8(der: &[u8]) -> Zeroizing<String> {
    let b = Zeroizing::new(data_encoding::BASE64.encode(der));
    let mut s = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
    for morceau in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(morceau).expect("base64"));
        s.push('\n');
    }
    s.push_str("-----END PRIVATE KEY-----\n");
    s
}

impl Magasin {
    pub fn ouvrir(dossier: &Path, moteur: Moteur) -> Result<Magasin> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dossier)
            .with_context(|| format!("magasin {}", dossier.display()))?;
        let m = Magasin {
            dossier: dossier.to_owned(),
            moteur,
            chargees: Mutex::new(BTreeMap::new()),
        };
        for (nom, _) in CLES {
            if m.fiche_presente(nom) {
                m.charger(nom)?;
            }
        }
        Ok(m)
    }

    pub fn avec_tpm(&self) -> bool {
        matches!(self.moteur, Moteur::Tpm(_))
    }

    fn chemin(&self, nom: &str) -> PathBuf {
        self.dossier.join(format!("{nom}.cle"))
    }

    pub fn fiche_presente(&self, nom: &str) -> bool {
        self.chemin(nom).exists()
    }

    fn lire_fiche(&self, nom: &str) -> Result<Fiche> {
        let c = self.chemin(nom);
        let f: Fiche = serde_json::from_slice(
            &std::fs::read(&c).with_context(|| format!("fiche {}", c.display()))?,
        )
        .with_context(|| format!("fiche {} illisible", c.display()))?;
        if f.version != 1 || f.nom != nom {
            bail!("fiche {} incohérente", c.display());
        }
        Ok(f)
    }

    fn ecrire_fiche(&self, f: &Fiche, remplacer: bool) -> Result<()> {
        let c = self.chemin(&f.nom);
        if c.exists() && !remplacer {
            bail!("la clé « {} » existe déjà", f.nom);
        }
        let tmp = self.dossier.join(format!(".{}.tmp", f.nom));
        let _ = std::fs::remove_file(&tmp);
        {
            let mut o = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            o.write_all(&serde_json::to_vec_pretty(f)?)?;
            o.sync_all()?;
        }
        std::fs::rename(&tmp, &c)?;
        std::fs::File::open(&self.dossier)?.sync_all()?;
        Ok(())
    }

    fn blocs(f: &Fiche) -> Result<Blocs> {
        Ok(Blocs {
            public: hex::decode(f.tpm_public.as_deref().context("bloc public absent")?)?,
            prive: hex::decode(f.tpm_prive.as_deref().context("bloc privé absent")?)?,
        })
    }

    fn charger(&self, nom: &str) -> Result<()> {
        let f = self.lire_fiche(nom)?;
        let u = usage(nom)?;
        let chargee = match (f.nature, &self.moteur) {
            (Nature::Fichier, Moteur::Fichiers) => {
                let clair = Zeroizing::new(hex::decode(f.clair.as_deref().context("clair")?)?);
                Self::depuis_clair(u, &clair)?
            }
            (Nature::Fichier, Moteur::Tpm(_)) => {
                bail!("clé « {nom} » en clair dans un magasin de production : refusée")
            }
            (_, Moteur::Fichiers) => {
                bail!("clé « {nom} » du TPM : moteur TPM nécessaire")
            }
            (Nature::Tpm, Moteur::Tpm(tpm)) => {
                let courbe = match u {
                    Usage::Signature(c) => c,
                    Usage::Echange => Courbe::P256,
                    Usage::Secret => {
                        bail!("« {nom} » : un secret ne peut pas être une clé du TPM")
                    }
                };
                tpm.charger(nom, &Self::blocs(&f)?)?;
                let spki = tpm.publique(nom)?;
                point(courbe, &spki)?;
                if f.publique.as_deref() != Some(hex::encode(&spki).as_str()) {
                    bail!("« {nom} » : clé publique du TPM différente de la fiche");
                }
                if u == Usage::Echange {
                    Chargee::TpmEchange { spki }
                } else {
                    Chargee::Tpm { courbe, spki }
                }
            }
            (Nature::Scellee, Moteur::Tpm(tpm)) => {
                tpm.charger(nom, &Self::blocs(&f)?)?;
                let clair = Zeroizing::new(tpm.desceller(nom)?);
                Self::depuis_clair(u, &clair)?
            }
        };
        if let (
            Chargee::Logicielle { spki, .. } | Chargee::LogicielleEchange { spki, .. },
            Some(p),
        ) = (&chargee, &f.publique)
            && hex::encode(spki) != *p
        {
            bail!("« {nom} » : clé publique différente de la fiche");
        }
        self.chargees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(nom.to_owned(), Arc::new(chargee));
        Ok(())
    }

    fn depuis_clair(u: Usage, clair: &[u8]) -> Result<Chargee> {
        Ok(match u {
            Usage::Secret => Chargee::Secret(Zeroizing::new(
                clair
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("secret : 32 octets attendus"))?,
            )),
            Usage::Signature(c) => {
                let paire = EcdsaKeyPair::from_pkcs8(alg_ring(c), clair, &SystemRandom::new())
                    .map_err(|_| anyhow::anyhow!("clé PKCS#8 : courbe inattendue"))?;
                let spki = spki(c, paire.public_key().as_ref());
                Chargee::Logicielle {
                    paire: Box::new(paire),
                    spki,
                }
            }
            Usage::Echange => {
                let paire = EcdsaKeyPair::from_pkcs8(
                    alg_ring(Courbe::P256),
                    clair,
                    &SystemRandom::new(),
                )
                .map_err(|_| anyhow::anyhow!("clé d'échange PKCS#8 : P-256 attendue"))?;
                Chargee::LogicielleEchange {
                    spki: spki(Courbe::P256, paire.public_key().as_ref()),
                    pkcs8: Zeroizing::new(clair.to_vec()),
                }
            }
        })
    }

    fn obtenir(&self, nom: &str) -> Result<Arc<Chargee>> {
        self.chargees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(nom)
            .cloned()
            .with_context(|| format!("clé « {nom} » absente du magasin"))
    }

    pub fn presente(&self, nom: &str) -> bool {
        self.chargees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(nom)
    }

    /// Crée une clé ou un secret (refuse d'écraser sauf `remplacer`). Renvoie sa description.
    pub fn creer(&self, nom: &str, remplacer: bool) -> Result<DescriptionCle> {
        if self.fiche_presente(nom) && !remplacer {
            bail!("la clé « {nom} » existe déjà");
        }
        let u = usage(nom)?;
        let mut f = Fiche {
            version: 1,
            nom: nom.to_owned(),
            nature: Nature::Fichier,
            origine: Origine::TireeParLeService,
            cree_le: maintenant(),
            publique: None,
            tpm_public: None,
            tpm_prive: None,
            clair: None,
        };
        match (&self.moteur, u) {
            (Moteur::Tpm(tpm), Usage::Signature(c)) if tpm.prend_en_charge(c)? => {
                let b = tpm.creer_signature(c)?;
                f.nature = Nature::Tpm;
                f.origine = Origine::NeeDansLeTpm;
                f.tpm_public = Some(hex::encode(&b.public));
                f.tpm_prive = Some(hex::encode(&b.prive));
                tpm.charger(nom, &b)?;
                f.publique = Some(hex::encode(tpm.publique(nom)?));
            }
            (Moteur::Tpm(tpm), Usage::Echange) => {
                // P-256 est obligatoire dans le profil PC Client : jamais de repli scellé.
                let b = tpm.creer_echange()?;
                f.nature = Nature::Tpm;
                f.origine = Origine::NeeDansLeTpm;
                f.tpm_public = Some(hex::encode(&b.public));
                f.tpm_prive = Some(hex::encode(&b.prive));
                tpm.charger(nom, &b)?;
                f.publique = Some(hex::encode(tpm.publique(nom)?));
            }
            (moteur, u) => {
                let clair: Zeroizing<Vec<u8>> = match u {
                    Usage::Secret => Zeroizing::new(aleatoire::<32>().to_vec()),
                    Usage::Echange => Zeroizing::new(
                        EcdsaKeyPair::generate_pkcs8(alg_ring(Courbe::P256), &SystemRandom::new())
                            .map_err(|_| anyhow::anyhow!("génération"))?
                            .as_ref()
                            .to_vec(),
                    ),
                    Usage::Signature(c) => Zeroizing::new(
                        EcdsaKeyPair::generate_pkcs8(alg_ring(c), &SystemRandom::new())
                            .map_err(|_| anyhow::anyhow!("génération"))?
                            .as_ref()
                            .to_vec(),
                    ),
                };
                self.remplir_clair(&mut f, moteur, u, &clair)?;
            }
        }
        self.ecrire_fiche(&f, remplacer)?;
        self.charger(nom)?;
        self.decrire(nom)
    }

    fn remplir_clair(&self, f: &mut Fiche, moteur: &Moteur, u: Usage, clair: &[u8]) -> Result<()> {
        match Self::depuis_clair(u, clair)? {
            Chargee::Logicielle { spki, .. } | Chargee::LogicielleEchange { spki, .. } => {
                f.publique = Some(hex::encode(spki))
            }
            _ => (),
        }
        match moteur {
            Moteur::Tpm(tpm) => {
                let b = tpm.sceller(clair)?;
                f.nature = Nature::Scellee;
                f.tpm_public = Some(hex::encode(&b.public));
                f.tpm_prive = Some(hex::encode(&b.prive));
            }
            Moteur::Fichiers => {
                f.nature = Nature::Fichier;
                f.clair = Some(hex::encode(clair));
            }
        }
        Ok(())
    }

    /// Reprend une clé privée PEM (PKCS#8) d'un fichier de la 2.3.0 : importée dans le TPM si
    /// la courbe y est prise en charge, sinon scellée.
    pub fn importer_cle(&self, nom: &str, pem: &str) -> Result<DescriptionCle> {
        let Usage::Signature(attendue) = usage(nom)? else {
            bail!("« {nom} » n'est pas une clé de signature");
        };
        if self.fiche_presente(nom) {
            bail!("la clé « {nom} » existe déjà");
        }
        let der = pkcs8_der(pem)?;
        let c = courbe_pkcs8(&der)?;
        if c != attendue {
            bail!("« {nom} » : courbe {c:?} au lieu de {attendue:?} (D6)");
        }
        let mut f = Fiche {
            version: 1,
            nom: nom.to_owned(),
            nature: Nature::Fichier,
            origine: Origine::Importee,
            cree_le: maintenant(),
            publique: None,
            tpm_public: None,
            tpm_prive: None,
            clair: None,
        };
        match &self.moteur {
            Moteur::Tpm(tpm) if tpm.prend_en_charge(c)? => {
                let Chargee::Logicielle { spki, .. } =
                    Self::depuis_clair(Usage::Signature(c), &der)?
                else {
                    unreachable!()
                };
                // Réécrit en PEM PKCS#8 canonique pour tpm2_import.
                let b = tpm.importer_signature(pem_pkcs8(&der).as_bytes())?;
                tpm.charger(nom, &b)?;
                if tpm.publique(nom)? != spki {
                    bail!("« {nom} » : clé importée différente de l'originale");
                }
                f.nature = Nature::Tpm;
                f.publique = Some(hex::encode(spki));
                f.tpm_public = Some(hex::encode(&b.public));
                f.tpm_prive = Some(hex::encode(&b.prive));
            }
            moteur => self.remplir_clair(&mut f, moteur, Usage::Signature(c), &der)?,
        }
        self.ecrire_fiche(&f, false)?;
        self.charger(nom)?;
        self.decrire(nom)
    }

    /// Reprend un secret de 32 octets de la 2.3.0 (valeur CONSERVÉE : PIN, pseudonymes et
    /// quarantaine restent valides) ; scellé.
    pub fn importer_secret(&self, nom: &str, octets: &[u8]) -> Result<DescriptionCle> {
        if usage(nom)? != Usage::Secret {
            bail!("« {nom} » n'est pas un secret");
        }
        if octets.len() != 32 {
            bail!("« {nom} » : 32 octets attendus");
        }
        if self.fiche_presente(nom) {
            bail!("la clé « {nom} » existe déjà");
        }
        let mut f = Fiche {
            version: 1,
            nom: nom.to_owned(),
            nature: Nature::Fichier,
            origine: Origine::Importee,
            cree_le: maintenant(),
            publique: None,
            tpm_public: None,
            tpm_prive: None,
            clair: None,
        };
        self.remplir_clair(&mut f, &self.moteur, Usage::Secret, octets)?;
        self.ecrire_fiche(&f, false)?;
        self.charger(nom)?;
        self.decrire(nom)
    }

    pub fn decrire(&self, nom: &str) -> Result<DescriptionCle> {
        let f = self.lire_fiche(nom)?;
        Ok(DescriptionCle {
            nom: f.nom,
            nature: f.nature,
            origine: f.origine,
            cree_le: f.cree_le,
            empreinte: f
                .publique
                .as_deref()
                .map(|p| hex::decode(p).map(|o| crate::outils::sha256_hex(&o)))
                .transpose()?,
        })
    }

    pub fn etat(&self) -> Result<Vec<DescriptionCle>> {
        CLES.iter()
            .filter(|(n, _)| self.fiche_presente(n))
            .map(|(n, _)| self.decrire(n))
            .collect()
    }

    /// Clé publique (SubjectPublicKeyInfo DER).
    pub fn publique(&self, nom: &str) -> Result<Vec<u8>> {
        match &*self.obtenir(nom)? {
            Chargee::Tpm { spki, .. }
            | Chargee::Logicielle { spki, .. }
            | Chargee::TpmEchange { spki }
            | Chargee::LogicielleEchange { spki, .. } => Ok(spki.clone()),
            Chargee::Secret(_) => bail!("« {nom} » est un secret"),
        }
    }

    /// Secret ECDH `Z` (32 octets) entre la clé d'échange `nom` et un point P-256 non
    /// compressé ; calculé dans le TPM (moteur « fichiers » : par openssl, essais seulement).
    pub fn ecdh(&self, nom: &str, point_pair: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match &*self.obtenir(nom)? {
            Chargee::TpmEchange { .. } => match &self.moteur {
                Moteur::Tpm(tpm) => tpm.ecdh(nom, point_pair),
                Moteur::Fichiers => bail!("moteur"),
            },
            Chargee::LogicielleEchange { pkcs8, .. } => ecdh_openssl(pkcs8, point_pair),
            _ => bail!("« {nom} » n'est pas une clé d'échange"),
        }
    }

    /// Signature ECDSA (DER) de `message` (haché ici : SHA-256 ou SHA-384 selon la courbe).
    pub fn signer(&self, nom: &str, message: &[u8]) -> Result<Vec<u8>> {
        match &*self.obtenir(nom)? {
            Chargee::Tpm { courbe, .. } => match &self.moteur {
                Moteur::Tpm(tpm) => tpm.signer(nom, *courbe, &condense(*courbe, message)),
                Moteur::Fichiers => bail!("moteur"),
            },
            Chargee::Logicielle { paire, .. } => Ok(paire
                .sign(&SystemRandom::new(), message)
                .map_err(|_| anyhow::anyhow!("signature"))?
                .as_ref()
                .to_vec()),
            Chargee::Secret(_) => bail!("« {nom} » est un secret"),
            Chargee::TpmEchange { .. } | Chargee::LogicielleEchange { .. } => {
                bail!("« {nom} » est une clé d'échange : aucune signature")
            }
        }
    }

    /// Secret de 32 octets (en mémoire du service seulement).
    pub fn secret(&self, nom: &str) -> Result<Zeroizing<[u8; 32]>> {
        match &*self.obtenir(nom)? {
            Chargee::Secret(s) => Ok(Zeroizing::new(**s)),
            _ => bail!("« {nom} » n'est pas un secret"),
        }
    }
}

/// ECDH par openssl (moteur « fichiers », ESSAIS SEULEMENT) : clé PEM et point du pair dans un
/// dossier temporaire 0700 effacé aussitôt.
fn ecdh_openssl(pkcs8: &[u8], point_pair: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    point(Courbe::P256, &spki(Courbe::P256, point_pair))?;
    let d = std::env::temp_dir().join(format!(
        "barbacane-cles-ecdh-{}-{}",
        std::process::id(),
        hex::encode(aleatoire::<8>())
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&d)?;
    let k = d.join("k.pem");
    let p = d.join("p.der");
    let r = (|| -> Result<Zeroizing<Vec<u8>>> {
        let mut o = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&k)?;
        o.write_all(pem_pkcs8(pkcs8).as_bytes())?;
        std::fs::write(&p, spki(Courbe::P256, point_pair))?;
        let s = std::process::Command::new("openssl")
            .args(["pkeyutl", "-derive", "-inkey"])
            .arg(&k)
            .args(["-peerkey"])
            .arg(&p)
            .args(["-peerform", "DER"])
            .output()
            .context("openssl (moteur « fichiers »)")?;
        if !s.status.success() || s.stdout.len() != 32 {
            bail!("ECDH (openssl) en échec");
        }
        Ok(Zeroizing::new(s.stdout))
    })();
    crate::tpm::effacer(&k);
    let _ = std::fs::remove_dir_all(&d);
    r
}
