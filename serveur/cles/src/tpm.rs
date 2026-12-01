//! Accès au TPM 2.0 par les outils `tpm2-tools` (paquet Debian), sans bibliothèque C liée au
//! processus : TPM générique (discret ou micrologiciel), rien de propre à un constructeur.
//!
//! - Clé primaire de stockage : modèle ECC P-256 de la TCG (`restricted|decrypt|fixedtpm|
//!   fixedparent|sensitivedataorigin`), **recréée à chaque démarrage** du service (déterministe :
//!   même graine du propriétaire → même clé), jamais rendue persistante (aucune écriture en NV).
//! - Objets enfants : clés de signature nées dans le TPM (`fixedtpm|fixedparent|
//!   sensitivedataorigin`), clés importées (sans politique de duplication : non exportables),
//!   données scellées. Sur le disque : seulement les blocs `TPM2B_PUBLIC`/`TPM2B_PRIVATE`,
//!   chiffrés et authentifiés par la clé primaire, inutilisables sur un autre TPM.
//! - Contextes chargés sauvés dans le dossier d'exécution (tmpfs) : valables jusqu'au
//!   redémarrage du TPM, rechargés par chaque appel de `tpm2_sign`.
//!
//! TCTI : `device:/dev/tpmrm0` sur le serveur (gestionnaire de ressources du noyau) ; `swtpm:…`
//! pour les essais, où rien ne libère les objets transitoires : on les vide après chaque commande.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use anyhow::{Context, Result, bail};

/// Attributs de la clé primaire (modèle « SRK » ECC de la TCG).
const ATTR_PRIMAIRE: &str =
    "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda";
/// Clé de signature née dans le TPM : jamais exportable (fixedtpm), ni dupliquable.
const ATTR_SIGNATURE: &str = "sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda";
/// Clé de signature importée : pas de politique de duplication (authPolicy vide) → non exportable.
const ATTR_IMPORT: &str = "sign|userwithauth|noda";
/// Clé d'échange ECDH née dans le TPM (clé de secours des bornes, v2.5.0) : déchiffrement
/// seulement (`tpm2_ecdhzgen`), jamais exportable.
const ATTR_ECHANGE: &str = "decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda";
/// Données scellées (secret de 32 octets ou clé logicielle de repli).
const ATTR_SCELLE: &str = "fixedtpm|fixedparent|userwithauth|noda";

/// Courbes utilisées (D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Courbe {
    P256,
    P384,
}

impl Courbe {
    fn alg(self) -> &'static str {
        match self {
            Courbe::P256 => "ecc256:ecdsa-sha256",
            Courbe::P384 => "ecc384:ecdsa-sha384",
        }
    }
    fn hachage(self) -> &'static str {
        match self {
            Courbe::P256 => "sha256",
            Courbe::P384 => "sha384",
        }
    }
    fn nom_tpm(self) -> &'static str {
        match self {
            Courbe::P256 => "TPM2_ECC_NIST_P256",
            Courbe::P384 => "TPM2_ECC_NIST_P384",
        }
    }
}

/// Objet du TPM tel qu'il est rangé sur le disque (blocs chiffrés par la clé primaire).
#[derive(Debug, Clone)]
pub struct Blocs {
    pub public: Vec<u8>,
    pub prive: Vec<u8>,
}

pub struct Tpm {
    tcti: String,
    /// Dossier d'exécution (tmpfs, 0700) : contextes, fichiers de passage.
    travail: PathBuf,
    /// Vider les objets transitoires après chaque commande (TPM logiciel sans gestionnaire).
    vider: bool,
    /// Une commande à la fois (et vidage sans couper une autre commande).
    verrou: Mutex<()>,
    /// Compteur de fichiers de passage.
    compteur: std::sync::atomic::AtomicU64,
}

impl Tpm {
    /// `tcti` : `device:/dev/tpmrm0` (serveur) ou `swtpm:port=N` (essais).
    pub fn ouvrir(tcti: &str, travail: &Path) -> Result<Tpm> {
        if tcti.is_empty() || tcti.contains(['\n', '\0']) {
            bail!("TCTI invalide");
        }
        std::fs::create_dir_all(travail)
            .with_context(|| format!("dossier de travail {}", travail.display()))?;
        let tpm = Tpm {
            tcti: tcti.to_owned(),
            travail: travail.to_owned(),
            vider: tcti.starts_with("swtpm") || tcti.starts_with("mssim"),
            verrou: Mutex::new(()),
            compteur: Default::default(),
        };
        {
            let _g = tpm.verrou();
            if tpm.vider {
                tpm.vider_transitoires()?;
            }
            tpm.outil(
                "tpm2_createprimary",
                &[
                    "-Q",
                    "-C",
                    "o",
                    "-G",
                    "ecc256:aes128cfb",
                    "-g",
                    "sha256",
                    "-a",
                    ATTR_PRIMAIRE,
                    "-c",
                    &tpm.chemin("primaire.ctx"),
                ],
                None,
            )
            .context(
                "clé primaire du TPM (hiérarchie du propriétaire sans mot de passe attendue)",
            )?;
            tpm.apres()?;
        }
        Ok(tpm)
    }

    fn verrou(&self) -> std::sync::MutexGuard<'_, ()> {
        self.verrou.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn chemin(&self, nom: &str) -> String {
        self.travail.join(nom).to_string_lossy().into_owned()
    }

    fn passage(&self, suffixe: &str) -> PathBuf {
        let n = self
            .compteur
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.travail
            .join(format!("p{}-{n}.{suffixe}", std::process::id()))
    }

    fn vider_transitoires(&self) -> Result<()> {
        self.outil("tpm2_flushcontext", &["-t"], None).map(|_| ())
    }

    fn apres(&self) -> Result<()> {
        if self.vider {
            self.vider_transitoires()?;
        }
        Ok(())
    }

    /// Lance un outil tpm2 ; `entree` : octets donnés sur l'entrée standard. Sortie standard
    /// rendue ; en cas d'échec, l'erreur porte la sortie d'erreur (jamais de secret dedans).
    fn outil(&self, nom: &str, args: &[&str], entree: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut c = Command::new(nom);
        c.args(args)
            .env("TPM2TOOLS_TCTI", &self.tcti)
            .env("TSS2_LOG", "all+NONE")
            .stdin(if entree.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut enfant = c.spawn().with_context(|| format!("{nom} (tpm2-tools)"))?;
        if let Some(e) = entree {
            let mut s = enfant.stdin.take().context("entrée")?;
            s.write_all(e)?;
        }
        let sortie = enfant.wait_with_output()?;
        if !sortie.status.success() {
            bail!(
                "{nom} : {}",
                String::from_utf8_lossy(&sortie.stderr)
                    .lines()
                    .rfind(|l| !l.trim().is_empty())
                    .unwrap_or("échec")
            );
        }
        Ok(sortie.stdout)
    }

    /// Courbes prises en charge par ce TPM (P-256 est obligatoire dans le profil PC Client ;
    /// P-384 ne l'est pas : sans elle, les clés P-384 sont scellées, voir `magasin`).
    pub fn prend_en_charge(&self, courbe: Courbe) -> Result<bool> {
        let _g = self.verrou();
        let s = self.outil("tpm2_getcap", &["ecc-curves"], None)?;
        Ok(String::from_utf8_lossy(&s).lines().any(|l| {
            l.trim_start()
                .starts_with(&format!("{}:", courbe.nom_tpm()))
        }))
    }

    fn lire_blocs(&self, public: &Path, prive: &Path) -> Result<Blocs> {
        let b = Blocs {
            public: std::fs::read(public)?,
            prive: std::fs::read(prive)?,
        };
        let _ = std::fs::remove_file(public);
        let _ = std::fs::remove_file(prive);
        Ok(b)
    }

    /// Nouvelle clé de signature ECDSA NÉE dans le TPM (jamais exportable).
    pub fn creer_signature(&self, courbe: Courbe) -> Result<Blocs> {
        let _g = self.verrou();
        let (u, r) = (self.passage("pub"), self.passage("priv"));
        let res = self.outil(
            "tpm2_create",
            &[
                "-Q",
                "-C",
                &self.chemin("primaire.ctx"),
                "-G",
                courbe.alg(),
                "-a",
                ATTR_SIGNATURE,
                "-u",
                &u.to_string_lossy(),
                "-r",
                &r.to_string_lossy(),
            ],
            None,
        );
        self.apres()?;
        res?;
        self.lire_blocs(&u, &r)
    }

    /// Nouvelle clé d'échange ECDH P-256 NÉE dans le TPM (jamais exportable).
    pub fn creer_echange(&self) -> Result<Blocs> {
        let _g = self.verrou();
        let (u, r) = (self.passage("pub"), self.passage("priv"));
        let res = self.outil(
            "tpm2_create",
            &[
                "-Q",
                "-C",
                &self.chemin("primaire.ctx"),
                "-G",
                "ecc256:ecdh",
                "-a",
                ATTR_ECHANGE,
                "-u",
                &u.to_string_lossy(),
                "-r",
                &r.to_string_lossy(),
            ],
            None,
        );
        self.apres()?;
        res?;
        self.lire_blocs(&u, &r)
    }

    /// Secret ECDH `Z` (coordonnée x, 32 octets) entre la clé d'échange `nom` (chargée) et le
    /// point P-256 non compressé `point` (65 octets), calculé dans le TPM (`tpm2_ecdhzgen`).
    pub fn ecdh(&self, nom: &str, point: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        if point.len() != 65 || point[0] != 4 {
            bail!("point P-256 non compressé attendu");
        }
        // TPM2B_ECC_POINT : taille totale, puis x et y précédés de leur taille.
        let mut entree = vec![0x00, 0x44, 0x00, 0x20];
        entree.extend_from_slice(&point[1..33]);
        entree.extend_from_slice(&[0x00, 0x20]);
        entree.extend_from_slice(&point[33..65]);
        let _g = self.verrou();
        let (p, z) = (self.passage("pt"), self.passage("z"));
        std::fs::write(&p, &entree)?;
        let res = self.outil(
            "tpm2_ecdhzgen",
            &[
                "-Q",
                "-c",
                &self.chemin(&format!("{nom}.ctx")),
                "-u",
                &p.to_string_lossy(),
                "-o",
                &z.to_string_lossy(),
            ],
            None,
        );
        let _ = std::fs::remove_file(&p);
        self.apres()?;
        let lu = std::fs::read(&z).map(zeroize::Zeroizing::new);
        effacer(&z);
        res.with_context(|| format!("ECDH par la clé « {nom} » du TPM"))?;
        let lu = lu?;
        // Sortie : TPM2B_ECC_POINT (taille, x, y) ; Z = x.
        if lu.len() < 36 || lu[2..4] != [0x00, 0x20] {
            bail!("réponse ECDH du TPM inattendue");
        }
        Ok(zeroize::Zeroizing::new(lu[4..36].to_vec()))
    }

    /// Importe une clé privée ECDSA existante (PEM, migration 2.3.0) : après import, elle
    /// n'existe plus que chiffrée par la clé primaire et ne peut plus être extraite du TPM.
    /// Le PEM transite par un fichier du dossier d'exécution (tmpfs, 0600), effacé aussitôt.
    pub fn importer_signature(&self, pem_pkcs8: &[u8]) -> Result<Blocs> {
        let _g = self.verrou();
        let k = self.passage("pem");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&k)?;
            f.write_all(pem_pkcs8)?;
        }
        let (u, r) = (self.passage("pub"), self.passage("priv"));
        let res = self.outil(
            "tpm2_import",
            &[
                "-Q",
                "-C",
                &self.chemin("primaire.ctx"),
                "-G",
                "ecc",
                "-a",
                ATTR_IMPORT,
                "-i",
                &k.to_string_lossy(),
                "-u",
                &u.to_string_lossy(),
                "-r",
                &r.to_string_lossy(),
            ],
            None,
        );
        effacer(&k);
        self.apres()?;
        res?;
        self.lire_blocs(&u, &r)
    }

    /// Scelle des données (≤ 128 octets) sous la clé primaire ; données lues sur l'entrée
    /// standard de l'outil (jamais écrites sur le disque).
    pub fn sceller(&self, donnees: &[u8]) -> Result<Blocs> {
        if donnees.is_empty() || donnees.len() > 128 {
            bail!("données à sceller : 1 à 128 octets");
        }
        let _g = self.verrou();
        let (u, r) = (self.passage("pub"), self.passage("priv"));
        let res = self.outil(
            "tpm2_create",
            &[
                "-Q",
                "-C",
                &self.chemin("primaire.ctx"),
                "-a",
                ATTR_SCELLE,
                "-i",
                "-",
                "-u",
                &u.to_string_lossy(),
                "-r",
                &r.to_string_lossy(),
            ],
            Some(donnees),
        );
        self.apres()?;
        res?;
        self.lire_blocs(&u, &r)
    }

    /// Charge un objet et sauve son contexte sous `nom` (dossier d'exécution).
    pub fn charger(&self, nom: &str, b: &Blocs) -> Result<()> {
        let _g = self.verrou();
        let (u, r) = (self.passage("pub"), self.passage("priv"));
        std::fs::write(&u, &b.public)?;
        std::fs::write(&r, &b.prive)?;
        let res = self.outil(
            "tpm2_load",
            &[
                "-Q",
                "-C",
                &self.chemin("primaire.ctx"),
                "-u",
                &u.to_string_lossy(),
                "-r",
                &r.to_string_lossy(),
                "-c",
                &self.chemin(&format!("{nom}.ctx")),
            ],
            None,
        );
        let _ = std::fs::remove_file(&u);
        let _ = std::fs::remove_file(&r);
        self.apres()?;
        res.with_context(|| format!("chargement de la clé « {nom} » dans le TPM"))?;
        Ok(())
    }

    /// Clé publique (SubjectPublicKeyInfo DER) d'un objet chargé.
    pub fn publique(&self, nom: &str) -> Result<Vec<u8>> {
        let _g = self.verrou();
        let o = self.passage("der");
        let res = self.outil(
            "tpm2_readpublic",
            &[
                "-Q",
                "-c",
                &self.chemin(&format!("{nom}.ctx")),
                "-f",
                "der",
                "-o",
                &o.to_string_lossy(),
            ],
            None,
        );
        self.apres()?;
        res?;
        let der = std::fs::read(&o)?;
        let _ = std::fs::remove_file(&o);
        Ok(der)
    }

    /// Signe un CONDENSÉ déjà calculé (SHA-256 pour P-256, SHA-384 pour P-384) ; signature
    /// ECDSA au format DER (`-f plain`).
    pub fn signer(&self, nom: &str, courbe: Courbe, condense: &[u8]) -> Result<Vec<u8>> {
        let _g = self.verrou();
        let (d, s) = (self.passage("dig"), self.passage("sig"));
        std::fs::write(&d, condense)?;
        let res = self.outil(
            "tpm2_sign",
            &[
                "-Q",
                "-c",
                &self.chemin(&format!("{nom}.ctx")),
                "-g",
                courbe.hachage(),
                "-d",
                "-f",
                "plain",
                "-o",
                &s.to_string_lossy(),
                &d.to_string_lossy(),
            ],
            None,
        );
        let _ = std::fs::remove_file(&d);
        self.apres()?;
        res.with_context(|| format!("signature par la clé « {nom} » du TPM"))?;
        let sig = std::fs::read(&s)?;
        let _ = std::fs::remove_file(&s);
        Ok(sig)
    }

    /// Descelle des données (sortie standard de l'outil, jamais un fichier).
    pub fn desceller(&self, nom: &str) -> Result<Vec<u8>> {
        let _g = self.verrou();
        let res = self.outil(
            "tpm2_unseal",
            &["-Q", "-c", &self.chemin(&format!("{nom}.ctx"))],
            None,
        );
        self.apres()?;
        res.with_context(|| format!("descellement de « {nom} »"))
    }
}

/// Effacement d'un fichier de passage : écrasé par des zéros puis supprimé (tmpfs : en
/// mémoire seulement).
pub fn effacer(chemin: &Path) {
    if let Ok(m) = std::fs::metadata(chemin) {
        let _ = std::fs::write(chemin, vec![0u8; m.len() as usize]);
    }
    let _ = std::fs::remove_file(chemin);
}
