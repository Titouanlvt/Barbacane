//! Service `barbacane-cles` : SEUL processus qui utilise le TPM et les clés du serveur
//! (compte système dédié, sans réseau, `docs/suite/cles-tpm.md` §4).
//!
//! Quatre sockets Unix, une par rôle ; l'appelant est identifié par le noyau (SO_PEERCRED) :
//!
//! | socket | compte admis | opérations |
//! |---|---|---|
//! | `passerelle/socket` (montée dans le conteneur de la passerelle seulement) | services | TLS du serveur, renouvellement d'une borne, CRL des bornes, pseudonyme, PIN, enveloppe de quarantaine |
//! | `console/socket` (conteneur de la Console, outil `barbacane-registre`) | services | idem + émission d'une borne, CA des administrateurs, ouverture d'une enveloppe, clé Syslog |
//! | `syslog/socket` (exportateur) | services | signature TLS du client Syslog |
//! | `racine/socket` | root | audit, sauvegardes, demandes de certificat pour la cérémonie, état |
//!
//! Aucune opération ne signe un message arbitraire avec une clé de CA : le profil des certificats
//! est fixé ici. Chaque émission, renouvellement, CRL et changement de clé est journalisé
//! (journald, sortie d'erreur) avec l'appelant ; les signatures TLS et les PIN sont comptés.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rcgen::{PublicKeyData, SignatureAlgorithm, SigningKey, SubjectPublicKeyInfo};
use serde::Serialize;

use crate::ac::{Ac, CsrVerifiee, EtatCrl, refuser_test, verifier_csr, verifier_par_racine};
use crate::magasin::{Magasin, Moteur, Usage, point, usage};
use crate::outils::{ecrire_atomique, maintenant, sha256_hex};
use crate::protocole::{QuelleCa, Reponse, Requete, ecrire, lire};
use crate::secrets;
use crate::tpm::{Courbe, Tpm};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Production,
    Test,
}

impl Mode {
    pub fn nom(self) -> &'static str {
        match self {
            Mode::Production => "production",
            Mode::Test => "test",
        }
    }
    pub fn analyser(s: &str) -> Result<Mode> {
        match s {
            "production" => Ok(Mode::Production),
            "test" => Ok(Mode::Test),
            _ => bail!("mode « production » ou « test » attendu"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Passerelle,
    Console,
    Syslog,
    Racine,
}

impl Role {
    pub const TOUS: [Role; 4] = [Role::Passerelle, Role::Console, Role::Syslog, Role::Racine];
    pub fn nom(self) -> &'static str {
        match self {
            Role::Passerelle => "passerelle",
            Role::Console => "console",
            Role::Syslog => "syslog",
            Role::Racine => "racine",
        }
    }
}

/// Le rôle peut-il faire cette opération ?
pub fn autorise(role: Role, r: &Requete) -> bool {
    use Role::*;
    match r {
        Requete::Publique { .. } => true,
        Requete::Signer { cle, .. } => matches!(
            (cle.as_str(), role),
            ("serveur", Passerelle | Console)
                | ("syslog-client", Syslog)
                | ("audit" | "sauvegarde", Racine)
        ),
        Requete::EmettreBorne { .. } => role == Console,
        Requete::RenouvelerBorne { .. } => matches!(role, Passerelle | Console),
        Requete::Crl { ca, .. } => match ca {
            QuelleCa::Bornes => matches!(role, Passerelle | Console),
            QuelleCa::Administrateurs => role == Console,
        },
        Requete::EmettreAdministrateur { .. } => role == Console,
        Requete::Pseudonyme { .. }
        | Requete::HacherPin { .. }
        | Requete::VerifierPin { .. }
        | Requete::PoivrePinsBornes
        | Requete::Envelopper { .. } => matches!(role, Passerelle | Console),
        Requete::Desenvelopper { .. } | Requete::OuvrirSecours { .. } => role == Console,
        Requete::NouvelleCleSyslog { .. } | Requete::DemandeSyslog { .. } => role == Console,
        Requete::Demande { .. } => role == Racine,
        Requete::Etat => matches!(role, Console | Racine),
    }
}

/// Configuration `cle = valeur` (`/etc/barbacane-cles/cles.conf`).
#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    /// `tpm` (TCTI) ou `None` : moteur « fichiers » (essais, mode test seulement).
    pub tcti: Option<String>,
    pub magasin: PathBuf,
    pub etat: PathBuf,
    pub travail: PathBuf,
    pub sockets: PathBuf,
    /// Console, outils du registre et export Syslog.
    pub uid_services: u32,
    /// Liaison bornes (v2.11.0) ; absent de la configuration : `uid_services`.
    pub uid_passerelle: u32,
    pub uid_racine: u32,
    pub ca_bornes: Option<PathBuf>,
    pub ca_administrateurs: Option<PathBuf>,
    pub racine: Option<PathBuf>,
}

impl Config {
    pub fn lire(chemin: &Path) -> Result<Config> {
        Config::analyser(
            &std::fs::read_to_string(chemin)
                .with_context(|| format!("lecture de {}", chemin.display()))?,
        )
    }

    pub fn analyser(texte: &str) -> Result<Config> {
        let mut v: BTreeMap<String, String> = BTreeMap::new();
        for (n, l) in texte.lines().enumerate() {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let (k, x) = l
                .split_once('=')
                .with_context(|| format!("ligne {} : « cle = valeur » attendu", n + 1))?;
            let k = k.trim();
            if !matches!(
                k,
                "mode"
                    | "moteur"
                    | "tcti"
                    | "magasin"
                    | "etat"
                    | "travail"
                    | "sockets"
                    | "uid_services"
                    | "uid_passerelle"
                    | "uid_racine"
                    | "ca_bornes"
                    | "ca_administrateurs"
                    | "racine"
            ) {
                bail!("ligne {} : clé inconnue « {k} »", n + 1);
            }
            if v.insert(k.to_owned(), x.trim().to_owned()).is_some() {
                bail!("ligne {} : clé répétée", n + 1);
            }
        }
        let mode = Mode::analyser(v.get("mode").map(String::as_str).unwrap_or("production"))?;
        let tcti = match v.get("moteur").map(String::as_str).unwrap_or("tpm") {
            "tpm" => Some(
                v.get("tcti")
                    .cloned()
                    .unwrap_or_else(|| "device:/dev/tpmrm0".to_owned()),
            ),
            "fichiers" => None,
            _ => bail!("moteur « tpm » ou « fichiers » attendu"),
        };
        if tcti.is_none() && mode == Mode::Production {
            bail!(
                "moteur « fichiers » (clés en clair) refusé en production : TPM 2.0 exigé (D9) ; mode test explicite seulement"
            );
        }
        let chemin = |k: &str| -> Result<PathBuf> {
            Ok(PathBuf::from(
                v.get(k).with_context(|| format!("{k} absent"))?,
            ))
        };
        let uid = |k: &str, defaut: Option<u32>| -> Result<u32> {
            match v.get(k) {
                Some(x) => x.parse().with_context(|| format!("{k} : entier attendu")),
                None => defaut.with_context(|| format!("{k} absent")),
            }
        };
        let uid_services = uid("uid_services", None)?;
        Ok(Config {
            mode,
            tcti,
            magasin: chemin("magasin")?,
            etat: chemin("etat")?,
            travail: chemin("travail")?,
            sockets: chemin("sockets")?,
            uid_services,
            uid_passerelle: uid("uid_passerelle", Some(uid_services))?,
            uid_racine: uid("uid_racine", Some(0))?,
            ca_bornes: v.get("ca_bornes").map(PathBuf::from),
            ca_administrateurs: v.get("ca_administrateurs").map(PathBuf::from),
            racine: v.get("racine").map(PathBuf::from),
        })
    }

    pub fn moteur(&self) -> Result<Moteur> {
        Ok(match &self.tcti {
            Some(t) => Moteur::Tpm(Tpm::ouvrir(t, &self.travail)?),
            None => Moteur::Fichiers,
        })
    }

    pub fn socket(&self, role: Role) -> PathBuf {
        self.sockets.join(role.nom()).join("socket")
    }
}

/// Clé du magasin vue par rcgen (signature déléguée au magasin, donc au TPM).
pub struct SigneurMagasin {
    magasin: Arc<Magasin>,
    nom: String,
    alg: &'static SignatureAlgorithm,
    point: Vec<u8>,
}

impl SigneurMagasin {
    pub fn new(magasin: &Arc<Magasin>, nom: &str) -> Result<SigneurMagasin> {
        let Usage::Signature(c) = usage(nom)? else {
            bail!("« {nom} » n'est pas une clé de signature");
        };
        let spki = magasin.publique(nom)?;
        Ok(SigneurMagasin {
            magasin: magasin.clone(),
            nom: nom.to_owned(),
            alg: match c {
                Courbe::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
                Courbe::P384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            },
            point: point(c, &spki)?,
        })
    }
}

impl PublicKeyData for SigneurMagasin {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.alg
    }
}

impl SigningKey for SigneurMagasin {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.magasin.signer(&self.nom, msg).map_err(|e| {
            eprintln!(
                "barbacane-cles : signature « {} » impossible : {e:#}",
                self.nom
            );
            rcgen::Error::RemoteKeyError
        })
    }
}

/// Seau de jetons (PIN : limite le service comme oracle en cas de compromission d'un appelant).
struct Seau {
    jetons: f64,
    dernier: Instant,
}

/// Rafale admise puis débit soutenu des opérations PIN (Argon2id).
const PIN_RAFALE: f64 = 20.0;
const PIN_PAR_SECONDE: f64 = 0.5;
const CONNEXIONS_MAX: usize = 64;

pub struct Service {
    pub config: Config,
    pub magasin: Arc<Magasin>,
    ac_bornes: Option<Ac<SigneurMagasin>>,
    ac_administrateurs: Option<Ac<SigneurMagasin>>,
    crl: Mutex<()>,
    seau: Mutex<Seau>,
    connexions: AtomicUsize,
    signatures_tls: AtomicU64,
    pins: AtomicU64,
}

fn charger_ac(
    config: &Config,
    magasin: &Arc<Magasin>,
    cert: &Option<PathBuf>,
    nom: &str,
    quoi: &str,
) -> Result<Option<Ac<SigneurMagasin>>> {
    let Some(cert) = cert else { return Ok(None) };
    if !cert.exists() {
        eprintln!(
            "barbacane-cles : {quoi} : certificat absent ({}) : émissions refusées jusqu'au dépôt",
            cert.display()
        );
        return Ok(None);
    }
    let pem = std::fs::read(cert).with_context(|| format!("{}", cert.display()))?;
    if config.mode == Mode::Production {
        refuser_test(&pem, quoi)?;
    }
    if let Some(r) = config.racine.as_ref().filter(|r| {
        r.exists() || {
            eprintln!(
                "barbacane-cles : racine attendue absente ({}) : rattachement de la {quoi} non vérifié",
                r.display()
            );
            false
        }
    }) {
        let racine = std::fs::read(r).with_context(|| format!("racine {}", r.display()))?;
        if config.mode == Mode::Production {
            refuser_test(&racine, "racine")?;
        }
        verifier_par_racine(&pem, &racine).with_context(|| quoi.to_owned())?;
    }
    if !magasin.presente(nom) {
        bail!("{quoi} : certificat présent mais clé « {nom} » absente du magasin");
    }
    Ok(Some(Ac::nouvelle(
        std::str::from_utf8(&pem)?,
        SigneurMagasin::new(magasin, nom)?,
        quoi,
    )?))
}

fn reponse_octets(o: &[u8]) -> Reponse {
    Reponse::Octets {
        hex: hex::encode(o),
    }
}

fn journal(role: Role, pid: i32, uid: u32, quoi: &str) {
    // Aucun caractère de contrôle (un appelant ne fabrique pas de fausses lignes de journal).
    let quoi: String = quoi
        .chars()
        .take(600)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    eprintln!(
        "barbacane-cles : rôle={} pid={pid} uid={uid} {quoi}",
        role.nom()
    );
}

/// Contrôle d'un nom DNS ou d'une adresse IP pour une demande de certificat.
fn nom_hote_valide(n: &str) -> bool {
    n.parse::<std::net::IpAddr>().is_ok()
        || ((1..=253).contains(&n.len())
            && n.split('.').all(|l| {
                (1..=63).contains(&l.len())
                    && l.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                    && !l.starts_with('-')
                    && !l.ends_with('-')
            }))
}

fn cn_valide(cn: &str) -> bool {
    (1..=64).contains(&cn.len())
        && cn
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" ._-:".contains(&c))
}

/// Demande de certificat (PEM) d'une clé du serveur pour la cérémonie : `serveur`, `ca-bornes`,
/// `ca-administrateurs` ; sujet `CN=<cn>, O=Barbacane`, noms DNS/IP (serveur seulement).
pub fn construire_demande(
    magasin: &Arc<Magasin>,
    cle: &str,
    cn: &str,
    noms: &[String],
) -> Result<String> {
    if !matches!(cle, "serveur" | "ca-bornes" | "ca-administrateurs") {
        bail!("demande de certificat : clé « {cle} » non prévue");
    }
    if !cn_valide(cn) || noms.len() > 8 || !noms.iter().all(|n| nom_hote_valide(n)) {
        bail!("demande : nom commun ou noms invalides");
    }
    let mut p = rcgen::CertificateParams::new(noms.to_vec())?;
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(rcgen::DnType::CommonName, cn);
    p.distinguished_name
        .push(rcgen::DnType::OrganizationName, "Barbacane");
    Ok(p.serialize_request(&SigneurMagasin::new(magasin, cle)?)?
        .pem()?)
}

impl Service {
    pub fn nouveau(config: Config) -> Result<Service> {
        let magasin = Arc::new(Magasin::ouvrir(&config.magasin, config.moteur()?)?);
        std::fs::DirBuilder::new()
            .recursive(true)
            .create(&config.etat)
            .with_context(|| format!("dossier d'état {}", config.etat.display()))?;
        let ac_bornes = charger_ac(
            &config,
            &magasin,
            &config.ca_bornes,
            "ca-bornes",
            "CA bornes",
        )?;
        let ac_administrateurs = charger_ac(
            &config,
            &magasin,
            &config.ca_administrateurs,
            "ca-administrateurs",
            "CA administrateurs",
        )?;
        Ok(Service {
            config,
            magasin,
            ac_bornes,
            ac_administrateurs,
            crl: Mutex::new(()),
            seau: Mutex::new(Seau {
                jetons: PIN_RAFALE,
                dernier: Instant::now(),
            }),
            connexions: AtomicUsize::new(0),
            signatures_tls: AtomicU64::new(0),
            pins: AtomicU64::new(0),
        })
    }

    fn ac(&self, q: QuelleCa) -> Result<&Ac<SigneurMagasin>> {
        match q {
            QuelleCa::Bornes => self.ac_bornes.as_ref(),
            QuelleCa::Administrateurs => self.ac_administrateurs.as_ref(),
        }
        .with_context(|| format!("CA {q:?} non installée (certificat de la cérémonie à déposer)"))
    }

    fn chemin_crl(&self, q: QuelleCa) -> PathBuf {
        self.config.etat.join(match q {
            QuelleCa::Bornes => "crl-bornes.json",
            QuelleCa::Administrateurs => "crl-administrateurs.json",
        })
    }

    pub fn lire_etat_crl(&self, q: QuelleCa) -> Result<EtatCrl> {
        match std::fs::read(self.chemin_crl(q)) {
            Ok(o) => serde_json::from_slice(&o).context("état de CRL illisible"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(EtatCrl::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Reprise de l'état de révocation d'une CA (migration : CRL de la 2.3.0).
    pub fn reprendre_crl(&self, q: QuelleCa, etat: &EtatCrl) -> Result<()> {
        let _g = self.crl.lock().unwrap_or_else(|e| e.into_inner());
        let mut actuel = self.lire_etat_crl(q)?;
        actuel.numero = actuel.numero.max(etat.numero);
        for (k, e) in &etat.entrees {
            actuel.entrees.entry(k.clone()).or_insert_with(|| e.clone());
        }
        ecrire_atomique(&self.chemin_crl(q), &serde_json::to_vec_pretty(&actuel)?)
    }

    fn pin_autorise(&self) -> bool {
        let mut s = self.seau.lock().unwrap_or_else(|e| e.into_inner());
        let t = Instant::now();
        s.jetons = (s.jetons + t.duration_since(s.dernier).as_secs_f64() * PIN_PAR_SECONDE)
            .min(PIN_RAFALE);
        s.dernier = t;
        if s.jetons >= 1.0 {
            s.jetons -= 1.0;
            true
        } else {
            false
        }
    }

    fn csr_syslog(&self, cn: &str) -> Result<String> {
        if !cn_valide(cn) {
            bail!("nom commun invalide");
        }
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new())?;
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        Ok(
            p.serialize_request(&SigneurMagasin::new(&self.magasin, "syslog-client")?)?
                .pem()?,
        )
    }

    /// Traite une requête déjà autorisée.
    pub fn traiter(&self, role: Role, pid: i32, uid: u32, r: Requete) -> Result<Reponse> {
        let t = maintenant();
        Ok(match r {
            Requete::Publique { cle } => match cle.as_str() {
                "ca-bornes-certificat" => Reponse::Texte {
                    texte: self.ac(QuelleCa::Bornes)?.cert_pem.clone(),
                },
                "ca-administrateurs-certificat" => Reponse::Texte {
                    texte: self.ac(QuelleCa::Administrateurs)?.cert_pem.clone(),
                },
                _ => {
                    if usage(&cle)? == Usage::Secret {
                        bail!("« {cle} » n'a pas de clé publique");
                    }
                    reponse_octets(&self.magasin.publique(&cle)?)
                }
            },
            Requete::Signer { cle, message } => {
                let m = hex::decode(message)?;
                if m.len() > 64 * 1024 {
                    bail!("message trop long");
                }
                let sig = self.magasin.signer(&cle, &m)?;
                if cle == "serveur" || cle == "syslog-client" {
                    let n = self.signatures_tls.fetch_add(1, Ordering::Relaxed) + 1;
                    if n.is_power_of_two() || n.is_multiple_of(10_000) {
                        journal(role, pid, uid, &format!("signatures TLS : {n}"));
                    }
                } else {
                    journal(
                        role,
                        pid,
                        uid,
                        &format!("signature clé={cle} message_sha256={}", sha256_hex(&m)),
                    );
                }
                reponse_octets(&sig)
            }
            Requete::EmettreBorne {
                csr_pem,
                nom,
                site,
                uuid,
            } => {
                let csr = verifier_csr(&csr_pem).map_err(|c| anyhow::anyhow!("demande : {c}"))?;
                let ac = self.ac(QuelleCa::Bornes)?;
                let c = ac.emettre_borne(&csr, &nom, &site, &uuid, t)?;
                journal(
                    role,
                    pid,
                    uid,
                    &format!(
                        "émission borne série={} site={site} uuid={uuid} nom={nom} demande_sha256={}",
                        c.serie, csr.empreinte
                    ),
                );
                Reponse::Certificat {
                    chaine: ac.chaine(&c.pem),
                    certificat: c,
                }
            }
            Requete::RenouvelerBorne {
                certificat_pem,
                csr_pem,
            } => {
                let csr: CsrVerifiee =
                    verifier_csr(&csr_pem).map_err(|c| anyhow::anyhow!("demande : {c}"))?;
                let ac = self.ac(QuelleCa::Bornes)?;
                let rev = {
                    let _g = self.crl.lock().unwrap_or_else(|e| e.into_inner());
                    self.lire_etat_crl(QuelleCa::Bornes)?
                };
                let c = ac.renouveler_borne(&certificat_pem, &csr, &rev, t)?;
                journal(
                    role,
                    pid,
                    uid,
                    &format!("renouvellement borne nouvelle_série={}", c.serie),
                );
                Reponse::Certificat {
                    chaine: ac.chaine(&c.pem),
                    certificat: c,
                }
            }
            Requete::Crl {
                ca,
                entrees,
                numero_min,
            } => {
                let ac = self.ac(ca)?;
                let _g = self.crl.lock().unwrap_or_else(|e| e.into_inner());
                let mut etat = self.lire_etat_crl(ca)?;
                let avant = etat.entrees.len();
                let pem = ac.crl(&mut etat, &entrees, numero_min, t)?;
                ecrire_atomique(&self.chemin_crl(ca), &serde_json::to_vec_pretty(&etat)?)?;
                journal(
                    role,
                    pid,
                    uid,
                    &format!(
                        "CRL {ca:?} n°{} : {} révocation(s) dont {} nouvelle(s)",
                        etat.numero,
                        etat.entrees.len(),
                        etat.entrees.len() - avant
                    ),
                );
                Reponse::Texte { texte: pem }
            }
            Requete::EmettreAdministrateur {
                spki,
                identifiant,
                validite_j,
            } => {
                let spki = hex::decode(spki)?;
                point(Courbe::P256, &spki).context("clé d'administrateur : P-256 attendue")?;
                let cle = SubjectPublicKeyInfo::from_der(&spki)?;
                let ac = self.ac(QuelleCa::Administrateurs)?;
                let c = ac.emettre_administrateur(&cle, &identifiant, validite_j, t)?;
                journal(
                    role,
                    pid,
                    uid,
                    &format!(
                        "émission administrateur série={} identifiant={identifiant} validité={validite_j}j",
                        c.serie
                    ),
                );
                Reponse::Certificat {
                    chaine: ac.chaine(&c.pem),
                    certificat: c,
                }
            }
            Requete::Pseudonyme { identifiant } => {
                if identifiant.len() > 256 {
                    bail!("identifiant trop long");
                }
                Reponse::Texte {
                    texte: secrets::pseudonyme(&*self.magasin.secret("pseudonyme")?, &identifiant),
                }
            }
            Requete::HacherPin { pin } => {
                if !self.pin_autorise() {
                    bail!("trop d'opérations PIN : réessayer plus tard");
                }
                self.pins.fetch_add(1, Ordering::Relaxed);
                if pin.len() > 64 {
                    bail!("PIN trop long");
                }
                Reponse::Texte {
                    texte: secrets::hacher_pin(&*self.magasin.secret("poivre-pin")?, &pin)?,
                }
            }
            Requete::VerifierPin { phc, pin } => {
                if !self.pin_autorise() {
                    journal(
                        role,
                        pid,
                        uid,
                        "vérification de PIN refusée (débit dépassé)",
                    );
                    bail!("trop d'opérations PIN : réessayer plus tard");
                }
                self.pins.fetch_add(1, Ordering::Relaxed);
                Reponse::Booleen {
                    oui: secrets::verifier_pin(
                        &*self.magasin.secret("poivre-pin")?,
                        phc.as_deref(),
                        &pin,
                    )?,
                }
            }
            Requete::PoivrePinsBornes => reponse_octets(&secrets::poivre_pins_bornes(
                &*self.magasin.secret("poivre-pin")?,
            )),
            Requete::Envelopper { aad, clair } => {
                let clair = zeroize::Zeroizing::new(hex::decode(clair)?);
                if clair.len() != 32 {
                    bail!("seules des clés de 32 octets sont enveloppées");
                }
                reponse_octets(&secrets::envelopper(
                    &*self.magasin.secret("quarantaine")?,
                    &hex::decode(aad)?,
                    &clair,
                )?)
            }
            Requete::Desenvelopper { aad, enveloppe } => {
                let aad = hex::decode(aad)?;
                let c = secrets::desenvelopper(
                    &*self.magasin.secret("quarantaine")?,
                    &aad,
                    &hex::decode(enveloppe)?,
                )?;
                journal(
                    role,
                    pid,
                    uid,
                    &format!(
                        "ouverture d'une enveloppe (quarantaine ou annuaire) aad_sha256={}",
                        sha256_hex(&aad)
                    ),
                );
                reponse_octets(&c)
            }
            Requete::OuvrirSecours { luks_uuid, cle } => {
                let spki = self.magasin.publique("secours")?;
                let eph = hex::decode(&cle.ephemere)?;
                let z = self.magasin.ecdh("secours", &eph)?;
                let clair = barbacane_protocole::secours::ouvrir(&z, &spki, &luks_uuid, &cle)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                journal(
                    role,
                    pid,
                    uid,
                    &format!(
                        "ouverture d'une clé de secours de borne luks={} chiffre_sha256={}",
                        luks_uuid.chars().take(36).collect::<String>(),
                        sha256_hex(cle.chiffre.as_bytes())
                    ),
                );
                Reponse::Texte {
                    texte: String::from_utf8(clair.to_vec())
                        .map_err(|_| anyhow::anyhow!("clé de secours illisible"))?,
                }
            }
            Requete::NouvelleCleSyslog { cn } => {
                if !cn_valide(&cn) {
                    bail!("nom commun invalide");
                }
                let d = self.magasin.creer("syslog-client", true)?;
                journal(
                    role,
                    pid,
                    uid,
                    &format!(
                        "nouvelle clé syslog-client ({:?}, empreinte {})",
                        d.nature,
                        d.empreinte.as_deref().unwrap_or("?")
                    ),
                );
                Reponse::Texte {
                    texte: self.csr_syslog(&cn)?,
                }
            }
            Requete::DemandeSyslog { cn } => Reponse::Texte {
                texte: self.csr_syslog(&cn)?,
            },
            Requete::Demande { cle, cn, noms } => {
                let pem = construire_demande(&self.magasin, &cle, &cn, &noms)?;
                journal(
                    role,
                    pid,
                    uid,
                    &format!("demande de certificat clé={cle} cn={cn}"),
                );
                Reponse::Texte { texte: pem }
            }
            Requete::Etat => Reponse::Etat {
                mode: self.config.mode.nom().to_owned(),
                moteur: if self.magasin.avec_tpm() {
                    "tpm".to_owned()
                } else {
                    "fichiers".to_owned()
                },
                cles: self.magasin.etat()?,
            },
        })
    }

    fn connexion(&self, role: Role, mut s: UnixStream) {
        let cred =
            match nix::sys::socket::getsockopt(&s, nix::sys::socket::sockopt::PeerCredentials) {
                Ok(c) => c,
                Err(_) => return,
            };
        let (pid, uid) = (cred.pid(), cred.uid());
        let attendu = match role {
            Role::Racine => self.config.uid_racine,
            Role::Passerelle => self.config.uid_passerelle,
            Role::Console | Role::Syslog => self.config.uid_services,
        };
        if uid != attendu {
            journal(role, pid, uid, "REFUS : compte non admis sur cette socket");
            // Requête lue (bornée, 1 s) avant la réponse : sinon l'appelant, encore en train
            // d'écrire, reçoit « Broken pipe » au lieu du refus (course vue au banc du 07/12).
            let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = lire::<serde_json::Value>(&mut s);
            let _ = ecrire(
                &mut s,
                &Reponse::Erreur {
                    message: "compte non admis".into(),
                },
            );
            return;
        }
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(60)));
        let reponse = match lire::<Requete>(&mut s) {
            Err(e) => Reponse::Erreur {
                message: format!("requête illisible : {e}"),
            },
            Ok(r) if !autorise(role, &r) => {
                journal(
                    role,
                    pid,
                    uid,
                    &format!("REFUS : opération non permise à ce rôle ({})", nom_op(&r)),
                );
                Reponse::Erreur {
                    message: "opération non permise à ce rôle".into(),
                }
            }
            Ok(r) => {
                let op = nom_op(&r);
                match self.traiter(role, pid, uid, r) {
                    Ok(x) => x,
                    Err(e) => {
                        journal(role, pid, uid, &format!("échec {op} : {e:#}"));
                        Reponse::Erreur {
                            message: format!("{e:#}"),
                        }
                    }
                }
            }
        };
        let _ = ecrire(&mut s, &reponse);
    }
}

fn nom_op(r: &Requete) -> &'static str {
    match r {
        Requete::Publique { .. } => "publique",
        Requete::Signer { .. } => "signer",
        Requete::EmettreBorne { .. } => "emettre-borne",
        Requete::RenouvelerBorne { .. } => "renouveler-borne",
        Requete::Crl { .. } => "crl",
        Requete::EmettreAdministrateur { .. } => "emettre-administrateur",
        Requete::Pseudonyme { .. } => "pseudonyme",
        Requete::HacherPin { .. } => "hacher-pin",
        Requete::VerifierPin { .. } => "verifier-pin",
        Requete::PoivrePinsBornes => "poivre-pins-bornes",
        Requete::Envelopper { .. } => "envelopper",
        Requete::Desenvelopper { .. } => "desenvelopper",
        Requete::OuvrirSecours { .. } => "ouvrir-secours",
        Requete::NouvelleCleSyslog { .. } => "nouvelle-cle-syslog",
        Requete::DemandeSyslog { .. } => "demande-syslog",
        Requete::Demande { .. } => "demande",
        Requete::Etat => "etat",
    }
}

/// Ouvre les quatre sockets (dossiers 0755, sockets 0666 : l'autorisation est faite par le
/// compte de l'appelant, vu par le noyau) et sert sans fin, un fil par connexion (64 au plus).
pub fn ecouter(service: Arc<Service>) -> Result<Vec<std::thread::JoinHandle<()>>> {
    let mut fils = Vec::new();
    for role in Role::TOUS {
        let chemin = service.config.socket(role);
        let dossier = chemin.parent().context("socket")?.to_owned();
        std::fs::create_dir_all(&dossier)?;
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o755))?;
        let _ = std::fs::remove_file(&chemin);
        let l =
            UnixListener::bind(&chemin).with_context(|| format!("socket {}", chemin.display()))?;
        std::fs::set_permissions(&chemin, std::fs::Permissions::from_mode(0o666))?;
        let s = service.clone();
        fils.push(std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(c) = c else { continue };
                if s.connexions.fetch_add(1, Ordering::SeqCst) >= CONNEXIONS_MAX {
                    s.connexions.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let s2 = s.clone();
                std::thread::spawn(move || {
                    s2.connexion(role, c);
                    s2.connexions.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }));
    }
    Ok(fils)
}

/// Service d'ESSAI en mémoire (moteur « fichiers », mode test) pour les tests d'intégration :
/// dossier `d`, tous les rôles admis pour le compte courant. Clés reprises de fichiers PEM
/// (`(nom, chemin)`), secrets tirés au hasard. Renvoie le service et son dossier de sockets.
pub fn essai(
    d: &Path,
    cles: &[(&str, &Path)],
    ca_bornes: Option<&Path>,
    ca_admin: Option<&Path>,
) -> Result<Arc<Service>> {
    let uid = nix::unistd::getuid().as_raw();
    let config = Config {
        mode: Mode::Test,
        tcti: None,
        magasin: d.join("magasin"),
        etat: d.join("etat"),
        travail: d.join("travail"),
        sockets: d.join("sockets"),
        uid_services: uid,
        uid_passerelle: uid,
        uid_racine: uid,
        ca_bornes: ca_bornes.map(Path::to_owned),
        ca_administrateurs: ca_admin.map(Path::to_owned),
        racine: None,
    };
    {
        let m = Magasin::ouvrir(&config.magasin, Moteur::Fichiers)?;
        for (nom, chemin) in cles {
            if !m.fiche_presente(nom) {
                m.importer_cle(nom, &std::fs::read_to_string(chemin)?)?;
            }
        }
        for s in ["pseudonyme", "poivre-pin", "quarantaine", "secours"] {
            if !m.fiche_presente(s) {
                m.creer(s, false)?;
            }
        }
    }
    let s = Arc::new(Service::nouveau(config)?);
    ecouter(s.clone())?;
    Ok(s)
}
