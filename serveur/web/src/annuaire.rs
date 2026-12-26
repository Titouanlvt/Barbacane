//! Annuaire LDAPS (Active Directory ou autre) : réglage, lecture et synchronisation
//! (v2.14.0, `docs/suite/annuaire.md`).
//!
//! - réglé dans la Console (double validation), rien dans un fichier à écrire à la main ;
//! - `ldaps://` seulement, TLS 1.3 (1.2 en option auditée) ; **seule ancre : l'AC de l'annuaire
//!   épinglée** ; adresse IPv4 fixe (le serveur n'a pas de résolveur), nom du certificat vérifié ;
//! - compte de service en lecture seule ; son mot de passe est chiffré, la clé étant enveloppée par
//!   le service des clés (TPM) ;
//! - ne sortent d'ici que l'identifiant, l'identifiant stable et l'état du compte ; jamais de mot de
//!   passe d'utilisateur, jamais d'écriture dans l'annuaire.
//!
//! Fichiers, dans `<registre>/annuaire/` (barbacane-svc, 0600) : `actif.json`, `pare-feu` (cible lue
//! par root), `ac-<sha256>.pem`, `secret-<id>.json`, `etat.json`.

use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use barbacane_audit::Evenement;
use barbacane_passerelle::admin::Admin;
use barbacane_passerelle::fournisseur;
use barbacane_passerelle::outils::{aleatoire, date_utc, ecrire_atomique, maintenant, sha256_hex};
use barbacane_passerelle::registre::Stockage;
use barbacane_passerelle::syslog::{
    PEM_MAX, adresse_valide, certificats, lire_borne, nom_valide, resume_certificat,
};
use barbacane_passerelle::utilisateurs::{
    BilanImport, EntreeAnnuaire, UTILISATEURS_MAX, Utilisateurs,
};
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{LdapConn, LdapConnSettings, Scope, SearchEntry, StdStream, ldap_escape, parse_filter};
use rustls::crypto::ring::cipher_suite;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::comptes::Comptes;

const DELAI_CONNEXION: Duration = Duration::from_secs(5);
const DELAI: Duration = Duration::from_secs(10);
/// Taille des pages de la recherche (AD limite à 1000 par défaut).
pub const PAGE: i32 = 500;
/// Sans synchronisation réussie depuis ce temps : alerte (une tentative par heure).
pub const RETARD_S: u64 = 24 * 3600;
/// Action d'audit enregistrée quand l'option TLS 1.2 est activée.
pub const AUDIT_TLS12: &str = "annuaire-tls12-actif";
/// Appartenance directe ou par un groupe contenu dans le groupe (AD).
const DANS_LE_GROUPE: &str = "memberOf:1.2.840.113556.1.4.1941:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Genre {
    ActiveDirectory,
    Autre,
}

impl Genre {
    pub fn libelle(self) -> &'static str {
        match self {
            Genre::ActiveDirectory => "Active Directory",
            Genre::Autre => "autre annuaire LDAP",
        }
    }
}

/// Ce que l'administrateur saisit (Console), ou ce que reçoit la commande.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Saisie {
    pub genre: Genre,
    pub nom: String,
    pub adresse: Ipv4Addr,
    pub port: u16,
    /// PEM ; vide : garder l'AC actuelle.
    #[serde(default)]
    pub ac: String,
    pub compte: String,
    /// Vide : garder l'actuel, si rien n'a changé dans la connexion.
    #[serde(default)]
    pub mot_de_passe: String,
    pub base: String,
    #[serde(default)]
    pub groupe: String,
    #[serde(default)]
    pub filtre: String,
    #[serde(default)]
    pub attribut: String,
    #[serde(default)]
    pub tls12: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigAnnuaire {
    pub genre: Genre,
    /// Nom attendu dans le certificat de l'annuaire.
    pub nom: String,
    pub adresse: Ipv4Addr,
    pub port: u16,
    /// SHA-256 du PEM de l'AC (`ac-<sha256>.pem`).
    pub ac: String,
    /// Compte de service, en lecture seule.
    pub compte: String,
    /// `secret-<id>.json` : son mot de passe chiffré.
    pub secret: String,
    pub base: String,
    /// DN du groupe des utilisateurs des bornes ; vide : tous.
    pub groupe: String,
    /// Filtre LDAP écrit à la main ; vide : calculé d'après le genre et le groupe.
    pub filtre: String,
    /// Attribut d'identifiant (`sAMAccountName`, `uid`).
    pub attribut: String,
    /// TLS 1.2 accepté en plus de 1.3 (ECDHE-AES-GCM seulement).
    pub tls12: bool,
}

fn texte_sur(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(char::is_control)
}

fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

impl ConfigAnnuaire {
    /// Cible courte (audit) : `10.0.0.5:636`.
    pub fn cible(&self) -> String {
        format!("{}:{}", self.adresse, self.port)
    }

    /// Filtre réellement envoyé.
    pub fn filtre_effectif(&self) -> String {
        if !self.filtre.is_empty() {
            return self.filtre.clone();
        }
        let groupe = |attribut: &str| match self.groupe.as_str() {
            "" => String::new(),
            g => format!("({attribut}={})", ldap_escape(g)),
        };
        match self.genre {
            Genre::ActiveDirectory => format!(
                "(&(objectCategory=person)(objectClass=user){})",
                groupe(DANS_LE_GROUPE)
            ),
            Genre::Autre => format!("(&({}=*){})", self.attribut, groupe("memberOf")),
        }
    }

    fn controler(&self) -> Result<()> {
        if self.port == 0 {
            bail!("annuaire : port 1–65535 attendu");
        }
        if !nom_valide(&self.nom) {
            bail!("annuaire : nom du serveur attendu, tel qu'il est dans son certificat");
        }
        if self.compte.is_empty() || !texte_sur(&self.compte, 512) {
            bail!("annuaire : compte de service invalide");
        }
        if !self.base.contains('=') || !texte_sur(&self.base, 512) {
            bail!("annuaire : base invalide (exemple : DC=exemple,DC=fr)");
        }
        if !self.groupe.is_empty() && (!self.groupe.contains('=') || !texte_sur(&self.groupe, 512))
        {
            bail!(
                "annuaire : groupe invalide (exemple : CN=Barbacane,OU=Groupes,DC=exemple,DC=fr)"
            );
        }
        if !self.groupe.is_empty() && !self.filtre.is_empty() {
            bail!("annuaire : un groupe ou un filtre, pas les deux");
        }
        if !(1..=64).contains(&self.attribut.len())
            || !self
                .attribut
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            bail!("annuaire : attribut invalide");
        }
        if !texte_sur(&self.filtre, 1024) || parse_filter(self.filtre_effectif()).is_err() {
            bail!("annuaire : filtre LDAP invalide");
        }
        if !hex(&self.ac, 64) || !hex(&self.secret, 32) {
            bail!("annuaire : réglage altéré");
        }
        Ok(())
    }

    /// Client TLS : l'AC de l'annuaire est la SEULE ancre (aucun magasin du système).
    fn tls(&self, s: &Stockage) -> Result<Arc<ClientConfig>> {
        let pem = lire_ac(s, &self.ac)?;
        let mut ancres = RootCertStore::empty();
        for c in certificats(&pem)? {
            ancres.add(c).context("AC de l'annuaire")?;
        }
        let mut f = fournisseur();
        let mut versions = vec![&rustls::version::TLS13];
        if self.tls12 {
            // ECDHE (groupes P-384/P-256 de `fournisseur`) + AES-GCM, rien d'autre.
            f.cipher_suites.extend([
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ]);
            versions.push(&rustls::version::TLS12);
        }
        Ok(Arc::new(
            ClientConfig::builder_with_provider(Arc::new(f))
                .with_protocol_versions(&versions)?
                .with_root_certificates(ancres)
                .with_no_client_auth(),
        ))
    }
}

// ───────────────────────────── Fichiers ──────────────────────────────────────────────────────

fn dossier(s: &Stockage) -> Result<PathBuf> {
    let d = s.dossier().join("annuaire");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&d)
        .with_context(|| format!("dossier {}", d.display()))?;
    Ok(d)
}

fn lire_ac(s: &Stockage, h: &str) -> Result<Vec<u8>> {
    let pem = lire_borne(&dossier(s)?.join(format!("ac-{h}.pem")), PEM_MAX)?
        .context("AC de l'annuaire absente")?;
    if sha256_hex(&pem) != h {
        bail!("fichier de l'AC de l'annuaire modifié");
    }
    Ok(pem)
}

/// Sujet et échéance de l'AC, pour l'administrateur qui valide.
pub fn resume_ac(s: &Stockage, h: &str) -> Option<String> {
    resume_certificat(&lire_ac(s, h).ok()?)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Secret {
    /// Clé de chiffrement, enveloppée par le service des clés (en clair : essais seulement).
    cle: String,
    chiffre: String,
}

fn aad(id: &str) -> Vec<u8> {
    format!("barbacane-annuaire:{id}").into_bytes()
}

fn deposer_secret(s: &Stockage, mdp: &str) -> Result<String> {
    if mdp.is_empty() || mdp.len() > 256 || mdp.chars().any(char::is_control) {
        bail!("mot de passe du compte de service : 1 à 256 caractères");
    }
    let id = ::hex::encode(aleatoire::<16>());
    let cle = Zeroizing::new(aleatoire::<32>());
    let d = dossier(s)?;
    let enveloppe = match s.cles() {
        Some(c) => c.envelopper(&aad(&id), &cle[..])?,
        None => {
            s.refuser_fichiers_si_tpm(&s.dossier().join("utilisateurs"))?;
            cle.to_vec()
        }
    };
    let secret = Secret {
        cle: ::hex::encode(enveloppe),
        chiffre: ::hex::encode(barbacane_cles::secrets::envelopper(
            &cle,
            &aad(&id),
            mdp.as_bytes(),
        )?),
    };
    ecrire_atomique(
        &d.join(format!("secret-{id}.json")),
        &serde_json::to_vec(&secret)?,
    )?;
    Ok(id)
}

fn lire_secret(s: &Stockage, id: &str) -> Result<Zeroizing<String>> {
    let absent =
        "mot de passe du compte de service illisible : le saisir de nouveau (page Annuaire)";
    let o = lire_borne(&dossier(s)?.join(format!("secret-{id}.json")), 4096)?.context(absent)?;
    let x: Secret = serde_json::from_slice(&o).context(absent)?;
    let cle = ::hex::decode(&x.cle)?;
    let cle = Zeroizing::new(match s.cles() {
        Some(c) => c.desenvelopper(&aad(id), &cle).context(absent)?,
        None => cle,
    });
    let cle: Zeroizing<[u8; 32]> = Zeroizing::new(cle[..].try_into().context(absent)?);
    let clair = barbacane_cles::secrets::desenvelopper(&cle, &aad(id), &::hex::decode(&x.chiffre)?)
        .context(absent)?;
    Ok(Zeroizing::new(String::from_utf8(clair).context(absent)?))
}

/// Réglage en vigueur (`config` absent : annuaire arrêté).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actif {
    pub config: Option<ConfigAnnuaire>,
    pub regle_le: u64,
    pub par: String,
}

pub fn lire_actif(s: &Stockage) -> Result<Option<Actif>> {
    lire_borne(&dossier(s)?.join("actif.json"), 8192)?
        .map(|o| serde_json::from_slice(&o).context("annuaire/actif.json illisible"))
        .transpose()
}

pub fn config_active(s: &Stockage) -> Result<Option<ConfigAnnuaire>> {
    Ok(lire_actif(s)?.and_then(|a| a.config))
}

/// Contrôle une saisie et dépose l'AC et le mot de passe chiffré ; rien n'est encore en vigueur.
pub fn preparer(s: &Stockage, x: Saisie) -> Result<ConfigAnnuaire> {
    if !adresse_valide(x.adresse) {
        bail!("annuaire : adresse IPv4 du réseau d'administration attendue");
    }
    let actuel = config_active(s)?;
    let pem = x.ac.trim();
    let mut c = ConfigAnnuaire {
        genre: x.genre,
        nom: x.nom.trim().to_ascii_lowercase(),
        adresse: x.adresse,
        port: x.port,
        ac: match (pem, &actuel) {
            ("", Some(a)) => a.ac.clone(),
            ("", None) => bail!("annuaire : AC de l'annuaire (PEM) requise"),
            _ => sha256_hex(format!("{pem}\n").as_bytes()),
        },
        compte: x.compte.trim().into(),
        secret: "0".repeat(32),
        base: x.base.trim().into(),
        groupe: x.groupe.trim().into(),
        filtre: x.filtre.trim().into(),
        attribut: match (x.attribut.trim(), x.genre) {
            ("", Genre::ActiveDirectory) => "sAMAccountName".into(),
            ("", Genre::Autre) => "uid".into(),
            (a, _) => a.into(),
        },
        tls12: x.tls12,
    };
    c.controler()?;
    if !pem.is_empty() {
        if pem.len() > PEM_MAX {
            bail!("PEM trop long ({PEM_MAX} octets au plus)");
        }
        certificats(pem.as_bytes())?;
        ecrire_atomique(
            &dossier(s)?.join(format!("ac-{}.pem", c.ac)),
            format!("{pem}\n").as_bytes(),
        )?;
    }
    c.secret = if x.mot_de_passe.is_empty() {
        // Le mot de passe en place ne part jamais vers un autre serveur ni sous une autre AC.
        actuel
            .filter(|a| {
                (&a.nom, a.adresse, a.port, &a.ac, &a.compte)
                    == (&c.nom, c.adresse, c.port, &c.ac, &c.compte)
            })
            .map(|a| a.secret)
            .context("mot de passe du compte de service à saisir (connexion modifiée)")?
    } else {
        deposer_secret(s, &x.mot_de_passe)?
    };
    Ok(c)
}

/// Met en vigueur un réglage validé : journal d'abord, puis `actif.json` et la cible du pare-feu.
pub fn appliquer(
    s: &Stockage,
    c: Option<ConfigAnnuaire>,
    acteur: &str,
    par: &str,
    t: u64,
) -> Result<()> {
    let d = dossier(s)?;
    if let Some(c) = &c {
        c.controler()?;
        lire_ac(s, &c.ac)?;
        lire_secret(s, &c.secret)?;
    }
    auditer(
        s,
        acteur,
        &match &c {
            Some(c) => format!("annuaire-regle:{}", c.cible()),
            None => "annuaire-arrete".into(),
        },
    )?;
    if c.as_ref().is_some_and(|c| c.tls12) {
        auditer(s, acteur, AUDIT_TLS12)?;
    }
    // État d'un autre réglage : il ne dirait rien de celui-ci.
    let _ = std::fs::remove_file(d.join("etat.json"));
    let garde = c.as_ref().map(|c| format!("secret-{}.json", c.secret));
    ecrire_atomique(
        &d.join("pare-feu"),
        match &c {
            Some(c) => format!("tcp {} {}\n", c.adresse, c.port),
            None => "aucun\n".into(),
        }
        .as_bytes(),
    )?;
    ecrire_atomique(
        &d.join("actif.json"),
        &serde_json::to_vec_pretty(&Actif {
            config: c,
            regle_le: t,
            par: par.into(),
        })?,
    )?;
    // Mots de passe remplacés, et ceux des demandes abandonnées.
    for f in std::fs::read_dir(&d)? {
        let f = f?;
        let nom = f.file_name().to_string_lossy().into_owned();
        if nom.starts_with("secret-") && Some(&nom) != garde.as_ref() {
            std::fs::remove_file(f.path())?;
        }
    }
    Ok(())
}

fn auditer(s: &Stockage, acteur: &str, action: &str) -> Result<()> {
    s.auditer(
        acteur,
        Evenement::Administration {
            action: action.into(),
        },
    )
}

// ───────────────────────────── Lecture ───────────────────────────────────────────────────────

/// Personnes lues, sans les comptes désactivés ou expirés (comptés à part).
#[derive(Debug, PartialEq, Eq)]
pub struct Lecture {
    pub entrees: Vec<EntreeAnnuaire>,
    pub desactives: u64,
}

/// Dit ce qu'il faut corriger ; le détail technique suit.
fn expliquer(e: ldap3::LdapError) -> anyhow::Error {
    let t = e.to_string();
    let cause = if t.contains("UnknownIssuer") || t.contains("BadSignature") {
        "le certificat de l'annuaire n'est pas signé par l'AC donnée"
    } else if t.contains("not valid for name") {
        "le certificat de l'annuaire ne porte pas ce nom de serveur"
    } else if t.contains("certificate expired") {
        "le certificat de l'annuaire a expiré (ou l'horloge du serveur est fausse)"
    } else if t.contains("certificate not valid yet") {
        "le certificat de l'annuaire n'est pas encore valable : vérifier la date et l'heure du serveur"
    } else if t.contains("ProtocolVersion") || t.contains("HandshakeFailure") {
        "l'annuaire ne parle pas TLS 1.3 : le mettre à jour, ou accepter TLS 1.2"
    } else if t.contains("rc=49") {
        "compte de service ou mot de passe refusé par l'annuaire"
    } else if t.contains("rc=32") {
        "la base n'existe pas dans l'annuaire"
    } else {
        "échange avec l'annuaire interrompu"
    };
    anyhow!("{cause} ({t})")
}

/// Compte désactivé (`ACCOUNTDISABLE`) ou expiré (`accountExpires`, en 100 ns depuis 1601).
fn hors_service(controle: Option<&str>, expire: Option<&str>, t: u64) -> bool {
    let desactive = controle
        .and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|v| v & 2 != 0);
    let expire = expire
        .and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|v| v != 0 && v != i64::MAX && v / 10_000_000 - 11_644_473_600 <= t as i64);
    desactive || expire
}

/// Liaison du compte de service, recherche paginée, déconnexion.
pub fn lire_annuaire(s: &Stockage, c: &ConfigAnnuaire, t: u64) -> Result<Lecture> {
    c.controler()?;
    let mdp = lire_secret(s, &c.secret)?;
    let tls = c.tls(s)?;
    let flux = TcpStream::connect_timeout(
        &SocketAddrV4::new(c.adresse, c.port).into(),
        DELAI_CONNEXION,
    )
    .with_context(|| format!("annuaire injoignable à {}", c.cible()))?;
    let reglages = LdapConnSettings::new()
        .set_conn_timeout(DELAI)
        .set_std_stream(StdStream::Tcp(flux))
        .set_config(tls);
    let mut ldap = LdapConn::with_settings(reglages, &format!("ldaps://{}:{}", c.nom, c.port))
        .map_err(expliquer)?;
    ldap.with_timeout(DELAI)
        .simple_bind(&c.compte, &mdp)
        .and_then(|r| r.success())
        .map_err(expliquer)?;
    let id_stable = match c.genre {
        Genre::ActiveDirectory => "objectGUID",
        Genre::Autre => "entryUUID",
    };
    let mut attributs = vec![c.attribut.as_str(), id_stable];
    if c.genre == Genre::ActiveDirectory {
        attributs.extend(["userAccountControl", "accountExpires"]);
    }
    let adaptateurs: Vec<Box<dyn Adapter<_, _>>> = vec![
        Box::new(EntriesOnly::new()),
        Box::new(PagedResults::new(PAGE)),
    ];
    let mut l = Lecture {
        entrees: Vec::new(),
        desactives: 0,
    };
    let mut recherche = ldap
        .with_timeout(DELAI)
        .streaming_search_with(
            adaptateurs,
            &c.base,
            Scope::Subtree,
            &c.filtre_effectif(),
            attributs,
        )
        .map_err(expliquer)?;
    while let Some(e) = recherche.next().map_err(expliquer)? {
        let e = SearchEntry::construct(e);
        // Un attribut binaire dont une valeur est par hasard de l'UTF-8 arrive avec les textes.
        let valeur = |nom: &str| {
            let texte = e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(nom));
            let binaire = e
                .bin_attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(nom));
            texte
                .and_then(|(_, v)| v.iter().min())
                .map(|v| v.clone().into_bytes())
                .or_else(|| binaire.and_then(|(_, v)| v.iter().min().cloned()))
        };
        let texte = |nom: &str| valeur(nom).and_then(|v| String::from_utf8(v).ok());
        let Some(identifiant) = texte(&c.attribut) else {
            continue;
        };
        let controle = texte("userAccountControl");
        if c.genre == Genre::ActiveDirectory && controle.is_none() {
            // Sinon un compte désactivé passerait pour actif.
            bail!("le compte de service ne peut pas lire l'état des comptes (userAccountControl)");
        }
        if hors_service(controle.as_deref(), texte("accountExpires").as_deref(), t) {
            l.desactives += 1;
            continue;
        }
        l.entrees.push(EntreeAnnuaire {
            identifiant,
            id: valeur(id_stable).map(|v| match c.genre {
                Genre::ActiveDirectory => ::hex::encode(v),
                Genre::Autre => String::from_utf8_lossy(&v).to_ascii_lowercase(),
            }),
        });
        if l.entrees.len() > UTILISATEURS_MAX {
            bail!("annuaire : plus de {UTILISATEURS_MAX} comptes, préciser le groupe");
        }
    }
    recherche.result().success().map_err(expliquer)?;
    let _ = ldap.unbind();
    Ok(l)
}

// ───────────────────────────── Synchronisation ───────────────────────────────────────────────

/// Dernière tentative (`etat.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Etat {
    pub le: u64,
    pub reussie_le: Option<u64>,
    pub erreur: Option<String>,
    pub bilan: Option<BilanImport>,
    /// Comptes désactivés ou expirés dans l'annuaire, non importés.
    pub desactives: u64,
}

pub fn lire_etat(s: &Stockage) -> Result<Option<Etat>> {
    lire_borne(&dossier(s)?.join("etat.json"), 8192)?
        .map(|o| serde_json::from_slice(&o).context("annuaire/etat.json illisible"))
        .transpose()
}

pub fn phrase(b: &BilanImport, desactives: u64) -> String {
    format!(
        "{} actifs, {} ajoutés, {} retirés, {} renommés ; laissés de côté : {} désactivés ou expirés, {} de forme invalide, {} déjà pris par un compte local.",
        b.actifs, b.ajoutes, b.retires, b.renommes, desactives, b.ignores, b.conflits
    )
}

/// Lit l'annuaire et dit ce qui changerait ; rien n'est écrit.
pub fn essayer(s: &Stockage, t: u64) -> Result<(BilanImport, u64)> {
    let c = config_active(s)?.context("annuaire non réglé")?;
    let l = lire_annuaire(s, &c, t)?;
    Ok((
        Utilisateurs::ouvrir(s)?.simuler(&l.entrees, t)?,
        l.desactives,
    ))
}

/// Synchronise les comptes. `en_nombre` : départs en nombre confirmés. `automatique` : le journal ne
/// reçoit que les changements, la première erreur d'une série et le retour.
pub fn synchroniser(
    s: &Stockage,
    en_nombre: bool,
    automatique: bool,
    acteur: &str,
    t: u64,
) -> Result<(BilanImport, u64)> {
    let c = config_active(s)?.context("annuaire non réglé")?;
    let r = lire_annuaire(s, &c, t).and_then(|l| {
        let b = Utilisateurs::ouvrir(s)?.synchroniser(
            &l.entrees,
            "annuaire",
            en_nombre,
            automatique,
            acteur,
            t,
        )?;
        Ok((b, l.desactives))
    });
    let avant = lire_etat(s).ok().flatten().unwrap_or_default();
    let mut etat = Etat {
        le: t,
        ..avant.clone()
    };
    match &r {
        Ok((b, d)) => {
            etat.reussie_le = Some(t);
            etat.erreur = None;
            etat.bilan = Some(b.clone());
            etat.desactives = *d;
            if avant.erreur.is_some() {
                auditer(s, acteur, "annuaire-retabli")?;
            }
        }
        Err(e) => {
            etat.erreur = Some(format!("{e:#}").chars().take(500).collect());
            if !automatique || avant.erreur.is_none() {
                auditer(s, acteur, "synchronisation-annuaire-refusee")?;
            }
        }
    }
    ecrire_atomique(
        &dossier(s)?.join("etat.json"),
        &serde_json::to_vec_pretty(&etat)?,
    )?;
    r
}

/// Alertes de la page Annuaire et du tableau de bord.
pub fn alertes(s: &Stockage, t: u64) -> Vec<String> {
    let lire = || -> Result<Vec<String>> {
        let Some(a) = lire_actif(s)?.filter(|a| a.config.is_some()) else {
            return Ok(Vec::new());
        };
        let e = lire_etat(s)?.unwrap_or_default();
        let mut v = Vec::new();
        if e.reussie_le.unwrap_or(a.regle_le) + RETARD_S < t {
            v.push(format!(
                "Annuaire non synchronisé depuis le {} : les départs ne sont plus pris en compte. {}",
                date_utc(e.reussie_le.unwrap_or(a.regle_le)),
                e.erreur.as_deref().unwrap_or("Aucune tentative récente.")
            ));
        } else if let Some(m) = &e.erreur {
            v.push(format!(
                "Dernière synchronisation de l'annuaire refusée : {m}"
            ));
        }
        if let Some(n) = e.bilan.map(|b| b.conflits).filter(|n| *n > 0) {
            v.push(format!(
                "{} : un compte local porte déjà le même identifiant. Reliez-le (page Utilisateurs) ou renommez-le.",
                crate::pages::nombre(
                    n,
                    "personne de l'annuaire n'est pas importée",
                    "personnes de l'annuaire ne sont pas importées"
                )
            ));
        }
        Ok(v)
    };
    lire().unwrap_or_else(|e| vec![format!("{e:#}")])
}

// ───────────────────────────── Commande (console du serveur) ─────────────────────────────────

/// `barbacane-web annuaire REGISTRE.conf ACTION`, sous barbacane-svc : essai, synchronisation (la
/// minuterie passe par `--automatique`), et premier réglage. Dès qu'un compte de la Console existe, le
/// réglage passe par elle et sa double validation.
pub fn commande(registre: &std::path::Path, args: &[&str], entree: &str) -> Result<Value> {
    let admin = Admin::ouvrir(barbacane_passerelle::Config::lire(registre)?)?;
    let (s, acteur, t) = (&admin.stockage, admin.acteur(), maintenant());
    let console_ouverte = Comptes::ouvrir(s.dossier())?.existe();
    let hors_console = || {
        if console_ouverte {
            bail!("la Console est ouverte : régler l'annuaire dans la Console, page Annuaire");
        }
        Ok(())
    };
    let bilan = |(b, d): (BilanImport, u64)| json!({"bilan": b, "desactives": d});
    match args {
        ["etat"] => {
            let e = lire_etat(s)?;
            let mut v = json!({
                "relie": false,
                "derniere_tentative": e.as_ref().map(|e| date_utc(e.le)),
                "derniere_reussite": e.as_ref().and_then(|e| e.reussie_le).map(date_utc),
                "erreur": e.as_ref().and_then(|e| e.erreur.clone()),
                "bilan": e.as_ref().and_then(|e| e.bilan.clone()),
                "alertes": alertes(s, t),
            });
            if let Some(c) = config_active(s)? {
                v["relie"] = json!(true);
                v["reglage"] = json!({"type": c.genre, "nom": c.nom, "adresse": c.adresse, "port": c.port,
                    "autorite": resume_ac(s, &c.ac), "compte": c.compte, "base": c.base, "groupe": c.groupe,
                    "filtre": c.filtre_effectif(), "attribut": c.attribut, "tls12": c.tls12});
            }
            Ok(v)
        }
        ["essayer"] => {
            auditer(s, acteur, "essai-annuaire")?;
            essayer(s, t).map(bilan)
        }
        ["synchroniser"] => synchroniser(s, false, false, acteur, t).map(bilan),
        ["synchroniser", "--confirmer-departs"] => {
            synchroniser(s, true, false, acteur, t).map(bilan)
        }
        ["synchroniser", "--automatique"] => {
            if config_active(s)?.is_none() {
                return Ok(json!("aucun annuaire relié"));
            }
            synchroniser(s, false, true, "annuaire-automatique", t).map(bilan)
        }
        ["configurer"] => {
            hors_console()?;
            let c = preparer(
                s,
                serde_json::from_str(entree).context("réglage de l'annuaire")?,
            )?;
            let r = json!({"annuaire": c.cible(), "autorite": resume_ac(s, &c.ac), "filtre": c.filtre_effectif()});
            appliquer(s, Some(c), acteur, acteur, t)?;
            Ok(r)
        }
        ["arreter"] => {
            hors_console()?;
            appliquer(s, None, acteur, acteur, t)?;
            Ok(json!("annuaire arrêté, comptes importés gardés"))
        }
        _ => bail!(
            "action : etat, essayer, synchroniser [--confirmer-departs | --automatique], configurer, arreter"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ConfigAnnuaire {
        ConfigAnnuaire {
            genre: Genre::ActiveDirectory,
            nom: "dc1.exemple.invalid".into(),
            adresse: Ipv4Addr::new(10, 0, 0, 5),
            port: 636,
            ac: "a".repeat(64),
            compte: "CN=svc,DC=x".into(),
            secret: "b".repeat(32),
            base: "DC=x".into(),
            groupe: String::new(),
            filtre: String::new(),
            attribut: "sAMAccountName".into(),
            tls12: false,
        }
    }

    #[test]
    fn reglages_refuses() {
        config().controler().unwrap();
        type Change = fn(&mut ConfigAnnuaire);
        let mauvais: [Change; 10] = [
            |c| c.port = 0,
            |c| c.nom = "a/b".into(),
            |c| c.compte = String::new(),
            |c| c.compte = "a\nb".into(),
            |c| c.base = "exemple".into(),
            |c| c.groupe = "Barbacane".into(),
            |c| c.filtre = "objectClass=(user".into(),
            |c| (c.groupe, c.filtre) = ("CN=g".into(), "(a=b)".into()),
            |c| c.attribut = "sam;x".into(),
            |c| c.secret = "../x".into(),
        ];
        for (i, m) in mauvais.iter().enumerate() {
            let mut c = config();
            m(&mut c);
            assert!(c.controler().is_err(), "cas {i}");
        }
    }

    #[test]
    fn filtre_calcule_et_echappe() {
        let mut c = config();
        c.groupe = "CN=Bornes (site)*,DC=x".into();
        assert_eq!(
            c.filtre_effectif(),
            "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Bornes \\28site\\29\\2a,DC=x))"
        );
        c.controler().unwrap();
        c.genre = Genre::Autre;
        c.attribut = "uid".into();
        c.groupe = String::new();
        assert_eq!(c.filtre_effectif(), "(&(uid=*))");
        c.filtre = "(uid=a*)".into();
        assert_eq!(c.filtre_effectif(), "(uid=a*)");
    }

    #[test]
    fn comptes_hors_service() {
        let t = 1_800_000_000;
        let ft = |s: i64| ((s + 11_644_473_600) * 10_000_000).to_string();
        assert!(!hors_service(Some("512"), Some("0"), t));
        assert!(!hors_service(Some("66048"), Some("9223372036854775807"), t));
        assert!(!hors_service(None, None, t));
        assert!(hors_service(Some("514"), None, t));
        assert!(hors_service(Some("512"), Some(&ft(t as i64 - 1)), t));
        assert!(!hors_service(Some("512"), Some(&ft(t as i64 + 60)), t));
    }
}
