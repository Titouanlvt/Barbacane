//! Utilisateurs, sites et clés USB (`docs/suite/serveur-utilisateurs.md`).
//!
//! - Base `<registre>/utilisateurs/base.json` (0600) sous verrou exclusif `base.verrou`,
//!   réécrite atomiquement (même approche que le registre des bornes, aucune dépendance) ;
//! - comptes de l'annuaire (jamais de mot de passe d'annuaire), comptes locaux créés dans la
//!   Console, et comptes locaux reliés à une personne de l'annuaire (v2.14.0) ; leur origine est
//!   dans `origines.json`, à part : une version antérieure, remise par un retour arrière, refuserait
//!   un champ inconnu dans `base.json` ;
//! - PIN Barbacane dérivé par **Argon2id** (64 Mio, 3 passes) **poivré** par une clé du serveur
//!   (`poivre-pin`, 0600) : la base seule ne permet pas d'attaque hors ligne ;
//! - **pseudonyme** `u-<16 hex>` = HMAC-SHA256(`cle-pseudonyme`, identifiant) : seul nom porté
//!   par le journal d'audit ; la correspondance n'est lisible que dans cette base ;
//! - anti force brute : compte verrouillé après 5 échecs consécutifs (jusqu'au déverrouillage
//!   par un administrateur), borne bloquée après 5 échecs en 1 h (15 min, doublé à chaque
//!   blocage, 16 h au plus) ; réponse identique quel que soit le motif ;
//! - conservation : PIN effacé dès le retrait de l'annuaire, correspondance
//!   identifiant ↔ pseudonyme purgée 1 an après (exploitation des journaux d'un an).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use barbacane_audit::{Evenement, ResultatUtilisateur};
use barbacane_protocole::VERSION;
use barbacane_protocole::utilisateurs::{
    CLES_PAR_SITE_MAX, CleUsbAutorisee, DecisionUtilisateur, DemandeChangementPin,
    DemandeVerification, EntreeNonEnrolees, ModeUtilisateurs, PolitiqueSite, ReponseVerification,
    normaliser_fabricant, normaliser_identifiant, normaliser_serie, pin_acceptable,
};
use serde::{Deserialize, Serialize};

use crate::outils::{
    DOSSIER_PARTAGE, FICHIER_PARTAGE, aleatoire, ecrire_atomique_mode, sha256_hex,
};
use crate::registre::{Identite, SITE_INVALIDE, Stockage, site_valide};

/// Échecs consécutifs avant verrouillage d'un compte.
pub const ECHECS_COMPTE_MAX: u32 = 5;
/// Échecs sur une borne (fenêtre d'une heure) avant blocage de la borne.
pub const ECHECS_BORNE_MAX: u32 = 5;
pub const FENETRE_ECHECS_BORNE_S: u64 = 3600;
/// Premier blocage d'une borne ; doublé à chaque blocage dans les 24 h (6 fois au plus).
pub const BLOCAGE_BORNE_S: u64 = 15 * 60;
/// Durée d'une session utilisateur (rapports rattachés).
pub const DUREE_SESSION_S: u32 = 30 * 60;
/// Sessions conservées au plus.
pub const SESSIONS_MAX: usize = 1000;
/// Utilisateurs au plus (import refusé au-delà).
pub const UTILISATEURS_MAX: usize = 10_000;
/// Correspondance identifiant ↔ pseudonyme conservée après retrait de l'annuaire (journaux
/// conservés 1 an, conception §1) ; depuis la v2.3.0, la durée de conservation réglée dans la
/// Console une fois en vigueur (`conservation::duree_correspondances_s`), sinon celle-ci.
pub const CONSERVATION_S: u64 = 365 * 86400;
/// Longueur du PIN tiré à la réinitialisation (affiché une fois, à changer au premier usage).
pub const LONGUEUR_PIN_INITIAL: usize = 8;
/// Paramètres Argon2id (RFC 9106, 2e choix recommandé : 64 Mio ; 3 passes ; 1 voie).
pub use barbacane_cles::secrets::{ARGON2_MEMOIRE_KIO, ARGON2_PASSES};

/// Une seule dérivation Argon2 à la fois dans le processus : mémoire bornée (64 Mio) même
/// sous attaque, et vérification + enregistrement de l'échec sans entrelacement.
static ARGON2: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Utilisateur {
    /// Identifiant normalisé (annuaire).
    pub identifiant: String,
    /// `u-<16 hex>` : seul nom écrit dans le journal d'audit.
    pub pseudonyme: String,
    /// Présent dans le dernier import de l'annuaire.
    pub actif: bool,
    pub ajoute_le: u64,
    pub retire_le: Option<u64>,
    /// PHC Argon2id poivré ; jamais le PIN.
    pub pin: Option<String>,
    pub pin_le: Option<u64>,
    /// PIN tiré par un administrateur : à changer avant toute utilisation.
    pub pin_a_changer: bool,
    pub echecs: u32,
    pub verrouille_le: Option<u64>,
    pub derniere_verification: Option<u64>,
    #[serde(skip)]
    pub origine: Origine,
}

/// D'où vient un compte (`origines.json`, par pseudonyme). Valeur par défaut : compte de l'annuaire
/// importé avant la v2.14.0.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origine {
    /// Créé dans la Console ; jamais retiré par une synchronisation, sauf s'il est relié.
    pub local: bool,
    /// `objectGUID` ou `entryUUID` : suit la personne quand son identifiant change, et distingue
    /// deux personnes qui ont porté le même.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_annuaire: Option<String>,
    /// Compte local relié : identifiant de la personne dans l'annuaire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifiant_annuaire: Option<String>,
}

/// Une personne lue dans l'annuaire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntreeAnnuaire {
    pub identifiant: String,
    pub id: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origines {
    comptes: BTreeMap<String, Origine>,
    /// Personnes non importées : un compte local porte déjà leur identifiant.
    conflits: Vec<EntreeAnnuaire>,
    /// Voir [`Utilisateurs::repere_poivre`]. Absent : PIN posés avant la v2.14.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    poivre: Option<String>,
}

impl Utilisateur {
    /// Le PIN choisi n'est plus vérifiable (serveur réinstallé, puis sauvegarde restaurée) : en poser un autre.
    pub fn pin_a_refaire(&self) -> bool {
        self.actif && self.pin.is_none() && self.pin_le.is_some()
    }

    /// Identifiant dans l'annuaire ; `None` : compte local non relié.
    pub fn dans_annuaire(&self) -> Option<&str> {
        if self.origine.local {
            self.origine.identifiant_annuaire.as_deref()
        } else {
            Some(&self.identifiant)
        }
    }

    fn repond_a(&self, identifiant: &str) -> bool {
        self.identifiant == identifiant || self.dans_annuaire() == Some(identifiant)
    }

    fn retirer(&mut self, t: u64) {
        self.actif = false;
        self.retire_le = Some(t);
        self.effacer_pin();
    }

    fn effacer_pin(&mut self) {
        self.pin = None;
        self.pin_le = None;
        self.pin_a_changer = false;
        self.echecs = 0;
        self.verrouille_le = None;
    }
}

/// Réglages d'un site (défauts : mode Aucun, D13 ; clés non enrôlées admises en entrée, v1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReglageSite {
    pub mode: ModeUtilisateurs,
    pub entree_non_enrolees: EntreeNonEnrolees,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleUsb {
    /// `usb-<8 hex>` tiré par le serveur.
    pub id: String,
    pub fabricant: String,
    pub serie: String,
    pub libelle: String,
    /// `None` : tous les sites.
    pub site: Option<String>,
    pub entree: bool,
    pub sortie: bool,
    pub enrolee_le: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EchecsBorne {
    pub echecs: u32,
    pub dernier_echec: u64,
    pub blocages: u32,
    pub bloquee_jusqua: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionUtilisateur {
    /// SHA-256 de l'identifiant de session (l'identifiant lui-même n'est pas conservé).
    pub empreinte: String,
    pub borne: String,
    pub pseudonyme: String,
    pub expire_le: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub le: u64,
    pub source: String,
    pub actifs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaseUtilisateurs {
    pub version: u16,
    /// Croît à chaque changement de politique (mode, entrée, clés).
    pub version_politique: u64,
    pub sites: BTreeMap<String, ReglageSite>,
    pub utilisateurs: Vec<Utilisateur>,
    pub cles_usb: Vec<CleUsb>,
    /// Échecs par uuid de borne.
    pub bornes: BTreeMap<String, EchecsBorne>,
    pub sessions: Vec<SessionUtilisateur>,
    /// Dernière version de politique servie à chaque borne (audit au changement).
    pub politique_servie: BTreeMap<String, u64>,
    pub dernier_import: Option<Import>,
    #[serde(skip)]
    pub conflits: Vec<EntreeAnnuaire>,
    #[serde(skip)]
    pub poivre: Option<String>,
}

impl Default for BaseUtilisateurs {
    fn default() -> Self {
        BaseUtilisateurs {
            version: 1,
            version_politique: 1,
            sites: BTreeMap::new(),
            utilisateurs: Vec::new(),
            cles_usb: Vec::new(),
            bornes: BTreeMap::new(),
            sessions: Vec::new(),
            politique_servie: BTreeMap::new(),
            dernier_import: None,
            conflits: Vec::new(),
            poivre: None,
        }
    }
}

impl BaseUtilisateurs {
    pub fn reglage(&self, site: &str) -> ReglageSite {
        self.sites.get(site).copied().unwrap_or_default()
    }

    /// Compte qui répond à cet identifiant : l'actif (un compte relié répond aussi à celui de
    /// l'annuaire), sinon le dernier retiré.
    pub fn utilisateur(&self, identifiant: &str) -> Option<&Utilisateur> {
        self.indice(identifiant).map(|i| &self.utilisateurs[i])
    }

    fn utilisateur_mut(&mut self, identifiant: &str) -> Option<&mut Utilisateur> {
        self.indice(identifiant).map(|i| &mut self.utilisateurs[i])
    }

    fn indice(&self, identifiant: &str) -> Option<usize> {
        self.utilisateurs
            .iter()
            .enumerate()
            .filter(|(_, u)| u.repond_a(identifiant))
            .max_by_key(|(_, u)| (u.actif, u.retire_le))
            .map(|(i, _)| i)
    }

    fn libre(&self, identifiant: &str) -> Result<()> {
        if self.utilisateur(identifiant).is_some_and(|u| u.actif) {
            bail!("identifiant déjà utilisé");
        }
        Ok(())
    }

    fn indice_local(&self, identifiant: &str) -> Result<usize> {
        let i = self
            .indice(identifiant)
            .filter(|i| self.utilisateurs[*i].actif)
            .context("utilisateur inconnu ou retiré")?;
        if !self.utilisateurs[i].origine.local {
            bail!("compte de l'annuaire : il se gère dans l'annuaire");
        }
        Ok(i)
    }

    fn controler_nombre(&self) -> Result<()> {
        if self.utilisateurs.iter().filter(|u| u.actif).count() > UTILISATEURS_MAX {
            bail!("plus de {UTILISATEURS_MAX} utilisateurs");
        }
        Ok(())
    }

    fn fermer_sessions(&mut self, pseudonyme: &str) {
        self.sessions.retain(|s| s.pseudonyme != pseudonyme);
    }

    pub fn par_pseudonyme(&self, pseudonyme: &str) -> Option<&Utilisateur> {
        self.utilisateurs
            .iter()
            .find(|u| u.pseudonyme == pseudonyme)
    }

    /// Clés valables pour un site (celles du site et celles de tous les sites).
    pub fn cles_du_site(&self, site: &str) -> impl Iterator<Item = &CleUsb> {
        self.cles_usb
            .iter()
            .filter(move |c| c.site.as_deref().is_none_or(|s| s == site))
    }

    /// Politique servie aux bornes d'un site.
    pub fn politique(&self, site: &str, t: u64) -> PolitiqueSite {
        let r = self.reglage(site);
        PolitiqueSite {
            version: VERSION,
            site: site.into(),
            mode: r.mode,
            version_politique: self.version_politique,
            entree_non_enrolees: r.entree_non_enrolees,
            cles: self
                .cles_du_site(site)
                .map(|c| CleUsbAutorisee {
                    fabricant: c.fabricant.clone(),
                    serie: c.serie.clone(),
                    entree: c.entree,
                    sortie: c.sortie,
                })
                .collect(),
            heure_serveur: t,
        }
    }

    /// Borne bloquée à l'instant `t` : secondes restantes.
    pub fn attente_borne(&self, uuid: &str, t: u64) -> Option<u64> {
        self.bornes
            .get(uuid)
            .map(|b| b.bloquee_jusqua)
            .filter(|j| *j > t)
            .map(|j| j - t)
    }

    /// Purge : correspondances retirées depuis plus que la durée de conservation, sessions
    /// échues, compteurs de bornes sans échec depuis 24 h. Renvoie le nombre d'utilisateurs
    /// purgés.
    fn purger(&mut self, t: u64, conservation_s: u64) -> u64 {
        let avant = self.utilisateurs.len();
        self.utilisateurs
            .retain(|u| u.retire_le.is_none_or(|r| r + conservation_s > t));
        self.sessions.retain(|s| s.expire_le > t);
        self.bornes
            .retain(|_, b| b.bloquee_jusqua > t || b.dernier_echec + 86400 > t);
        (avant - self.utilisateurs.len()) as u64
    }

    /// Échec sur une borne ; renvoie la fin du blocage s'il vient d'être décidé.
    fn echec_borne(&mut self, uuid: &str, t: u64) -> Option<u64> {
        let b = self.bornes.entry(uuid.to_owned()).or_default();
        if b.dernier_echec + FENETRE_ECHECS_BORNE_S <= t {
            b.echecs = 0;
        }
        b.echecs += 1;
        b.dernier_echec = t;
        if b.echecs < ECHECS_BORNE_MAX {
            return None;
        }
        b.blocages = if b.bloquee_jusqua + 86400 <= t {
            1
        } else {
            b.blocages + 1
        };
        b.echecs = 0;
        b.bloquee_jusqua = t + (BLOCAGE_BORNE_S << (b.blocages - 1).min(6));
        Some(b.bloquee_jusqua)
    }

    fn ouvrir_session(&mut self, borne: &str, pseudonyme: &str, t: u64) -> String {
        let id = hex::encode(aleatoire::<16>());
        if self.sessions.len() >= SESSIONS_MAX {
            self.sessions.sort_by_key(|s| s.expire_le);
            self.sessions.remove(0);
        }
        self.sessions.push(SessionUtilisateur {
            empreinte: sha256_hex(id.as_bytes()),
            borne: borne.into(),
            pseudonyme: pseudonyme.into(),
            expire_le: t + u64::from(DUREE_SESSION_S),
        });
        id
    }

    /// Session valide d'une borne : pseudonyme de l'utilisateur (rapports, étape 3).
    pub fn session(&self, borne: &str, id: &str, t: u64) -> Option<&str> {
        let h = sha256_hex(id.as_bytes());
        self.sessions
            .iter()
            .find(|s| s.empreinte == h && s.borne == borne && s.expire_le > t)
            .map(|s| s.pseudonyme.as_str())
    }
}

/// Résultat d'un import.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BilanImport {
    pub ajoutes: u64,
    pub retires: u64,
    pub actifs: u64,
    /// Identifiants de l'annuaire non conformes (`[a-z0-9._-]`, 1 à 64), ignorés.
    pub ignores: u64,
    /// Même personne (`id`), nouvel identifiant : compte et PIN gardés.
    pub renommes: u64,
    /// Identifiants déjà portés par un compte local non relié : non importés.
    pub conflits: u64,
}

/// Au-delà de ce nombre de départs, une synchronisation qui retire plus de la moitié des comptes
/// suivis est refusée : filtre ou base erronés plus probables, et les PIN effacés ne reviennent pas.
pub const DEPARTS_SANS_ACCORD: u64 = 10;

fn identifiant_saisi(s: &str) -> Result<String> {
    normaliser_identifiant(s)
        .context("identifiant invalide : a-z, 0-9, « . », « _ » et « - », 64 au plus")
}

/// Entrées normalisées, triées, sans doublon, et nombre d'identifiants non conformes.
fn normaliser_entrees(entrees: &[EntreeAnnuaire]) -> Result<(Vec<EntreeAnnuaire>, u64)> {
    let mut liste: Vec<EntreeAnnuaire> = entrees
        .iter()
        .filter_map(|e| {
            Some(EntreeAnnuaire {
                identifiant: normaliser_identifiant(&e.identifiant)?,
                id: e.id.clone(),
            })
        })
        .collect();
    let ignores = (entrees.len() - liste.len()) as u64;
    liste.sort_by(|a, b| (&a.identifiant, &a.id).cmp(&(&b.identifiant, &b.id)));
    liste.dedup_by(|a, b| a.identifiant == b.identifiant);
    if liste.is_empty() {
        bail!("import refusé : aucun identifiant valide (filtre de l'annuaire à vérifier)");
    }
    if liste.len() > UTILISATEURS_MAX {
        bail!("import refusé : plus de {UTILISATEURS_MAX} identifiants");
    }
    Ok((liste, ignores))
}

fn nouveau_compte(
    identifiant: String,
    pseudonyme: String,
    origine: Origine,
    t: u64,
) -> Utilisateur {
    Utilisateur {
        identifiant,
        pseudonyme,
        actif: true,
        ajoute_le: t,
        retire_le: None,
        pin: None,
        pin_le: None,
        pin_a_changer: false,
        echecs: 0,
        verrouille_le: None,
        derniere_verification: None,
        origine,
    }
}

/// Décision interne d'une vérification (avant réponse).
struct Constat {
    resultat: ResultatUtilisateur,
    pseudonyme: Option<String>,
    attente: Option<u64>,
}

fn reponse(
    decision: DecisionUtilisateur,
    session: Option<String>,
    attente: Option<u64>,
    t: u64,
) -> ReponseVerification {
    ReponseVerification {
        version: VERSION,
        decision,
        duree_session_s: session.as_ref().map(|_| DUREE_SESSION_S),
        session,
        attente_s: attente.map(|a| a.min(u64::from(u32::MAX)) as u32),
        heure_serveur: t,
    }
}

fn refusee(attente: Option<u64>, t: u64) -> ReponseVerification {
    reponse(DecisionUtilisateur::Refusee, None, attente, t)
}

/// Lit (ou crée, 0600) un secret de 32 octets ; refusé s'il est lisible par d'autres comptes.
fn secret(chemin: &Path) -> Result<[u8; 32]> {
    match std::fs::read(chemin) {
        Ok(o) => {
            let mode = std::fs::metadata(chemin)?.permissions().mode();
            if mode & 0o077 != 0 {
                bail!(
                    "{} : accessible à d'autres comptes (0600 attendu)",
                    chemin.display()
                );
            }
            o.try_into()
                .map_err(|_| anyhow::anyhow!("{} : 32 octets attendus", chemin.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let s = aleatoire::<32>();
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(chemin)
                .with_context(|| format!("création de {}", chemin.display()))?;
            std::io::Write::write_all(&mut f, &s)?;
            f.sync_all()?;
            Ok(s)
        }
        Err(e) => Err(e).with_context(|| format!("lecture de {}", chemin.display())),
    }
}

/// Tire un PIN initial de [`LONGUEUR_PIN_INITIAL`] chiffres, uniforme, acceptable.
pub fn tirer_pin() -> String {
    const N: u64 = 100_000_000;
    loop {
        let v = u64::from_le_bytes(aleatoire::<8>());
        if v >= u64::MAX - u64::MAX % N {
            continue;
        }
        let pin = format!("{:08}", v % N);
        if pin_acceptable(&pin) {
            return pin;
        }
    }
}

/// Base des utilisateurs, sites et clés USB.
#[derive(Debug, Clone)]
pub struct Utilisateurs {
    dossier: PathBuf,
    stockage: Stockage,
    secrets: Secrets,
}

/// Poivre des PIN et clé des pseudonymes : dans le TPM, utilisés par le service des clés
/// (production, v2.4.0) ; en fichiers 0600 pour les essais.
#[derive(Debug, Clone)]
enum Secrets {
    Fichiers {
        cle_pseudonyme: zeroize::Zeroizing<[u8; 32]>,
        poivre: zeroize::Zeroizing<[u8; 32]>,
    },
    Service(barbacane_cles::Client),
}

/// Un annuaire est relié (réglé par la Console, `barbacane_web::annuaire`) : ses comptes ne se retirent
/// que par lui. Dans le doute, oui.
pub fn annuaire_relie(s: &Stockage) -> bool {
    match std::fs::read_to_string(s.dossier().join("annuaire/pare-feu")) {
        Ok(l) => l.trim() != "aucun",
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

impl Utilisateurs {
    pub fn ouvrir(stockage: &Stockage) -> Result<Utilisateurs> {
        let dossier = stockage.dossier().join("utilisateurs");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(DOSSIER_PARTAGE)
            .create(&dossier)
            .with_context(|| format!("dossier {}", dossier.display()))?;
        let secrets = match stockage.cles() {
            Some(c) => Secrets::Service(c.clone()),
            None => {
                stockage.refuser_fichiers_si_tpm(&dossier)?;
                Secrets::Fichiers {
                    cle_pseudonyme: zeroize::Zeroizing::new(secret(
                        &dossier.join("cle-pseudonyme"),
                    )?),
                    poivre: zeroize::Zeroizing::new(secret(&dossier.join("poivre-pin"))?),
                }
            }
        };
        Ok(Utilisateurs {
            secrets,
            dossier,
            stockage: stockage.clone(),
        })
    }

    pub fn dossier(&self) -> &Path {
        &self.dossier
    }

    /// Stockage (journal d'audit) de la base.
    pub fn stockage(&self) -> &Stockage {
        &self.stockage
    }

    /// Pseudonyme d'un identifiant : `u-` + 64 bits de HMAC-SHA256.
    pub fn pseudonyme(&self, identifiant: &str) -> Result<String> {
        match &self.secrets {
            Secrets::Fichiers { cle_pseudonyme, .. } => Ok(barbacane_cles::secrets::pseudonyme(
                cle_pseudonyme,
                identifiant,
            )),
            Secrets::Service(c) => c.pseudonyme(identifiant),
        }
    }

    /// Poivre des bornes (PIN d'administration nominatifs, v2.6.0) : dérivé du poivre des PIN
    /// par le service des clés (fichiers : même dérivation, essais seulement).
    pub fn poivre_pins_bornes(&self) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        match &self.secrets {
            Secrets::Fichiers { poivre, .. } => Ok(zeroize::Zeroizing::new(
                barbacane_cles::secrets::poivre_pins_bornes(poivre),
            )),
            Secrets::Service(c) => c.poivre_pins_bornes(),
        }
    }

    /// Reconnaît le poivre sans le révéler. Il n'est pas dans les sauvegardes : après une réinstallation,
    /// il est neuf et aucun PIN restauré ne se vérifie plus.
    pub fn repere_poivre(&self) -> Result<String> {
        let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*self.poivre_pins_bornes()?);
        let r = ring::hmac::sign(&k, b"barbacane repere du poivre");
        Ok(hex::encode(&r.as_ref()[..8]))
    }

    fn hacher(&self, pin: &str) -> Result<String> {
        match &self.secrets {
            Secrets::Fichiers { poivre, .. } => barbacane_cles::secrets::hacher_pin(poivre, pin),
            Secrets::Service(c) => c.hacher_pin(pin),
        }
    }

    /// Vérifie un PIN contre un PHC ; `None` : hachage factice (temps identique).
    fn verifier_pin(&self, phc: Option<&str>, pin: &str) -> Result<bool> {
        match &self.secrets {
            Secrets::Fichiers { poivre, .. } => {
                barbacane_cles::secrets::verifier_pin(poivre, phc, pin)
            }
            Secrets::Service(c) => c.verifier_pin(phc, pin),
        }
    }

    fn auditer(&self, acteur: &str, e: Evenement) -> Result<()> {
        self.stockage.auditer(acteur, e)
    }

    fn verrou(&self) -> Result<File> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(FICHIER_PARTAGE)
            .open(self.dossier.join("base.verrou"))
            .context("verrou des utilisateurs")?;
        f.lock().context("prise du verrou des utilisateurs")?;
        Ok(f)
    }

    fn lire_sans_verrou(&self) -> Result<(BaseUtilisateurs, Vec<u8>)> {
        match std::fs::read(self.dossier.join("base.json")) {
            Ok(o) => {
                let mut b: BaseUtilisateurs =
                    serde_json::from_slice(&o).context("utilisateurs/base.json illisible")?;
                if b.version != 1 {
                    bail!("version de utilisateurs/base.json non gérée");
                }
                let mut g = self.lire_origines()?;
                for u in &mut b.utilisateurs {
                    u.origine = g.comptes.remove(&u.pseudonyme).unwrap_or_default();
                }
                b.conflits = g.conflits;
                b.poivre = g.poivre;
                // Service des clés muet : rien n'est conclu, donc rien n'est perdu.
                if b.utilisateurs.iter().any(|u| u.pin.is_some())
                    && let Ok(actuel) = self.repere_poivre()
                {
                    if b.poivre.as_ref().is_some_and(|p| *p != actuel) {
                        for u in b.utilisateurs.iter_mut().filter(|u| u.pin.is_some()) {
                            u.pin = None; // `pin_le` reste : voir `pin_a_refaire`
                            u.pin_a_changer = false;
                        }
                    }
                    b.poivre = Some(actuel);
                }
                Ok((b, o))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok((BaseUtilisateurs::default(), Vec::new()))
            }
            Err(e) => Err(e).context("lecture de utilisateurs/base.json"),
        }
    }

    fn lire_origines(&self) -> Result<Origines> {
        match std::fs::read(self.dossier.join("origines.json")) {
            Ok(o) => serde_json::from_slice(&o).context("utilisateurs/origines.json illisible"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Origines::default()),
            Err(e) => Err(e).context("lecture de utilisateurs/origines.json"),
        }
    }

    /// Origines d'abord : après une coupure entre les deux écritures, un compte local ne peut pas
    /// être pris pour un compte de l'annuaire et retiré à la synchronisation suivante.
    fn ecrire(&self, base: &BaseUtilisateurs, avant: &[u8]) -> Result<()> {
        let origines = serde_json::to_vec_pretty(&Origines {
            comptes: base
                .utilisateurs
                .iter()
                .filter(|u| u.origine != Origine::default())
                .map(|u| (u.pseudonyme.clone(), u.origine.clone()))
                .collect(),
            conflits: base.conflits.clone(),
            poivre: base.poivre.clone(),
        })?;
        let f = self.dossier.join("origines.json");
        let deja = match std::fs::read(&f) {
            Ok(o) => o,
            Err(_) => serde_json::to_vec_pretty(&Origines::default())?,
        };
        if origines != deja {
            ecrire_atomique_mode(&f, &origines, FICHIER_PARTAGE)?;
        }
        let apres = serde_json::to_vec_pretty(base)?;
        if apres != avant {
            ecrire_atomique_mode(&self.dossier.join("base.json"), &apres, FICHIER_PARTAGE)?;
        }
        Ok(())
    }

    /// Lecture cohérente (sous verrou).
    pub fn lire(&self) -> Result<BaseUtilisateurs> {
        let _v = self.verrou()?;
        Ok(self.lire_sans_verrou()?.0)
    }

    /// Transaction : verrou, lecture, purge (auditée), modification, écriture atomique si
    /// quelque chose a changé. Rien n'est écrit si `f` échoue.
    pub fn transaction<T>(
        &self,
        t: u64,
        f: impl FnOnce(&mut BaseUtilisateurs) -> Result<T>,
    ) -> Result<T> {
        let _v = self.verrou()?;
        let (mut base, avant) = self.lire_sans_verrou()?;
        let purges = base.purger(
            t,
            crate::conservation::duree_correspondances_s(&self.stockage, t),
        );
        if purges > 0 {
            self.auditer(
                "passerelle",
                Evenement::UtilisateursPurges { nombre: purges },
            )?;
        }
        let r = f(&mut base)?;
        self.ecrire(&base, &avant)?;
        Ok(r)
    }

    // ───────────── Administration (interface web) ─────────────

    /// Import d'identifiants seuls, départs en nombre acceptés (essais, annuaire sans identifiant
    /// stable) : voir [`Utilisateurs::synchroniser`].
    pub fn importer(
        &self,
        identifiants: &[String],
        source: &str,
        acteur: &str,
        t: u64,
    ) -> Result<BilanImport> {
        let entrees: Vec<EntreeAnnuaire> = identifiants
            .iter()
            .map(|i| EntreeAnnuaire {
                identifiant: i.clone(),
                id: None,
            })
            .collect();
        self.synchroniser(&entrees, source, true, false, acteur, t)
    }

    /// Ce que ferait [`Utilisateurs::synchroniser`], sans rien écrire.
    pub fn simuler(&self, entrees: &[EntreeAnnuaire], t: u64) -> Result<BilanImport> {
        let (liste, ignores) = normaliser_entrees(entrees)?;
        self.rapprocher(&mut self.lire()?, liste, ignores, t)
    }

    /// Met les comptes suivis par l'annuaire en accord avec la liste lue. Les absents sont retirés
    /// (PIN effacé aussitôt, sessions fermées), comptes locaux reliés compris ; un compte local non
    /// relié n'est jamais touché. Une liste vide est refusée (filtre erroné), ainsi que, sans
    /// `en_nombre`, le départ de plus de la moitié des comptes suivis. `discret` : l'événement n'est
    /// inscrit au journal que si un compte change (synchronisation automatique).
    pub fn synchroniser(
        &self,
        entrees: &[EntreeAnnuaire],
        source: &str,
        en_nombre: bool,
        discret: bool,
        acteur: &str,
        t: u64,
    ) -> Result<BilanImport> {
        let (liste, ignores) = normaliser_entrees(entrees)?;
        self.transaction(t, |b| {
            let suivis = b
                .utilisateurs
                .iter()
                .filter(|u| u.actif && u.dans_annuaire().is_some())
                .count() as u64;
            let bilan = self.rapprocher(b, liste, ignores, t)?;
            if !en_nombre && bilan.retires > DEPARTS_SANS_ACCORD && bilan.retires * 2 > suivis {
                bail!(
                    "{} comptes sur {suivis} seraient retirés et leur PIN effacé : filtre, groupe ou base à vérifier, sinon confirmer les départs",
                    bilan.retires
                );
            }
            b.dernier_import = Some(Import {
                le: t,
                source: source.into(),
                actifs: bilan.actifs,
            });
            if !discret || bilan.ajoutes + bilan.retires + bilan.renommes > 0 {
                self.auditer(
                    acteur,
                    Evenement::UtilisateursImportes {
                        source: source.into(),
                        ajoutes: bilan.ajoutes,
                        retires: bilan.retires,
                        actifs: bilan.actifs,
                    },
                )?;
            }
            Ok(bilan)
        })
    }

    fn rapprocher(
        &self,
        b: &mut BaseUtilisateurs,
        liste: Vec<EntreeAnnuaire>,
        ignores: u64,
        t: u64,
    ) -> Result<BilanImport> {
        let mut bilan = BilanImport {
            ignores,
            ..BilanImport::default()
        };
        // Compte actif de chaque personne : par identifiant stable, sinon par identifiant (compte
        // d'avant la v2.14.0, ou annuaire sans identifiant stable).
        let (mut par_id, mut par_nom) = (BTreeMap::new(), BTreeMap::new());
        let mut locaux = BTreeMap::new();
        for (i, u) in b.utilisateurs.iter().enumerate().filter(|(_, u)| u.actif) {
            if let Some(n) = u.dans_annuaire() {
                par_nom.insert(n.to_owned(), i);
                if let Some(id) = &u.origine.id_annuaire {
                    par_id.insert(id.clone(), i);
                }
            }
            if u.origine.local {
                locaux.insert(u.identifiant.clone(), i);
            }
        }
        let mut presents = std::collections::BTreeSet::new();
        let mut nouveaux = Vec::new();
        b.conflits.clear();
        for e in liste {
            let compte = e.id.as_ref().and_then(|id| par_id.get(id)).or_else(|| {
                par_nom.get(&e.identifiant).filter(|i| {
                    // Deux identifiants stables différents : ce n'est plus la même personne.
                    e.id.is_none() || b.utilisateurs[**i].origine.id_annuaire.is_none()
                })
            });
            if locaux
                .get(&e.identifiant)
                .is_some_and(|l| compte != Some(l))
            {
                b.conflits.push(e);
                continue;
            }
            let Some(&i) = compte else {
                nouveaux.push(e);
                continue;
            };
            if !presents.insert(i) {
                bail!("annuaire : deux entrées désignent le même compte");
            }
            let u = &mut b.utilisateurs[i];
            if u.dans_annuaire() != Some(&e.identifiant) {
                bilan.renommes += 1;
                if u.origine.local {
                    u.origine.identifiant_annuaire = Some(e.identifiant);
                } else {
                    u.identifiant = e.identifiant;
                }
            }
            if e.id.is_some() {
                u.origine.id_annuaire = e.id;
            }
        }
        let mut partis = std::collections::BTreeSet::new();
        for (i, u) in b.utilisateurs.iter_mut().enumerate() {
            if u.actif && u.dans_annuaire().is_some() && !presents.contains(&i) {
                u.retirer(t);
                partis.insert(u.pseudonyme.clone());
            }
        }
        b.sessions.retain(|s| !partis.contains(&s.pseudonyme));
        bilan.retires = partis.len() as u64;
        // Retours : la même personne retrouve son compte, sans PIN.
        let mut retires = BTreeMap::new();
        for (i, u) in b.utilisateurs.iter().enumerate() {
            if !u.actif && !u.origine.local {
                match &u.origine.id_annuaire {
                    Some(id) => retires.insert(id.clone(), i),
                    None => retires.insert(u.identifiant.clone(), i),
                };
            }
        }
        let mut pseudonymes: std::collections::BTreeSet<String> = b
            .utilisateurs
            .iter()
            .map(|u| u.pseudonyme.clone())
            .collect();
        for e in nouveaux {
            bilan.ajoutes += 1;
            let revenu =
                e.id.as_ref()
                    .and_then(|id| retires.get(id))
                    .or_else(|| retires.get(&e.identifiant));
            if let Some(&i) = revenu {
                let u = &mut b.utilisateurs[i];
                u.actif = true;
                u.retire_le = None;
                u.identifiant = e.identifiant;
                if e.id.is_some() {
                    u.origine.id_annuaire = e.id;
                }
                continue;
            }
            let p = self.pseudonyme_neuf(&e.identifiant, |p| !pseudonymes.contains(p))?;
            pseudonymes.insert(p.clone());
            b.utilisateurs.push(nouveau_compte(
                e.identifiant,
                p,
                Origine {
                    id_annuaire: e.id,
                    ..Origine::default()
                },
                t,
            ));
        }
        bilan.conflits = b.conflits.len() as u64;
        bilan.actifs = b
            .utilisateurs
            .iter()
            .filter(|u| u.actif && u.dans_annuaire().is_some())
            .count() as u64;
        b.controler_nombre()?;
        Ok(bilan)
    }

    /// Un identifiant peut passer d'une personne à une autre ; son pseudonyme, jamais : le journal
    /// désignerait deux personnes.
    fn pseudonyme_neuf(&self, identifiant: &str, libre: impl Fn(&str) -> bool) -> Result<String> {
        let mut n = 1;
        let mut graine = identifiant.to_owned();
        loop {
            let p = self.pseudonyme(&graine)?;
            if libre(&p) {
                return Ok(p);
            }
            n += 1;
            graine = format!("{identifiant}#{n}");
        }
    }

    fn noter(&self, acteur: &str, action: &str, pseudonyme: &str) -> Result<()> {
        self.auditer(
            acteur,
            Evenement::Administration {
                action: format!("{action}:{pseudonyme}"),
            },
        )
    }

    /// Crée un compte local, sans PIN.
    pub fn creer(&self, identifiant: &str, acteur: &str, t: u64) -> Result<()> {
        let id = identifiant_saisi(identifiant)?;
        self.transaction(t, |b| {
            b.libre(&id)?;
            let p = self.pseudonyme_neuf(&id, |p| b.par_pseudonyme(p).is_none())?;
            self.noter(acteur, "utilisateur-cree", &p)?;
            let origine = Origine {
                local: true,
                ..Origine::default()
            };
            b.utilisateurs.push(nouveau_compte(id, p, origine, t));
            b.controler_nombre()
        })
    }

    /// Change l'identifiant d'un compte local ; PIN et pseudonyme gardés.
    pub fn renommer(&self, identifiant: &str, nouveau: &str, acteur: &str, t: u64) -> Result<()> {
        let nouveau = identifiant_saisi(nouveau)?;
        self.transaction(t, |b| {
            let i = b.indice_local(identifiant)?;
            // L'identifiant d'annuaire du compte lui-même est permis.
            if b.indice(&nouveau).is_none_or(|j| j != i) {
                b.libre(&nouveau)?;
            }
            let u = &mut b.utilisateurs[i];
            self.noter(acteur, "utilisateur-renomme", &u.pseudonyme)?;
            u.identifiant = nouveau;
            Ok(())
        })
    }

    /// Supprime un compte local : PIN effacé, sessions fermées ; la correspondance avec le
    /// pseudonyme reste le temps des journaux. `annuaire_arrete` : permet aussi de supprimer un
    /// compte venu de l'annuaire, que plus rien ne retirerait.
    pub fn supprimer(
        &self,
        identifiant: &str,
        annuaire_arrete: bool,
        acteur: &str,
        t: u64,
    ) -> Result<()> {
        self.transaction(t, |b| {
            let Some(u) = b.utilisateur_mut(identifiant).filter(|u| u.actif) else {
                bail!("utilisateur inconnu ou déjà retiré");
            };
            if !u.origine.local && !annuaire_arrete {
                bail!("compte de l'annuaire : le retirer dans l'annuaire ou de son groupe");
            }
            let p = u.pseudonyme.clone();
            self.noter(acteur, "utilisateur-supprime", &p)?;
            u.retirer(t);
            b.fermer_sessions(&p);
            Ok(())
        })
    }

    /// Relie un compte local à une personne vue à la dernière synchronisation : le compte garde son
    /// PIN et son pseudonyme, répond aux deux identifiants, et sera retiré avec cette personne. Le
    /// compte que l'annuaire avait créé pour elle est retiré.
    pub fn lier(&self, identifiant: &str, annuaire: &str, acteur: &str, t: u64) -> Result<()> {
        let annuaire = identifiant_saisi(annuaire)?;
        self.transaction(t, |b| {
            let i = b.indice_local(identifiant)?;
            if b.utilisateurs[i].origine.identifiant_annuaire.is_some() {
                bail!("compte déjà relié : le délier d'abord");
            }
            let mut double = None;
            let id = if let Some(c) = b.conflits.iter().position(|e| e.identifiant == annuaire) {
                if b.utilisateurs[i].identifiant != annuaire {
                    bail!("un autre compte local porte cet identifiant");
                }
                b.conflits.remove(c).id
            } else if let Some(d) = b
                .utilisateurs
                .iter_mut()
                .find(|u| u.actif && !u.origine.local && u.identifiant == annuaire)
            {
                d.retirer(t);
                double = Some(d.pseudonyme.clone());
                d.origine.id_annuaire.take()
            } else {
                bail!("personne absente de la dernière synchronisation de l'annuaire");
            };
            let u = &mut b.utilisateurs[i];
            self.noter(acteur, "utilisateur-relie", &u.pseudonyme)?;
            u.origine.id_annuaire = id;
            u.origine.identifiant_annuaire = Some(annuaire);
            if let Some(p) = double {
                self.noter(acteur, "utilisateur-supprime", &p)?;
                b.fermer_sessions(&p);
            }
            Ok(())
        })
    }

    /// Le compte redevient local seulement ; la personne revient à la synchronisation suivante.
    pub fn delier(&self, identifiant: &str, acteur: &str, t: u64) -> Result<()> {
        self.transaction(t, |b| {
            let i = b.indice_local(identifiant)?;
            let u = &mut b.utilisateurs[i];
            if u.origine.identifiant_annuaire.take().is_none() {
                bail!("compte non relié à l'annuaire");
            }
            u.origine.id_annuaire = None;
            self.noter(acteur, "utilisateur-delie", &u.pseudonyme)
        })
    }

    /// Tire un nouveau PIN (affiché une seule fois par l'appelant), à changer au premier
    /// usage ; déverrouille le compte. Seul le dérivé est conservé.
    pub fn reinitialiser_pin(&self, identifiant: &str, acteur: &str, t: u64) -> Result<String> {
        let pin = tirer_pin();
        let phc = {
            let _un = ARGON2.lock().unwrap_or_else(|e| e.into_inner());
            self.hacher(&pin)?
        };
        let repere = self.repere_poivre()?;
        self.transaction(t, |b| {
            b.poivre = Some(repere);
            let Some(u) = b.utilisateur_mut(identifiant).filter(|u| u.actif) else {
                bail!("utilisateur inconnu ou retiré");
            };
            u.pin = Some(phc);
            u.pin_le = Some(t);
            u.pin_a_changer = true;
            u.echecs = 0;
            u.verrouille_le = None;
            let p = u.pseudonyme.clone();
            b.fermer_sessions(&p);
            self.auditer(acteur, Evenement::PinReinitialise { utilisateur: p })
        })?;
        Ok(pin)
    }

    pub fn deverrouiller(&self, identifiant: &str, acteur: &str, t: u64) -> Result<()> {
        self.transaction(t, |b| {
            let Some(u) = b.utilisateur_mut(identifiant) else {
                bail!("utilisateur inconnu");
            };
            u.echecs = 0;
            u.verrouille_le = None;
            let p = u.pseudonyme.clone();
            self.auditer(
                acteur,
                Evenement::UtilisateurDeverrouille { utilisateur: p },
            )
        })
    }

    /// Mode d'un site. `quarantaine_active` : D13, le mode Aucun est interdit si la
    /// quarantaine est activée. La Console passe par [`Utilisateurs::definir_mode_d13`].
    pub fn definir_mode(
        &self,
        site: &str,
        mode: ModeUtilisateurs,
        quarantaine_active: bool,
        acteur: &str,
        t: u64,
    ) -> Result<()> {
        if !site_valide(site) {
            bail!("{SITE_INVALIDE}");
        }
        if mode == ModeUtilisateurs::Aucun && quarantaine_active {
            bail!("{REFUS_D13_MODE}");
        }
        self.transaction(t, |b| {
            b.sites.entry(site.into()).or_default().mode = mode;
            b.version_politique += 1;
            self.auditer(
                acteur,
                Evenement::ModeSite {
                    site: site.into(),
                    mode: nom_mode(mode).into(),
                },
            )
        })
    }

    /// [`Utilisateurs::definir_mode`] avec l'état RÉEL de la quarantaine, lu sous son verrou
    /// (une activation validée en même temps ne peut pas s'intercaler, D13).
    pub fn definir_mode_d13(
        &self,
        site: &str,
        mode: ModeUtilisateurs,
        acteur: &str,
        t: u64,
    ) -> Result<()> {
        let q = crate::quarantaine::Quarantaine::ouvrir(&self.stockage)?;
        let _v = q.verrouiller()?;
        self.definir_mode(site, mode, quarantaine_active(&self.stockage), acteur, t)
    }

    pub fn definir_entree(
        &self,
        site: &str,
        entree: EntreeNonEnrolees,
        acteur: &str,
        t: u64,
    ) -> Result<()> {
        if !site_valide(site) {
            bail!("{SITE_INVALIDE}");
        }
        self.transaction(t, |b| {
            b.sites.entry(site.into()).or_default().entree_non_enrolees = entree;
            b.version_politique += 1;
            self.auditer(
                acteur,
                Evenement::PolitiqueUsbSite {
                    site: site.into(),
                    entree_non_enrolees: match entree {
                        EntreeNonEnrolees::Autorisee => "autorisee",
                        EntreeNonEnrolees::Interdite => "interdite",
                    }
                    .into(),
                },
            )
        })
    }

    /// Enrôle une clé USB (fabricant + numéro de série) pour un site ou tous (`None`).
    #[allow(clippy::too_many_arguments)]
    pub fn enroler_cle(
        &self,
        fabricant: &str,
        serie: &str,
        libelle: &str,
        site: Option<&str>,
        entree: bool,
        sortie: bool,
        acteur: &str,
        t: u64,
    ) -> Result<String> {
        let fabricant = normaliser_fabricant(fabricant)
            .context("fabricant invalide (identifiant USB à 4 chiffres hexadécimaux)")?;
        let serie = normaliser_serie(serie)
            .context("numéro de série invalide (1 à 64 caractères ASCII sans espace)")?;
        let libelle = libelle.trim();
        if libelle.chars().count() > 64 || libelle.chars().any(char::is_control) {
            bail!("libellé invalide (64 caractères au plus)");
        }
        if site.is_some_and(|s| !site_valide(s)) {
            bail!("{SITE_INVALIDE}");
        }
        if !entree && !sortie {
            bail!("choisir au moins un usage (entrée ou sortie)");
        }
        let id = format!("usb-{}", hex::encode(aleatoire::<4>()));
        self.transaction(t, |b| {
            if b.cles_usb
                .iter()
                .any(|c| c.fabricant == fabricant && c.serie == serie)
            {
                bail!("clé déjà enrôlée");
            }
            let pleins: Vec<String> = match site {
                Some(s) => vec![s.to_owned()],
                None => b.sites.keys().cloned().collect(),
            };
            let sans_site = b.cles_usb.iter().filter(|c| c.site.is_none()).count();
            if sans_site + 1 > CLES_PAR_SITE_MAX
                || pleins
                    .iter()
                    .any(|s| b.cles_du_site(s).count() + 1 > CLES_PAR_SITE_MAX)
            {
                bail!("{CLES_PAR_SITE_MAX} clés au plus par site");
            }
            b.cles_usb.push(CleUsb {
                id: id.clone(),
                fabricant: fabricant.clone(),
                serie: serie.clone(),
                libelle: libelle.into(),
                site: site.map(str::to_owned),
                entree,
                sortie,
                enrolee_le: t,
            });
            b.version_politique += 1;
            self.auditer(
                acteur,
                Evenement::CleUsbEnrolee {
                    cle: id.clone(),
                    fabricant: fabricant.clone(),
                    site: site.unwrap_or("tous").into(),
                },
            )
        })?;
        Ok(id)
    }

    pub fn retirer_cle(&self, id: &str, acteur: &str, t: u64) -> Result<()> {
        self.transaction(t, |b| {
            let avant = b.cles_usb.len();
            b.cles_usb.retain(|c| c.id != id);
            if b.cles_usb.len() == avant {
                bail!("clé inconnue");
            }
            b.version_politique += 1;
            self.auditer(acteur, Evenement::CleUsbRetiree { cle: id.into() })
        })
    }

    // ───────────── Bornes (passerelle, mTLS) ─────────────

    /// Politique du site de la borne (site lu dans son certificat). Auditée quand la version
    /// servie à cette borne change.
    pub fn politique_pour(&self, borne: &Identite, acteur: &str, t: u64) -> Result<PolitiqueSite> {
        self.transaction(t, |b| {
            let p = b.politique(&borne.site, t);
            if b.politique_servie.get(&borne.uuid) != Some(&p.version_politique) {
                b.politique_servie
                    .insert(borne.uuid.clone(), p.version_politique);
                self.auditer(
                    acteur,
                    Evenement::PolitiqueServie {
                        borne: borne.uuid.clone(),
                        version_politique: p.version_politique,
                    },
                )?;
            }
            Ok(p)
        })
    }

    /// Contrôles préalables communs : mode du site, blocage de la borne, compte.
    /// Renvoie `Err(constat)` si la demande est refusée sans vérification de PIN.
    fn preparer(
        &self,
        b: &BaseUtilisateurs,
        borne: &Identite,
        identifiant: &str,
        avec_pin: bool,
        t: u64,
    ) -> std::result::Result<(ModeUtilisateurs, Option<Utilisateur>), Constat> {
        let mode = b.reglage(&borne.site).mode;
        let compatible = match mode {
            ModeUtilisateurs::Aucun => false,
            ModeUtilisateurs::Identification => !avec_pin,
            ModeUtilisateurs::Authentification => avec_pin,
        };
        if !compatible {
            return Err(Constat {
                resultat: ResultatUtilisateur::HorsMode,
                pseudonyme: None,
                attente: None,
            });
        }
        if let Some(a) = b.attente_borne(&borne.uuid, t) {
            return Err(Constat {
                resultat: ResultatUtilisateur::BorneBloquee,
                pseudonyme: None,
                attente: Some(a),
            });
        }
        Ok((
            mode,
            b.utilisateur(identifiant).filter(|u| u.actif).cloned(),
        ))
    }

    /// Enregistre l'issue d'une vérification : compteurs, verrouillage, blocage, session,
    /// audit. `ok` : PIN (ou identifiant) correct ET compte non verrouillé.
    fn conclure(
        &self,
        borne: &Identite,
        identifiant: &str,
        verifie: bool,
        authentification: bool,
        acteur: &str,
        t: u64,
    ) -> Result<Constat> {
        self.transaction(t, |b| {
            let mut constat = Constat {
                resultat: ResultatUtilisateur::Refusee,
                pseudonyme: None,
                attente: None,
            };
            let mut verrouillage = None;
            if let Some(u) = b.utilisateur_mut(identifiant).filter(|u| u.actif) {
                constat.pseudonyme = Some(u.pseudonyme.clone());
                u.derniere_verification = Some(t);
                if u.verrouille_le.is_some() {
                    constat.resultat = ResultatUtilisateur::Verrouille;
                } else if verifie {
                    u.echecs = 0;
                    constat.resultat = if authentification && u.pin_a_changer {
                        ResultatUtilisateur::PinAChanger
                    } else {
                        ResultatUtilisateur::Acceptee
                    };
                } else {
                    u.echecs += 1;
                    if u.echecs >= ECHECS_COMPTE_MAX {
                        u.verrouille_le = Some(t);
                        verrouillage = Some(u.pseudonyme.clone());
                    }
                }
            }
            let refus = !matches!(
                constat.resultat,
                ResultatUtilisateur::Acceptee | ResultatUtilisateur::PinAChanger
            );
            self.auditer(
                acteur,
                Evenement::UtilisateurVerifie {
                    borne: borne.uuid.clone(),
                    utilisateur: constat
                        .pseudonyme
                        .clone()
                        .unwrap_or_else(|| "inconnu".into()),
                    resultat: constat.resultat,
                },
            )?;
            if let Some(p) = verrouillage {
                self.auditer(
                    acteur,
                    Evenement::UtilisateurVerrouille {
                        utilisateur: p,
                        borne: borne.uuid.clone(),
                    },
                )?;
            }
            if refus && let Some(jusqua) = b.echec_borne(&borne.uuid, t) {
                self.auditer(
                    acteur,
                    Evenement::BorneBloquee {
                        borne: borne.uuid.clone(),
                        jusqua,
                    },
                )?;
            }
            Ok(constat)
        })
    }

    /// Refus sans vérification (mode incompatible, borne bloquée) : audité, rien d'autre
    /// n'est conservé (en mode Aucun, l'identifiant reçu n'est écrit nulle part).
    fn refus_prealable(
        &self,
        borne: &Identite,
        c: Constat,
        acteur: &str,
        t: u64,
    ) -> Result<ReponseVerification> {
        self.auditer(
            acteur,
            Evenement::UtilisateurVerifie {
                borne: borne.uuid.clone(),
                utilisateur: "inconnu".into(),
                resultat: c.resultat,
            },
        )?;
        Ok(refusee(c.attente, t))
    }

    /// `POST /utilisateurs/verification` (borne authentifiée par mTLS).
    pub fn verifier(
        &self,
        borne: &Identite,
        d: &DemandeVerification,
        acteur: &str,
        t: u64,
    ) -> Result<ReponseVerification> {
        let _un = ARGON2.lock().unwrap_or_else(|e| e.into_inner());
        let prep = {
            let b = self.lire()?;
            self.preparer(&b, borne, &d.identifiant, d.pin.is_some(), t)
        };
        let (mode, u) = match prep {
            Ok(x) => x,
            Err(c) => return self.refus_prealable(borne, c, acteur, t),
        };
        let verifie = match (mode, d.pin.as_deref()) {
            (ModeUtilisateurs::Authentification, Some(pin)) => {
                // Toujours une dérivation (compte inconnu, sans PIN ou verrouillé compris) :
                // le temps de réponse ne renseigne pas sur le compte.
                self.verifier_pin(u.as_ref().and_then(|u| u.pin.as_deref()), pin)?
            }
            _ => u.is_some(),
        };
        let auth = mode == ModeUtilisateurs::Authentification;
        let c = self.conclure(borne, &d.identifiant, verifie, auth, acteur, t)?;
        self.repondre(borne, c, t)
    }

    fn repondre(&self, borne: &Identite, c: Constat, t: u64) -> Result<ReponseVerification> {
        Ok(match (c.resultat, c.pseudonyme) {
            (ResultatUtilisateur::Acceptee, Some(p)) => {
                let s = self.transaction(t, |b| Ok(b.ouvrir_session(&borne.uuid, &p, t)))?;
                reponse(DecisionUtilisateur::Acceptee, Some(s), None, t)
            }
            (ResultatUtilisateur::PinAChanger, _) => {
                reponse(DecisionUtilisateur::PinAChanger, None, None, t)
            }
            _ => refusee(c.attente, t),
        })
    }

    /// `POST /utilisateurs/pin` : ancien PIN vérifié (mêmes compteurs), nouveau PIN
    /// acceptable et différent ; session ouverte en cas de succès.
    pub fn changer_pin(
        &self,
        borne: &Identite,
        d: &DemandeChangementPin,
        acteur: &str,
        t: u64,
    ) -> Result<ReponseVerification> {
        let _un = ARGON2.lock().unwrap_or_else(|e| e.into_inner());
        let prep = {
            let b = self.lire()?;
            self.preparer(&b, borne, &d.identifiant, true, t)
        };
        let (_, u) = match prep {
            Ok(x) => x,
            Err(c) => return self.refus_prealable(borne, c, acteur, t),
        };
        let verifie = self.verifier_pin(u.as_ref().and_then(|u| u.pin.as_deref()), &d.pin)?;
        let c = self.conclure(borne, &d.identifiant, verifie, true, acteur, t)?;
        let accepte = matches!(
            c.resultat,
            ResultatUtilisateur::Acceptee | ResultatUtilisateur::PinAChanger
        );
        if !accepte {
            return self.repondre(borne, c, t);
        }
        if !pin_acceptable(&d.nouveau_pin) || d.nouveau_pin == d.pin {
            return Ok(refusee(None, t));
        }
        let phc = self.hacher(&d.nouveau_pin)?;
        let p = self.transaction(t, |b| {
            let Some(u) = b.utilisateur_mut(&d.identifiant).filter(|u| u.actif) else {
                bail!("utilisateur retiré pendant le changement");
            };
            u.pin = Some(phc);
            u.pin_le = Some(t);
            u.pin_a_changer = false;
            let p = u.pseudonyme.clone();
            self.auditer(
                acteur,
                Evenement::PinChange {
                    utilisateur: p.clone(),
                    borne: borne.uuid.clone(),
                },
            )?;
            Ok(p)
        })?;
        let s = self.transaction(t, |b| Ok(b.ouvrir_session(&borne.uuid, &p, t)))?;
        Ok(reponse(DecisionUtilisateur::Acceptee, Some(s), None, t))
    }
}

/// Nom court d'un mode (audit, pages).
pub fn nom_mode(m: ModeUtilisateurs) -> &'static str {
    match m {
        ModeUtilisateurs::Aucun => "aucun",
        ModeUtilisateurs::Identification => "identification",
        ModeUtilisateurs::Authentification => "authentification",
    }
}

/// Ce qui manque pour qu'un site puisse travailler dans ce mode ; rien si des comptes conviennent.
pub fn comptes_manquants(base: &BaseUtilisateurs, m: ModeUtilisateurs) -> Option<&'static str> {
    let mut actifs = base.utilisateurs.iter().filter(|u| u.actif);
    match m {
        ModeUtilisateurs::Identification if actifs.next().is_none() => Some(
            "aucun compte utilisateur : les bornes de ce site refuseront tout le monde. Créer des comptes (utilisateur.creer) ou relier un annuaire (annuaire.configurer, ou la Console)",
        ),
        ModeUtilisateurs::Authentification if !actifs.any(|u| u.pin.is_some()) => Some(
            "aucun compte avec un PIN : les bornes de ce site refuseront tout le monde. Créer des comptes (utilisateur.creer) ou relier un annuaire (annuaire.configurer, ou la Console), puis donner un PIN à chacun (utilisateur.pin)",
        ),
        _ => None,
    }
}

/// Message de refus D13 (activation de la quarantaine avec un site en mode Aucun).
pub const REFUS_D13_QUARANTAINE: &str = "D13 : la quarantaine ne peut pas être activée tant qu'un site est en mode Aucun ; passez d'abord ces sites en Identification ou Authentification";
/// Message de refus D13 (mode Aucun demandé alors que la quarantaine est active).
pub const REFUS_D13_MODE: &str =
    "mode Aucun interdit : la quarantaine est activée (D13) ; désactivez-la d'abord";
/// Message de refus D13 (jeton d'enrôlement pour un site en mode Aucun, quarantaine active).
pub const REFUS_D13_JETON: &str = "D13 : la quarantaine est active et ce site est en mode Aucun ; choisissez d'abord Identification ou Authentification pour ce site (Sites et modes)";

/// État RÉEL de la quarantaine (D13). Fail-closed : un état illisible compte comme actif.
pub fn quarantaine_active(stockage: &Stockage) -> bool {
    match crate::quarantaine::Quarantaine::ouvrir(stockage)
        .and_then(|q| q.statut(crate::outils::maintenant()))
    {
        Ok(s) => s.active,
        Err(_) => true,
    }
}

/// Sites en mode Aucun (D13) : sites réglés, sites des bornes actives, des jetons valides, des
/// demandes d'enrôlement en attente et des clés USB (un site jamais réglé est en mode Aucun).
pub fn sites_en_mode_aucun(stockage: &Stockage, t: u64) -> Result<Vec<String>> {
    let reg = stockage.lire()?;
    let base = Utilisateurs::ouvrir(stockage)?.lire()?;
    let mut sites: std::collections::BTreeSet<String> = base.sites.keys().cloned().collect();
    sites.extend(
        reg.bornes
            .iter()
            .filter(|b| b.statut == crate::registre::StatutBorne::Active)
            .map(|b| b.site.clone()),
    );
    sites.extend(
        reg.jetons
            .iter()
            .filter(|j| j.utilise_le.is_none() && j.expire_le > t)
            .map(|j| j.site.clone()),
    );
    sites.extend(
        reg.demandes
            .iter()
            .filter(|d| d.statut == crate::registre::StatutDemande::EnAttente)
            .map(|d| d.site.clone()),
    );
    sites.extend(base.cles_usb.iter().filter_map(|c| c.site.clone()));
    Ok(sites
        .into_iter()
        .filter(|s| base.reglage(s).mode == ModeUtilisateurs::Aucun)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use barbacane_protocole::utilisateurs::Sens;

    fn base() -> (tempfile::TempDir, Utilisateurs) {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(&d.path().join("etat")).unwrap();
        let u = Utilisateurs::ouvrir(&s).unwrap();
        (d, u)
    }

    fn borne(site: &str) -> Identite {
        Identite {
            uuid: "0000aaaa-0000-4000-8000-000000000001".into(),
            site: site.into(),
            serie: "01".into(),
        }
    }

    fn verif(id: &str, pin: Option<&str>) -> DemandeVerification {
        DemandeVerification {
            version: VERSION,
            identifiant: id.into(),
            pin: pin.map(str::to_owned),
        }
    }

    #[test]
    fn pin_tire_et_secrets() {
        for _ in 0..50 {
            let p = tirer_pin();
            assert_eq!(p.len(), LONGUEUR_PIN_INITIAL);
            assert!(pin_acceptable(&p));
        }
        let (_d, u) = base();
        let p = u.pseudonyme("j.dupont").unwrap();
        assert!(p.starts_with("u-") && p.len() == 18);
        assert!(barbacane_audit::ident_valide(&p));
        let mode = std::fs::metadata(u.dossier().join("poivre-pin"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // Même poivre relu : même pseudonyme.
        let u2 = Utilisateurs::ouvrir(&u.stockage).unwrap();
        assert_eq!(u2.pseudonyme("j.dupont").unwrap(), p);
    }

    /// Sauvegarde restaurée sur un serveur réinstallé : la base revient, pas le poivre.
    #[test]
    fn pin_a_refaire_apres_restauration() {
        let (_d, u) = base();
        u.definir_mode_d13("a", ModeUtilisateurs::Authentification, "essai", 1)
            .unwrap();
        u.creer("martin", "essai", 1).unwrap();
        u.creer("dupont", "essai", 1).unwrap();
        let tire = u.reinitialiser_pin("martin", "essai", 2).unwrap();
        let demande = |ancien: &str, nouveau: &str| DemandeChangementPin {
            version: VERSION,
            identifiant: "martin".into(),
            pin: ancien.into(),
            nouveau_pin: nouveau.into(),
        };
        u.changer_pin(&borne("a"), &demande(&tire, "50281746"), "essai", 3)
            .unwrap();
        let essai = |u: &Utilisateurs, pin: &str, t| {
            u.verifier(&borne("a"), &verif("martin", Some(pin)), "essai", t)
                .unwrap()
                .decision
        };
        assert_eq!(essai(&u, "50281746", 4), DecisionUtilisateur::Acceptee);

        std::fs::remove_file(u.dossier().join("poivre-pin")).unwrap();
        let u = Utilisateurs::ouvrir(&u.stockage).unwrap();
        let compte = |u: &Utilisateurs, n: &str| u.lire().unwrap().utilisateur(n).unwrap().clone();
        assert!(compte(&u, "martin").pin_a_refaire(), "vu dès la lecture");
        assert!(!compte(&u, "dupont").pin_a_refaire(), "n'en a jamais eu");
        assert_eq!(essai(&u, "50281746", 5), DecisionUtilisateur::Refusee);
        assert!(compte(&u, "martin").pin_a_refaire(), "gardé après écriture");
        // Un PIN neuf, même posé d'abord sur un autre compte, n'efface pas ce qui reste à refaire.
        u.reinitialiser_pin("dupont", "essai", 6).unwrap();
        assert!(compte(&u, "martin").pin_a_refaire() && compte(&u, "dupont").pin.is_some());
        let tire = u.reinitialiser_pin("martin", "essai", 7).unwrap();
        assert_eq!(essai(&u, &tire, 8), DecisionUtilisateur::PinAChanger);
        assert!(!compte(&u, "martin").pin_a_refaire() && compte(&u, "dupont").pin.is_some());
    }

    #[test]
    fn poivre_exige() {
        let (_d, u) = base();
        let phc = u.hacher("48291637").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert!(u.verifier_pin(Some(&phc), "48291637").unwrap());
        assert!(!u.verifier_pin(Some(&phc), "48291638").unwrap());
        let (_d2, autre) = base();
        assert!(
            !autre.verifier_pin(Some(&phc), "48291637").unwrap(),
            "sans le poivre du serveur, le dérivé ne se vérifie pas"
        );
        assert!(!u.verifier_pin(None, "48291637").unwrap());
    }

    #[test]
    fn import_retrait_et_purge() {
        let (_d, u) = base();
        let t = 1_800_000_000;
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let b = u
            .importer(
                &ids(&["A.Martin", "b.durand", "x y", "b.durand"]),
                "annuaire",
                "web:a",
                t,
            )
            .unwrap();
        assert_eq!((b.ajoutes, b.retires, b.actifs, b.ignores), (2, 0, 2, 1));
        assert!(u.importer(&ids(&["x y"]), "annuaire", "web:a", t).is_err());
        u.reinitialiser_pin("b.durand", "web:a", t).unwrap();
        let b = u
            .importer(&ids(&["a.martin"]), "annuaire", "web:a", t + 10)
            .unwrap();
        assert_eq!((b.ajoutes, b.retires), (0, 1));
        let base = u.lire().unwrap();
        let parti = base.utilisateur("b.durand").unwrap();
        assert!(!parti.actif && parti.pin.is_none(), "PIN effacé au départ");
        assert!(u.reinitialiser_pin("b.durand", "web:a", t + 20).is_err());
        // Purgé un an après le retrait (à la transaction suivante).
        u.transaction(t + 10 + CONSERVATION_S, |_| Ok(())).unwrap();
        assert!(u.lire().unwrap().utilisateur("b.durand").is_none());
        assert!(u.lire().unwrap().utilisateur("a.martin").is_some());
    }

    fn gens(v: &[(&str, &str)]) -> Vec<EntreeAnnuaire> {
        v.iter()
            .map(|(i, id)| EntreeAnnuaire {
                identifiant: i.to_string(),
                id: (!id.is_empty()).then(|| id.to_string()),
            })
            .collect()
    }

    /// Synchronisation automatique, départs en nombre refusés.
    fn sync(u: &Utilisateurs, v: &[(&str, &str)], t: u64) -> Result<BilanImport> {
        u.synchroniser(&gens(v), "annuaire", false, true, "web:a", t)
    }

    const T: u64 = 1_800_000_000;

    #[test]
    fn comptes_locaux_et_annuaire() {
        let (_d, u) = base();
        u.creer("Presta.1", "web:a", T).unwrap();
        assert!(u.creer("presta.1", "web:a", T).is_err(), "doublon");
        assert!(u.creer("a b", "web:a", T).is_err());
        u.reinitialiser_pin("presta.1", "web:a", T).unwrap();
        sync(&u, &[("j.dupont", "g1")], T).unwrap();
        assert!(
            u.creer("j.dupont", "web:a", T).is_err(),
            "pris par l'annuaire"
        );
        // L'annuaire ne touche jamais un compte local ; il ne prend pas non plus son identifiant.
        let b = sync(&u, &[("j.dupont", "g1"), ("presta.1", "g2")], T).unwrap();
        assert_eq!((b.ajoutes, b.retires, b.conflits, b.actifs), (0, 0, 1, 1));
        assert!(
            u.lire()
                .unwrap()
                .utilisateur("presta.1")
                .unwrap()
                .pin
                .is_some()
        );
        // Renommé : même compte, même PIN, même pseudonyme.
        let avant = u.lire().unwrap().utilisateur("presta.1").unwrap().clone();
        assert!(u.renommer("presta.1", "j.dupont", "web:a", T).is_err());
        u.renommer("presta.1", "presta.2", "web:a", T).unwrap();
        let apres = u.lire().unwrap().utilisateur("presta.2").unwrap().clone();
        assert_eq!(
            (avant.pseudonyme, avant.pin),
            (apres.pseudonyme.clone(), apres.pin)
        );
        // L'ancien identifiant, repris par quelqu'un d'autre, a un autre pseudonyme.
        u.creer("presta.1", "web:a", T).unwrap();
        let autre = u.lire().unwrap().utilisateur("presta.1").unwrap().clone();
        assert_ne!(autre.pseudonyme, apres.pseudonyme);
        // Un compte de l'annuaire se gère dans l'annuaire, sauf si celui-ci est arrêté.
        assert!(u.renommer("j.dupont", "x", "web:a", T).is_err());
        assert!(u.supprimer("j.dupont", false, "web:a", T).is_err());
        u.supprimer("j.dupont", true, "web:a", T).unwrap();
        u.supprimer("presta.2", false, "web:a", T).unwrap();
        let b = u.lire().unwrap();
        let x = b.utilisateur("presta.2").unwrap();
        assert!(!x.actif && x.pin.is_none());
        assert!(u.supprimer("presta.2", false, "web:a", T).is_err());
        let audit = String::from_utf8(u.stockage.journal_audit().lire().unwrap()).unwrap();
        assert!(audit.contains("utilisateur-supprime:u-") && !audit.contains("presta"));
        // Un format connu des versions antérieures : aucun champ nouveau dans base.json.
        let json = std::fs::read_to_string(u.dossier().join("base.json")).unwrap();
        assert!(!json.contains("origine") && !json.contains("conflits") && !json.contains("local"));
    }

    #[test]
    fn compte_relie_suit_l_annuaire() {
        let (_d, u) = base();
        let lire = |i: &str| u.lire().unwrap().utilisateur(i).unwrap().clone();
        u.definir_mode("s", ModeUtilisateurs::Authentification, false, "web:a", T)
            .unwrap();
        u.creer("jean", "web:a", T).unwrap();
        u.creer("marie", "web:a", T).unwrap();
        let pin = u.reinitialiser_pin("jean", "web:a", T).unwrap();
        sync(&u, &[("j.dupont", "g1"), ("marie", "g2"), ("x", "g3")], T).unwrap();
        let double = lire("j.dupont").pseudonyme;
        assert!(u.lier("jean", "absent", "web:a", T).is_err());
        assert!(
            u.lier("jean", "marie", "web:a", T).is_err(),
            "autre compte local"
        );
        u.lier("jean", "j.dupont", "web:a", T).unwrap();
        assert!(u.lier("jean", "x", "web:a", T).is_err(), "déjà relié");
        u.lier("marie", "marie", "web:a", T).unwrap();
        // Un seul compte, deux identifiants ; celui que l'annuaire avait créé est retiré.
        assert_eq!(lire("j.dupont").pseudonyme, lire("jean").pseudonyme);
        assert!(!u.lire().unwrap().par_pseudonyme(&double).unwrap().actif);
        for i in ["jean", "j.dupont"] {
            let r = u
                .verifier(&borne("s"), &verif(i, Some(&pin)), "p", T)
                .unwrap();
            assert_eq!(r.decision, DecisionUtilisateur::PinAChanger, "{i}");
        }
        let b = sync(&u, &[("j.dupont", "g1"), ("marie", "g2"), ("x", "g3")], T).unwrap();
        assert_eq!((b.ajoutes, b.retires, b.conflits, b.actifs), (0, 0, 0, 3));
        // Renommé dans l'annuaire : il suit. Parti : retiré, PIN effacé.
        sync(&u, &[("j.durand", "g1"), ("marie", "g2"), ("x", "g3")], T).unwrap();
        assert_eq!(lire("j.durand").identifiant, "jean");
        assert!(lire("jean").pin.is_some());
        sync(&u, &[("marie", "g2"), ("x", "g3")], T).unwrap();
        assert!(!lire("jean").actif && lire("jean").pin.is_none());
        // Délié : de nouveau local, l'annuaire ne le retire plus.
        u.delier("marie", "web:a", T).unwrap();
        assert!(u.delier("marie", "web:a", T).is_err());
        let b = sync(&u, &[("x", "g3")], T).unwrap();
        assert_eq!(b.retires, 0);
        assert!(lire("marie").actif);
    }

    #[test]
    fn comptes_manquants_selon_le_mode() {
        use ModeUtilisateurs::{Aucun, Authentification, Identification};
        let (_d, u) = base();
        let manque = |m| comptes_manquants(&u.lire().unwrap(), m).is_some();
        assert_eq!(
            [Aucun, Identification, Authentification].map(manque),
            [false, true, true]
        );
        u.creer("visiteur", "essai", 1).unwrap();
        assert_eq!(
            [Identification, Authentification].map(manque),
            [false, true]
        );
        u.reinitialiser_pin("visiteur", "essai", 2).unwrap();
        assert!(!manque(Authentification));
        u.supprimer("visiteur", true, "essai", 3).unwrap();
        assert!(manque(Identification) && manque(Authentification));
    }

    #[test]
    fn personnes_renommees_ou_remplacees() {
        let (_d, u) = base();
        let lire = |i: &str| u.lire().unwrap().utilisateur(i).unwrap().clone();
        // Comptes d'avant la v2.14.0 : l'identifiant stable est pris à la première lecture.
        u.importer(&["a".into(), "b".into()], "annuaire", "web:a", T)
            .unwrap();
        u.reinitialiser_pin("a", "web:a", T).unwrap();
        u.reinitialiser_pin("b", "web:a", T).unwrap();
        let (a, b) = (lire("a"), lire("b"));
        let r = sync(&u, &[("a", "ga"), ("b", "gb")], T).unwrap();
        assert_eq!((r.ajoutes, r.retires, r.renommes), (0, 0, 0));
        // Échange d'identifiants : chacun garde son PIN et son pseudonyme.
        let r = sync(&u, &[("a", "gb"), ("b", "ga")], T).unwrap();
        assert_eq!((r.ajoutes, r.retires, r.renommes), (0, 0, 2));
        assert_eq!(
            (lire("b").pin, lire("b").pseudonyme),
            (a.pin, a.pseudonyme.clone())
        );
        assert_eq!(lire("a").pseudonyme, b.pseudonyme);
        // Même identifiant, autre personne : ni PIN ni pseudonyme hérités.
        let r = sync(&u, &[("a", "gc"), ("b", "ga")], T).unwrap();
        assert_eq!((r.ajoutes, r.retires), (1, 1));
        assert!(lire("a").pin.is_none());
        assert!(![&a.pseudonyme, &b.pseudonyme].contains(&&lire("a").pseudonyme));
        // Retour de la première : son compte, sans PIN.
        let r = sync(&u, &[("a2", "gb"), ("a", "gc"), ("b", "ga")], T).unwrap();
        assert_eq!((r.ajoutes, r.retires), (1, 0));
        assert_eq!(
            (lire("a2").pseudonyme, lire("a2").pin),
            (b.pseudonyme, None)
        );
    }

    #[test]
    fn departs_en_nombre_refuses() {
        let (_d, u) = base();
        let noms: Vec<String> = (0..30).map(|i| format!("u{i}")).collect();
        u.creer("local", "web:a", T).unwrap();
        u.importer(&noms, "annuaire", "web:a", T).unwrap();
        let reste: Vec<_> = noms[..5].iter().map(|n| (n.as_str(), "")).collect();
        assert_eq!(u.simuler(&gens(&reste), T).unwrap().retires, 25);
        let e = sync(&u, &reste, T).unwrap_err().to_string();
        assert!(e.contains("25 comptes sur 30"), "{e}");
        let actifs = || {
            u.lire()
                .unwrap()
                .utilisateurs
                .iter()
                .filter(|x| x.actif)
                .count()
        };
        assert_eq!(actifs(), 31, "rien n'a changé");
        u.synchroniser(&gens(&reste), "annuaire", true, true, "web:a", T)
            .unwrap();
        assert_eq!(actifs(), 6);
    }

    #[test]
    fn mode_aucun_interdit_avec_quarantaine() {
        let (_d, u) = base();
        let t = 1_800_000_000;
        assert!(
            u.definir_mode("site-1", ModeUtilisateurs::Aucun, true, "web:a", t)
                .is_err()
        );
        u.definir_mode("site-1", ModeUtilisateurs::Identification, true, "web:a", t)
            .unwrap();
        assert!(
            u.definir_mode(
                "site 1",
                ModeUtilisateurs::Identification,
                false,
                "web:a",
                t
            )
            .is_err()
        );
    }

    #[test]
    fn verrouillage_apres_cinq_echecs() {
        let (_d, u) = base();
        let t = 1_800_000_000;
        u.importer(&["j.dupont".into()], "annuaire", "web:a", t)
            .unwrap();
        u.definir_mode(
            "site-1",
            ModeUtilisateurs::Authentification,
            false,
            "web:a",
            t,
        )
        .unwrap();
        let pin = u.reinitialiser_pin("j.dupont", "web:a", t).unwrap();
        let faux = if pin == "48291637" {
            "48291638"
        } else {
            "48291637"
        };
        // Bornes différentes : seul le compteur du compte joue.
        for i in 0..ECHECS_COMPTE_MAX {
            let mut b = borne("site-1");
            b.uuid = format!("0000aaaa-0000-4000-8000-00000000000{i}");
            let r = u
                .verifier(&b, &verif("j.dupont", Some(faux)), "passerelle", t)
                .unwrap();
            assert_eq!(r.decision, DecisionUtilisateur::Refusee);
        }
        let base = u.lire().unwrap();
        assert!(
            base.utilisateur("j.dupont")
                .unwrap()
                .verrouille_le
                .is_some()
        );
        let r = u
            .verifier(
                &borne("site-1"),
                &verif("j.dupont", Some(&pin)),
                "passerelle",
                t,
            )
            .unwrap();
        assert_eq!(
            r.decision,
            DecisionUtilisateur::Refusee,
            "verrouillé : bon PIN refusé"
        );
        u.deverrouiller("j.dupont", "web:a", t).unwrap();
        let r = u
            .verifier(
                &borne("site-1"),
                &verif("j.dupont", Some(&pin)),
                "passerelle",
                t,
            )
            .unwrap();
        assert_eq!(r.decision, DecisionUtilisateur::PinAChanger);
    }

    #[test]
    fn borne_bloquee_apres_cinq_echecs() {
        let (_d, u) = base();
        let t = 1_800_000_000;
        u.importer(&["j.dupont".into()], "annuaire", "web:a", t)
            .unwrap();
        u.definir_mode(
            "site-1",
            ModeUtilisateurs::Identification,
            false,
            "web:a",
            t,
        )
        .unwrap();
        for i in 0..ECHECS_BORNE_MAX {
            let r = u
                .verifier(
                    &borne("site-1"),
                    &verif(&format!("inconnu{i}"), None),
                    "passerelle",
                    t,
                )
                .unwrap();
            assert_eq!(r.decision, DecisionUtilisateur::Refusee);
        }
        let r = u
            .verifier(
                &borne("site-1"),
                &verif("j.dupont", None),
                "passerelle",
                t + 1,
            )
            .unwrap();
        assert_eq!(r.decision, DecisionUtilisateur::Refusee);
        assert_eq!(r.attente_s, Some(BLOCAGE_BORNE_S as u32 - 1));
        let r = u
            .verifier(
                &borne("site-1"),
                &verif("j.dupont", None),
                "passerelle",
                t + BLOCAGE_BORNE_S,
            )
            .unwrap();
        assert_eq!(r.decision, DecisionUtilisateur::Acceptee);
        let s = r.session.unwrap();
        let base = u.lire().unwrap();
        assert_eq!(
            base.session(&borne("site-1").uuid, &s, t + BLOCAGE_BORNE_S),
            Some(u.pseudonyme("j.dupont").unwrap().as_str())
        );
        // Délai croissant : second blocage dans les 24 h = 30 min.
        let mut b = base.clone();
        let t2 = t + BLOCAGE_BORNE_S + 10;
        let mut fin = None;
        for _ in 0..ECHECS_BORNE_MAX {
            fin = b.echec_borne(&borne("site-1").uuid, t2);
        }
        assert_eq!(fin, Some(t2 + 2 * BLOCAGE_BORNE_S));
    }

    #[test]
    fn politique_des_cles_par_site() {
        let (_d, u) = base();
        let t = 1_800_000_000;
        let id = u
            .enroler_cle(
                "0x0781",
                "4c530001",
                "Clé du SOC",
                Some("site-1"),
                true,
                true,
                "web:a",
                t,
            )
            .unwrap();
        u.enroler_cle("0951", "SORTIE", "", None, false, true, "web:a", t)
            .unwrap();
        assert!(
            u.enroler_cle("0781", "4C530001", "", None, true, true, "web:a", t)
                .is_err(),
            "doublon"
        );
        assert!(
            u.enroler_cle("781", "X", "", None, true, true, "web:a", t)
                .is_err()
        );
        u.definir_entree("site-1", EntreeNonEnrolees::Interdite, "web:a", t)
            .unwrap();
        let b = u.lire().unwrap();
        let p1 = b.politique("site-1", t);
        let p2 = b.politique("site-2", t);
        assert_eq!(p1.cles.len(), 2);
        assert_eq!(p2.cles.len(), 1, "clé du site 1 absente du site 2");
        assert!(
            !p1.autorise("1234", "INCONNUE", Sens::Entree),
            "non enrôlée refusée"
        );
        assert!(
            p2.autorise("1234", "INCONNUE", Sens::Entree),
            "site 2 : défaut v1"
        );
        assert!(!p2.autorise("1234", "INCONNUE", Sens::Sortie));
        assert!(p1.autorise("0781", "4C530001", Sens::Sortie));
        assert!(!p2.autorise("0781", "4C530001", Sens::Sortie));
        let v = p1.version_politique;
        u.retirer_cle(&id, "web:a", t).unwrap();
        let p1 = u.lire().unwrap().politique("site-1", t);
        assert!(p1.version_politique > v && p1.cles.len() == 1);
        assert!(barbacane_protocole::encoder(&p1).is_ok());
    }
}
