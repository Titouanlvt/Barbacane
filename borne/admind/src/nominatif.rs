//! PIN d'administration NOMINATIFS (v2.6.0, borne EN LIGNE seulement,
//! `docs/suite/pin-administrateurs.md`).
//!
//! - **Borne hors ligne** (profil v1, aucune configuration d'agent) : inchangée, PIN partagé de
//!   la borne ([`ModePin::Partage`]).
//! - **Borne en ligne, transition** : tant qu'aucun PIN nominatif n'a été reçu du serveur, le PIN
//!   partagé reste accepté ; chaque action est rapportée au serveur au nom de `pin-partage`.
//! - **Borne en ligne, nominatif** : dès le premier cache non vide reçu, la borne passe
//!   DÉFINITIVEMENT en mode nominatif (marque `pins-nominatifs`) et efface l'empreinte du PIN
//!   partagé : l'ancien PIN est refusé. Connexion par identifiant (compte de la Console) + PIN
//!   de 6 chiffres, vérifié contre le cache haché reçu de l'agent : Argon2id(PIN, sel, poivre des
//!   bornes), comparaison en temps constant, calcul factice pour un identifiant inconnu.
//!   Verrouillage par administrateur (5 échecs : 15 min, doublé) et global (10 échecs, toutes
//!   saisies confondues : 15 min, doublé). Cache absent, plus ancien qu'un cache déjà vu ou
//!   périmé (7 jours sans liaison) : aucune connexion. Chaque connexion et chaque action est
//!   rapportée au serveur (file `admin-*.json` de l'agent) au nom de l'administrateur ; un
//!   identifiant absent du cache est rapporté `inconnu` (la saisie n'est jamais transmise).
//!   File pleine : aucune nouvelle connexion (pas d'action sans trace).

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use barbacane_protocole::administration::{
    CachePins, EvenementAdministration, ResultatAction, action_valide, decoder_entree, egales,
    empreinte_pin, identifiant_valide,
};
use barbacane_protocole::{VERSION, decoder, encoder};

use crate::serveur::Liaison;
use crate::{Ctx, Lock, now};

/// Cache des PIN déposé par l'agent (dans son dossier d'état).
pub const FICHIER_CACHE: &str = "pins-administrateurs.json";
/// Marque du mode nominatif (dossier d'état d'admind) : jamais retirée.
pub const MARQUE: &str = "pins-nominatifs";
/// Version la plus récente du cache déjà vue (anti-retour).
const VERSION_VUE: &str = "pins-version";
/// Verrous par administrateur.
const VERROUS: &str = "verrous-administrateurs.json";
/// Échecs d'un administrateur avant verrouillage.
pub const ECHECS_ADMIN_MAX: u32 = 5;
/// Échecs (tous identifiants) avant verrouillage global du mode administrateur.
pub const ECHECS_GLOBAL_MAX: u32 = 10;
/// Événements en attente au plus dans la file de l'agent (même valeur que l'agent).
pub const EVENEMENTS_MAX: usize = 1000;
/// Nom rapporté pour le PIN partagé (transition) et pour un identifiant inconnu.
pub const PIN_PARTAGE: &str = "pin-partage";
pub const INCONNU: &str = "inconnu";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModePin {
    /// Borne hors ligne : PIN partagé (v1).
    Partage,
    /// Borne en ligne, aucun PIN nominatif reçu : PIN partagé (transition).
    Transition,
    /// PIN nominatifs (définitif).
    Nominatif,
}

impl ModePin {
    pub fn nom(self) -> &'static str {
        match self {
            ModePin::Partage => "partage",
            ModePin::Transition => "transition",
            ModePin::Nominatif => "nominatif",
        }
    }
}

/// Verrou progressif : `max` échecs → 15 min, doublé à chaque échec suivant (6 fois au plus).
fn echec(l: &mut Lock, max: u32) -> Option<i64> {
    l.failures += 1;
    if l.failures >= max {
        let minutes = 15i64 << (l.failures - max).min(6);
        l.until = now() + minutes * 60;
        Some(minutes)
    } else {
        None
    }
}

fn nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub(crate) fn uuid() -> Result<String> {
    let mut o = [0u8; 16];
    getrandom::fill(&mut o).map_err(|e| anyhow::anyhow!("{e}"))?;
    o[6] = (o[6] & 0x0f) | 0x40;
    o[8] = (o[8] & 0x3f) | 0x80;
    let h = hex::encode(o);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

impl Ctx {
    /// Cache valide déposé par l'agent (schéma strict, pas plus ancien qu'un cache déjà vu).
    fn cache(&self, l: &Liaison) -> Option<CachePins> {
        let o = l.lire(FICHIER_CACHE).ok()??;
        let c = decoder::<CachePins>(&o).ok()?;
        let vue: u64 = std::fs::read_to_string(self.path(VERSION_VUE))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        if c.version_cache < vue {
            log::warn!(
                "cache des PIN plus ancien qu'un cache déjà vu ({} < {vue}) : ignoré",
                c.version_cache
            );
            return None;
        }
        if c.version_cache > vue {
            let _ = std::fs::write(self.path(VERSION_VUE), c.version_cache.to_string());
        }
        Some(c)
    }

    /// Mode du PIN, liaison et cache. Le premier cache non vide fait passer la borne en mode
    /// nominatif, définitivement, et efface le PIN partagé.
    pub(crate) fn mode_pin(&self) -> Result<(ModePin, Option<Liaison>, Option<CachePins>)> {
        let Some(l) = Liaison::ouvrir(self)? else {
            return Ok((ModePin::Partage, None, None));
        };
        let cache = self.cache(&l);
        let marque = self.path(MARQUE);
        if !marque.exists() && cache.as_ref().is_some_and(|c| !c.entrees.is_empty()) {
            std::fs::create_dir_all(&self.conf.state_dir)?;
            std::fs::write(&marque, b"1\n")?;
            let avait = self.path("pin").exists();
            match std::fs::remove_file(self.path("pin")) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            log::info!("PIN nominatifs reçus du serveur : PIN partagé de la borne retiré");
            if avait {
                self.evenement(Some(&l), PIN_PARTAGE, "pin_partage_retire", true);
            }
        }
        let mode = if marque.exists() {
            ModePin::Nominatif
        } else {
            ModePin::Transition
        };
        Ok((mode, Some(l), cache))
    }

    /// Rapporte une action au serveur (borne en ligne) et l'inscrit au journal local. Jamais de
    /// PIN ; un échec de dépôt est journalisé localement (le journal est exporté par la clé
    /// administrateur).
    pub(crate) fn evenement(&self, l: Option<&Liaison>, admin: &str, action: &str, ok: bool) {
        let action = if action_valide(action) {
            action
        } else {
            "inconnue"
        };
        let resultat = if ok {
            ResultatAction::Reussite
        } else {
            ResultatAction::Echec
        };
        log::info!(
            "administration : {action} par {admin} : {}",
            resultat.texte()
        );
        let Some(l) = l else { return };
        let r: Result<()> = (|| {
            let e = EvenementAdministration {
                version: VERSION,
                id: uuid()?,
                horodatage: now().max(0) as u64,
                administrateur: admin.into(),
                action: action.into(),
                resultat,
            };
            let o = encoder(&e).map_err(|c| anyhow::anyhow!("événement : {c}"))?;
            let uid = l.controler_dossier(self)?;
            l.deposer_fichier(
                uid,
                // Nanosecondes : l'agent envoie dans l'ordre des noms (ordre des actions).
                &format!("admin-{:030}-{}.json", nanos(), e.id),
                &o,
            )
        })();
        if let Err(e) = r {
            log::warn!("événement d'administration non déposé pour l'agent : {e:#}");
        }
    }

    /// Connexion nominative : identifiant + PIN contre le cache. Renvoie (jeton, identifiant).
    pub(crate) fn login_nominatif(
        &self,
        l: &Liaison,
        cache: Option<CachePins>,
        saisie: &str,
        pin: &str,
    ) -> Result<(String, String)> {
        if l.compter("admin-")? >= EVENEMENTS_MAX {
            bail!(
                "journal d'administration en attente plein : rétablissez la liaison avec le serveur avant toute administration"
            );
        }
        let mut global: Lock = self.read_json("verrou.json");
        if global.until > now() {
            bail!(
                "trop d'échecs : mode administrateur verrouillé pendant encore {} min",
                (global.until - now()) / 60 + 1
            );
        }
        let Some(cache) = cache else {
            bail!(
                "PIN nominatifs : aucun cache valide reçu du serveur ; rétablissez la liaison avec le serveur"
            );
        };
        if cache.valide_jusqua <= now().max(0) as u64 {
            bail!(
                "PIN nominatifs périmés (plus de 7 jours sans liaison avec le serveur) : rétablissez la liaison"
            );
        }
        let id = saisie.trim().to_ascii_lowercase();
        let entree = identifiant_valide(&id)
            .then(|| cache.entree(&id))
            .flatten()
            .and_then(decoder_entree);
        let nom = if entree.is_some() {
            id.as_str()
        } else {
            INCONNU
        };
        let mut verrous: BTreeMap<String, Lock> = self.read_json(VERROUS);
        // Seuls les administrateurs du cache gardent un état.
        verrous.retain(|k, _| cache.entree(k).is_some());
        if let Some(v) = verrous.get(nom).filter(|v| v.until > now()) {
            let m = (v.until - now()) / 60 + 1;
            self.evenement(Some(l), nom, "connexion_verrouillee", false);
            bail!("identifiant verrouillé après trop d'échecs : réessayez dans {m} min");
        }
        // Calcul toujours fait (identifiant inconnu : sel factice), comparaison en temps constant.
        let poivre = cache.poivre().unwrap_or([0u8; 32]);
        let (sel, attendue) = entree.unwrap_or(([0u8; 16], [0u8; 32]));
        let calculee = empreinte_pin(&poivre, &sel, pin)
            .ok_or_else(|| anyhow::anyhow!("calcul Argon2id impossible"))?;
        let ok = entree.is_some()
            && barbacane_protocole::administration::pin_valide(pin)
            && egales(&calculee, &attendue);
        if !ok {
            let g = echec(&mut global, ECHECS_GLOBAL_MAX);
            let a = if entree.is_some() {
                echec(verrous.entry(id.clone()).or_default(), ECHECS_ADMIN_MAX)
            } else {
                None
            };
            self.write_json("verrou.json", &global)?;
            self.write_json(VERROUS, &verrous)?;
            self.evenement(Some(l), nom, "connexion", false);
            log::warn!(
                "échec de connexion administrateur ({} au total)",
                global.failures
            );
            match (g, a) {
                (Some(m), _) => {
                    bail!("identifiant ou PIN incorrect : mode administrateur verrouillé {m} min")
                }
                (None, Some(m)) => {
                    bail!("identifiant ou PIN incorrect : identifiant verrouillé {m} min")
                }
                (None, None) => bail!("identifiant ou PIN incorrect"),
            }
        }
        verrous.remove(&id);
        self.write_json(VERROUS, &verrous)?;
        self.write_json("verrou.json", &Lock::default())?;
        let jeton = self.open_session(&id)?;
        self.evenement(Some(l), &id, "connexion", true);
        Ok((jeton, id))
    }
}
