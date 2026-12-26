//! Preuve de la machine (v2.15.0, `docs/suite/reconnaissance-machine.md`) : le serveur reconnaît
//! une borne réinstallée à la signature de sa puce TPM.
//!
//! L'agent n'a pas accès au TPM : il dépose l'empreinte de sa clé de borne ([`DEMANDE`]), le
//! service root `barbacane-machine` (sans réseau) la signe et publie la réponse ([`REPONSE`]),
//! l'agent la transmet. Rien ici ne bloque ni ne retarde l'enrôlement ou le battement.

use std::io::Read;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use barbacane_protocole::machine::{AccuseMachine, PreuveMachine, route as route_machine};
use barbacane_protocole::secours::sha256_hex;
use barbacane_protocole::{VERSION, encoder};
use serde::Deserialize;

use crate::coffre::{Coffre, Emplacement, ecrire_atomique};
use crate::{Agent, Reponse, interpreter};

/// Demande déposée pour le service root : empreinte de la clé de borne, 64 caractères.
pub const DEMANDE: &str = "machine-demande";
/// Réponse du service root (dossier de root, lisible par l'agent).
pub const REPONSE: &str = "/run/barbacane-machine/machine.json";
/// Temps laissé au TPM avant la première consultation de la demande.
pub const DELAI_PREUVE_S: u64 = 5;
/// Nouvel essai après un refus (serveur plus ancien) ou sans réponse du TPM.
const NOUVEL_ESSAI: Duration = Duration::from_secs(3600);
const TAILLE_MAX: u64 = 1024;

#[derive(Default)]
pub(crate) struct Suivi {
    /// Clé de borne dont la preuve a été acceptée par le serveur.
    faite: Option<String>,
    /// Signature demandée au TPM : pas de nouvelle demande pour cette clé avant l'échéance.
    demandee: Option<(String, Instant)>,
    /// Preuve refusée par le serveur : pas de nouvel envoi pour cette clé avant l'échéance.
    refusee: Option<(String, Instant)>,
}

/// L'échéance court-elle encore pour cette clé de borne ?
fn en_attente(echeance: &Option<(String, Instant)>, empreinte: &str) -> bool {
    echeance
        .as_ref()
        .is_some_and(|(e, quand)| e == empreinte && Instant::now() < *quand)
}

#[derive(Deserialize)]
struct Signee {
    empreinte: String,
    cle: String,
    signature: String,
}

impl<C: Coffre> Agent<C> {
    /// Demande la preuve au TPM ou l'envoie au serveur, une fois par clé de borne et par
    /// démarrage. `demande` : enrôlement en attente ; absent : borne enrôlée (mTLS).
    pub(crate) fn signaler_machine(&mut self, demande: Option<&str>) {
        if let Err(e) = self.suivre_machine(demande) {
            eprintln!("agent : preuve de la machine : {e:#}");
        }
    }

    fn suivre_machine(&mut self, demande: Option<&str>) -> Result<()> {
        let ou = match demande {
            Some(_) => Emplacement::Attente,
            None => Emplacement::Courante,
        };
        let empreinte = sha256_hex(&self.coffre.publique(ou)?);
        if self.suivi_machine.faite.as_ref() == Some(&empreinte)
            || en_attente(&self.suivi_machine.refusee, &empreinte)
        {
            return Ok(());
        }
        let echeance = Some((empreinte.clone(), Instant::now() + NOUVEL_ESSAI));
        let Some(s) = self.lire_signature(&empreinte)? else {
            if !en_attente(&self.suivi_machine.demandee, &empreinte) {
                ecrire_atomique(&self.chemin(DEMANDE), empreinte.as_bytes(), 0o600)?;
                self.suivi_machine.demandee = echeance;
            }
            return Ok(());
        };
        let corps = encoder(&PreuveMachine {
            version: VERSION,
            demande_id: demande.map(str::to_owned),
            cle: s.cle,
            signature: s.signature,
        })
        .map_err(|c| anyhow::anyhow!("signature du TPM : {c}"))?;
        let (adresse, identite, chemin) = match demande {
            Some(_) => (self.adresse_enrolement(), None, route_machine::DEMANDE),
            None => (
                self.adresse_service(),
                Some(self.identite()?),
                route_machine::BORNE,
            ),
        };
        let (statut, reponse) = self
            .client
            .requete(adresse, identite, "POST", chemin, &corps)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        match interpreter::<AccuseMachine>(statut, 200, &reponse)? {
            Reponse::Ok(_) => {
                self.suivi_machine.faite = Some(empreinte);
                Ok(())
            }
            Reponse::Erreur(code) => {
                self.suivi_machine.refusee = echeance;
                bail!("non prise en compte par le serveur ({code}) : nouvel essai dans 1 h")
            }
        }
    }

    /// Réponse du service root pour cette clé de borne ; celle d'une autre clé est ignorée.
    fn lire_signature(&self, empreinte: &str) -> Result<Option<Signee>> {
        let f = match std::fs::File::open(&self.machine) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context("signature du TPM"),
        };
        let mut texte = String::new();
        f.take(TAILLE_MAX).read_to_string(&mut texte)?;
        let s: Signee = serde_json::from_str(&texte).context("signature du TPM illisible")?;
        Ok((s.empreinte == empreinte).then_some(s))
    }
}
