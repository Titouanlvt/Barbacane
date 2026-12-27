//! Comptes administrateurs de la borne AUTONOME (`docs/suite/comptes-borne-autonome.md`).
//!
//! Le premier compte créé remplace DÉFINITIVEMENT le PIN partagé. Un compte ajouté reçoit un PIN
//! provisoire, connu de celui qui le crée : son titulaire doit le changer avant toute autre action.
//! Mêmes verrous que les PIN nominatifs d'une borne en ligne (`nominatif.rs`).

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail};
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use barbacane_protocole::administration::{ENTREES_MAX, identifiant_valide};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Ctx;
use crate::nominatif::{INCONNU, ModePin, PIN_PARTAGE};

/// Son existence fait foi, même illisible : la borne ne revient jamais au « premier PIN saisi ».
pub const FICHIER: &str = "comptes-administrateurs.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Compte {
    /// Argon2id, format PHC.
    pin: String,
    provisoire: bool,
}

type Comptes = BTreeMap<String, Compte>;

/// 6 à 12 chiffres, ni un seul chiffre répété, ni une suite.
pub(crate) fn hacher(pin: &str) -> Result<String> {
    if !(6..=12).contains(&pin.len()) || !pin.bytes().all(|c| c.is_ascii_digit()) {
        bail!("le PIN doit comporter de 6 à 12 chiffres");
    }
    let o = pin.as_bytes();
    let pas = i16::from(o[1]) - i16::from(o[0]);
    if (-1..=1).contains(&pas)
        && o.windows(2)
            .all(|w| i16::from(w[1]) - i16::from(w[0]) == pas)
    {
        bail!("PIN trop simple : ni suite, ni chiffre répété");
    }
    Ok(argon2::Argon2::default()
        .hash_password(pin.as_bytes())
        .map_err(|e| anyhow!("{e}"))?
        .to_string())
}

pub(crate) fn verifier(pin: &str, h: &str) -> bool {
    PasswordHash::new(h).is_ok_and(|h| {
        argon2::Argon2::default()
            .verify_password(pin.as_bytes(), &h)
            .is_ok()
    })
}

impl Ctx {
    fn comptes(&self) -> Result<Comptes> {
        match std::fs::read(self.path(FICHIER)) {
            Ok(o) => serde_json::from_slice(&o)
                .context("comptes administrateurs illisibles : réinstaller la borne"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Comptes::new()),
            Err(e) => Err(e).context("comptes administrateurs"),
        }
    }

    fn ecrire_comptes(&self, c: &Comptes) -> Result<()> {
        self.write_json(FICHIER, c)?;
        // Sur le disque avant d'effacer le PIN partagé : une coupure ne doit pas perdre les deux.
        std::fs::File::open(self.path(FICHIER))?.sync_all()?;
        std::fs::File::open(&self.conf.state_dir)?.sync_all()?;
        Ok(())
    }

    /// Nombre de comptes, pour l'état : les noms ne sont donnés qu'à un administrateur connecté.
    pub(crate) fn nombre_comptes(&self) -> usize {
        self.comptes().map_or(0, |c| c.len())
    }

    /// Connexion par compte. Renvoie (jeton, identifiant, PIN provisoire).
    pub(crate) fn login_local(&self, saisie: &str, pin: &str) -> Result<(String, String, bool)> {
        let global = self.verrou_global()?;
        let comptes = self.comptes()?;
        let id = saisie.trim().to_ascii_lowercase();
        let compte = comptes.get(&id);
        let verrous = self.verrous(None, compte.map_or(INCONNU, |_| &id), |k| {
            comptes.contains_key(k)
        })?;
        // Identifiant inconnu : même calcul, pour la même durée.
        let ok = match compte {
            Some(c) => verifier(pin, &c.pin),
            None => {
                let _ = argon2::Argon2::default().hash_password(pin.as_bytes());
                false
            }
        };
        if !ok {
            return Err(self.connexion_refusee(
                None,
                global,
                verrous,
                compte.map(|_| id.as_str()),
            )?);
        }
        let jeton = self.connexion_acceptee(None, verrous, &id)?;
        Ok((jeton, id, compte.is_some_and(|c| c.provisoire)))
    }

    /// Ce que `admin` doit faire avant toute autre action.
    pub(crate) fn a_faire(&self, admin: &str) -> Result<Option<&'static str>> {
        Ok(match self.mode_pin()?.0 {
            ModePin::Partage if self.profil().comptes_nominatifs() => Some("creer_compte"),
            ModePin::Local
                if self
                    .comptes()?
                    .get(admin)
                    .context("ce compte n'existe plus")?
                    .provisoire =>
            {
                Some("changer_pin")
            }
            _ => None,
        })
    }

    /// Refuse toute action tant que [`Ctx::a_faire`] n'est pas fait.
    pub(crate) fn autoriser(&self, admin: &str, op: &str) -> Result<()> {
        match self.a_faire(admin)? {
            Some("creer_compte") if !["compte_ajouter", "comptes", "logout"].contains(&op) => {
                bail!(
                    "le profil « {} » impose un compte par administrateur : créez d'abord le vôtre (Administrateurs)",
                    self.profil().nom()
                )
            }
            Some("changer_pin") if !["set_pin", "logout"].contains(&op) => {
                bail!("PIN provisoire : choisissez d'abord le vôtre (Administrateurs)")
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn liste_comptes(&self, admin: &str) -> Result<Value> {
        let l: Vec<_> = self
            .comptes()?
            .iter()
            .map(|(id, c)| json!({"identifiant": id, "provisoire": c.provisoire, "moi": id == admin}))
            .collect();
        Ok(json!({"ok": true, "comptes": l}))
    }

    /// Ajoute un compte. Le premier est celui de l'administrateur connecté : son PIN n'est pas
    /// provisoire, sa connexion continue à son nom, et le PIN partagé est effacé.
    pub(crate) fn compte_ajouter(&self, req: &Value) -> Result<Value> {
        let mode = self.mode_pin()?.0;
        if mode != ModePin::Partage && mode != ModePin::Local {
            bail!("borne en ligne : les comptes se gèrent dans la Console du serveur");
        }
        let id = req["identifiant"].as_str().unwrap_or_default();
        if !identifiant_valide(id) || [PIN_PARTAGE, INCONNU].contains(&id) {
            bail!(
                "identifiant refusé : 32 caractères au plus, lettres sans accent, chiffres, point, tiret"
            );
        }
        let mut c = self.comptes()?;
        if c.contains_key(id) {
            bail!("ce compte existe déjà");
        }
        if c.len() >= ENTREES_MAX {
            bail!("{ENTREES_MAX} comptes au plus : retirez-en un d'abord");
        }
        let premier = c.is_empty();
        let pin = hacher(req["pin"].as_str().unwrap_or_default())?;
        c.insert(
            id.into(),
            Compte {
                pin,
                provisoire: !premier,
            },
        );
        self.ecrire_comptes(&c)?;
        log::info!("compte administrateur ajouté : {id}");
        if !premier {
            return Ok(json!({"ok": true, "message": format!(
                "Compte « {id} » créé. Son titulaire choisira son PIN à sa première connexion."
            )}));
        }
        if let Some(s) = &mut *self.session.lock().unwrap() {
            s.2 = id.into();
        }
        match std::fs::remove_file(self.path("pin")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).context("effacement du PIN partagé");
            }
            _ => log::info!("PIN partagé de la borne retiré"),
        }
        Ok(json!({"ok": true, "administrateur": id, "message": format!(
            "Compte « {id} » créé : le PIN partagé n'existe plus. Créez un deuxième compte : si vous oubliez votre PIN, lui seul évite de réinstaller."
        )}))
    }

    pub(crate) fn compte_retirer(&self, admin: &str, req: &Value) -> Result<String> {
        let id = req["identifiant"].as_str().unwrap_or_default();
        // Il en reste donc toujours un.
        if id == admin {
            bail!("vous ne pouvez pas retirer votre propre compte");
        }
        let mut c = self.comptes()?;
        c.remove(id).context("compte inconnu")?;
        self.ecrire_comptes(&c)?;
        log::info!("compte administrateur retiré : {id}");
        Ok(format!("Compte « {id} » retiré."))
    }

    pub(crate) fn changer_mon_pin(&self, admin: &str, pin: &str) -> Result<String> {
        let mut c = self.comptes()?;
        let moi = c.get_mut(admin).context("ce compte n'existe plus")?;
        if verifier(pin, &moi.pin) {
            bail!("choisissez un PIN différent de l'actuel");
        }
        *moi = Compte {
            pin: hacher(pin)?,
            provisoire: false,
        };
        self.ecrire_comptes(&c)?;
        Ok("PIN modifié.".into())
    }
}
