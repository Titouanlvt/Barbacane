//! Utilisateurs de la borne AUTONOME : identifiant et PIN avant chaque transfert, badge en option
//! (`docs/suite/utilisateurs-borne-autonome.md`).
//!
//! L'utilisateur du passage est gardé ici, jamais fourni par l'écran avec l'opération : c'est ce nom
//! que `traces.rs` inscrit. Verrous séparés de ceux des administrateurs : des PIN faux tapés par un
//! utilisateur ne ferment pas l'administration.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use barbacane_protocole::administration::egales;
use barbacane_protocole::utilisateurs::normaliser_identifiant;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::comptes::{hacher, verifier};
use crate::nominatif::{ECHECS_ADMIN_MAX, ECHECS_GLOBAL_MAX, INCONNU, echec};
use crate::{Ctx, Lock, now};

const FICHIER: &str = "utilisateurs.json";
/// Fichiers de présence, comme `entree-seule` : un contenu abîmé ne désactive rien. `badge` est aussi
/// lu par systemd (`ConditionPathExists` de pcscd et de barbacane-badge).
const EXIGEE: &str = "identification";
const BADGE: &str = "badge";
const VERROUS: &str = "verrous-utilisateurs.json";
const UTILISATEURS_MAX: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Utilisateur {
    /// Argon2id, format PHC.
    pin: String,
    provisoire: bool,
    /// Argon2id du numéro du badge, avec le sel de la borne : le numéro n'est écrit nulle part.
    badge: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Utilisateurs {
    /// Commun à tous les badges : un badge lu se cherche en un seul calcul.
    sel: String,
    liste: BTreeMap<String, Utilisateur>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Verrous {
    borne: Lock,
    comptes: BTreeMap<String, Lock>,
}

/// Badge lu une première fois, à présenter de nouveau.
#[derive(Debug)]
pub struct BadgeEnAttente {
    identifiant: String,
    empreinte: String,
    pose: u64,
}

/// Réponse de `barbacane-badge`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lecture {
    lecteur: bool,
    /// Numéro du badge posé (hexadécimal)
    numero: Option<String>,
    /// Badge posé, mais numéro impossible à lire
    illisible: bool,
    /// Change à chaque pose et à chaque retrait
    pose: u64,
}

fn refus(attente: Option<i64>, message: Option<String>) -> Value {
    json!({"decision": "refusee", "attente_s": attente, "message": message})
}

impl Ctx {
    fn utilisateurs(&self) -> Result<Utilisateurs> {
        match std::fs::read(self.path(FICHIER)) {
            Ok(o) => serde_json::from_slice(&o)
                .context("liste des utilisateurs illisible : réinstaller la borne"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Utilisateurs::default()),
            Err(e) => Err(e).context("liste des utilisateurs"),
        }
    }

    pub(crate) fn borne_autonome(&self) -> Result<()> {
        if crate::serveur::Liaison::ouvrir(self)?.is_some() {
            bail!("borne en ligne : les utilisateurs se gèrent dans la Console du serveur");
        }
        Ok(())
    }

    pub(crate) fn identification(&self) -> bool {
        self.path(EXIGEE).exists()
    }

    /// Une borne installée avant la 2.17.0 reçoit ces composants par une mise à jour préparée pour cela.
    pub(crate) fn badge_installe(&self) -> bool {
        self.conf.badge_programme.exists()
    }

    fn badge_actif(&self) -> bool {
        self.path(BADGE).exists()
    }

    pub(crate) fn etat_identification(&self) -> Value {
        json!({
            "exigee": self.identification(),
            "utilisateurs": self.utilisateurs().map_or(0, |u| u.liste.len()),
            "badge": self.badge_actif(),
            "badge_installe": self.badge_installe(),
        })
    }

    fn presence(&self, nom: &str, actif: bool) -> Result<()> {
        let p = self.path(nom);
        if actif {
            std::fs::create_dir_all(&self.conf.state_dir)?;
            std::fs::write(&p, "")?;
        } else if p.exists() {
            std::fs::remove_file(&p)?;
        }
        Ok(())
    }

    /// Par le profil, l'identification est exigée même sans utilisateur : aucun transfert avant d'en
    /// avoir créé un.
    pub(crate) fn exiger_identification(&self) -> Result<()> {
        self.presence(EXIGEE, true)?;
        log::info!("identification à chaque transfert : true");
        Ok(())
    }

    pub(crate) fn set_identification(&self, actif: bool) -> Result<String> {
        self.borne_autonome()?;
        if actif {
            if self.utilisateurs()?.liste.is_empty() {
                bail!("ajoutez d'abord un utilisateur : sans lui, plus aucun transfert");
            }
            self.exiger_identification()?;
            return Ok("Chaque transfert demande un identifiant et un PIN.".into());
        }
        if self.profil().identification() {
            bail!(
                "le profil « {} » impose l'identification à chaque transfert",
                self.profil().nom()
            );
        }
        self.presence(EXIGEE, false)?;
        log::info!("identification à chaque transfert : false");
        Ok("Transferts sans identification.".into())
    }

    pub(crate) fn liste_utilisateurs(&self) -> Result<Value> {
        let l: Vec<_> = self
            .utilisateurs()?
            .liste
            .iter()
            .map(|(id, u)| {
                json!({"identifiant": id, "provisoire": u.provisoire, "badge": u.badge.is_some()})
            })
            .collect();
        Ok(json!({"utilisateurs": l}))
    }

    pub(crate) fn utilisateur_ajouter(&self, req: &Value) -> Result<String> {
        self.borne_autonome()?;
        let id = normaliser_identifiant(req["identifiant"].as_str().unwrap_or_default())
            .filter(|i| i != INCONNU)
            .context(
                "identifiant refusé : lettres sans accent, chiffres, point, tiret, souligné",
            )?;
        let mut u = self.utilisateurs()?;
        if u.liste.contains_key(&id) {
            bail!("cet utilisateur existe déjà");
        }
        if u.liste.len() >= UTILISATEURS_MAX {
            bail!("{UTILISATEURS_MAX} utilisateurs au plus : retirez-en un d'abord");
        }
        let pin = hacher(req["pin"].as_str().unwrap_or_default())?;
        if u.sel.is_empty() {
            let mut s = [0u8; 16];
            getrandom::fill(&mut s).map_err(|e| anyhow!("{e}"))?;
            u.sel = hex::encode(s);
        }
        u.liste.insert(
            id.clone(),
            Utilisateur {
                pin,
                provisoire: true,
                badge: None,
            },
        );
        self.write_json(FICHIER, &u)?;
        log::info!("utilisateur ajouté : {id}");
        Ok(format!(
            "Utilisateur « {id} » créé. Il choisira son PIN à son premier transfert."
        ))
    }

    pub(crate) fn utilisateur_retirer(&self, req: &Value) -> Result<String> {
        let id = req["identifiant"].as_str().unwrap_or_default();
        let mut u = self.utilisateurs()?;
        u.liste.remove(id).context("utilisateur inconnu")?;
        self.write_json(FICHIER, &u)?;
        // Un compte recréé au même nom repart sans blocage.
        let mut v: Verrous = self.read_json(VERROUS);
        v.comptes.remove(id);
        self.write_json(VERROUS, &v)?;
        let mut courant = self.utilisateur.lock().unwrap();
        if courant.as_deref() == Some(id) {
            *courant = None;
        }
        log::info!("utilisateur retiré : {id}");
        Ok(format!("Utilisateur « {id} » retiré."))
    }

    /// Vérifie un utilisateur (et remplace son PIN si `nouveau` est donné). Mêmes réponses que le
    /// serveur pour une borne en ligne, avec un message en plus.
    pub(crate) fn utilisateur_local(
        &self,
        saisie: &str,
        pin: Option<&str>,
        nouveau: Option<&str>,
    ) -> Result<Value> {
        self.oublier_utilisateur();
        if !self.identification() {
            bail!("identification non activée sur cette borne");
        }
        let pin = pin.context("PIN exigé")?;
        let mut v: Verrous = self.read_json(VERROUS);
        if v.borne.until > now() {
            return Ok(refus(Some(v.borne.until - now()), None));
        }
        let mut u = self.utilisateurs()?;
        v.comptes.retain(|k, _| u.liste.contains_key(k));
        let id = normaliser_identifiant(saisie).unwrap_or_default();
        let compte = u.liste.get_mut(&id);
        let nom = if compte.is_some() { &id } else { INCONNU };
        if let Some(l) = v.comptes.get(&id).filter(|l| l.until > now()) {
            log::warn!("identification : {id} : identifiant bloqué");
            return Ok(refus(
                None,
                Some(format!(
                    "Identifiant bloqué après trop d'essais : réessayez dans {} min.",
                    (l.until - now()) / 60 + 1
                )),
            ));
        }
        // Identifiant inconnu : même calcul, pour la même durée.
        let ok = match &compte {
            Some(c) => verifier(pin, &c.pin),
            None => {
                let _ = hacher("502817");
                false
            }
        };
        let Some(compte) = compte.filter(|_| ok) else {
            let borne = echec(&mut v.borne, ECHECS_GLOBAL_MAX);
            if nom != INCONNU {
                echec(v.comptes.entry(id.clone()).or_default(), ECHECS_ADMIN_MAX);
            }
            self.write_json(VERROUS, &v)?;
            log::warn!("identification : {nom} : refusée");
            return Ok(refus(borne.map(|m| m * 60), None));
        };
        if compte.provisoire && nouveau.is_none() {
            return Ok(json!({"decision": "pin_a_changer", "attente_s": null}));
        }
        if let Some(n) = nouveau {
            if verifier(n, &compte.pin) {
                return Ok(json!({
                    "decision": "pin_a_changer",
                    "attente_s": null,
                    "message": "Choisissez un PIN différent de l'actuel."
                }));
            }
            compte.pin = hacher(n)?;
            compte.provisoire = false;
            self.write_json(FICHIER, &u)?;
            log::info!("PIN choisi par {id}");
        }
        v.comptes.remove(&id);
        v.borne = Lock::default();
        self.write_json(VERROUS, &v)?;
        log::info!("identification : {id} : acceptée");
        *self.utilisateur.lock().unwrap() = Some(id);
        Ok(json!({"decision": "acceptee", "attente_s": null}))
    }

    /// Fin du passage : le suivant doit s'identifier.
    pub(crate) fn oublier_utilisateur(&self) {
        *self.utilisateur.lock().unwrap() = None;
    }

    /// Au nom de qui inscrire une opération. Identification exigée et personne d'identifié : refus.
    /// Lecture d'une clé de mise à jour : au nom de l'administrateur connecté.
    pub(crate) fn auteur(&self) -> Result<Option<String>> {
        if let Some(u) = self.utilisateur.lock().unwrap().clone() {
            return Ok(Some(u));
        }
        if !self.identification() || crate::serveur::Liaison::ouvrir(self)?.is_some() {
            return Ok(None);
        }
        match &*self.session.lock().unwrap() {
            Some((_, at, admin)) if at.elapsed() < crate::SESSION => {
                Ok(Some(format!("{admin} (administrateur)")))
            }
            _ => bail!("aucun utilisateur identifié"),
        }
    }

    // ------------------------------------------------------------------ badge

    pub(crate) fn set_badge(&self, actif: bool) -> Result<String> {
        self.borne_autonome()?;
        if actif && !self.badge_installe() {
            bail!(
                "composants du badge absents de cette borne : préparez une mise à jour avec « Lecture des badges »"
            );
        }
        self.presence(BADGE, actif)?;
        log::info!("lecture des badges : {actif}");
        if actif {
            self.run(&[
                "systemctl",
                "start",
                "pcscd.socket",
                "barbacane-badge.service",
            ])?;
            return Ok(
                "Badge accepté à la place de l'identifiant, toujours avec le PIN. Non essayé sur un vrai lecteur."
                    .into(),
            );
        }
        // Le fichier retiré, systemd ne relance aucun des trois.
        self.run(&[
            "systemctl",
            "stop",
            "barbacane-badge.service",
            "pcscd.socket",
            "pcscd.service",
        ])?;
        Ok("Lecture des badges arrêtée.".into())
    }

    fn lire_badge(&self) -> Result<Lecture> {
        let s = UnixStream::connect(&self.conf.badge_socket).context("lecteur de badge")?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut o = Vec::new();
        s.take(1024).read_to_end(&mut o)?;
        serde_json::from_slice(&o).context("lecteur de badge : réponse illisible")
    }

    fn empreinte_badge(sel: &str, numero: &str) -> Result<String> {
        let mut o = [0u8; 32];
        argon2::Argon2::default()
            .hash_password_into(numero.as_bytes(), sel.as_bytes(), &mut o)
            .map_err(|e| anyhow!("{e}"))?;
        Ok(hex::encode(o))
    }

    /// Demandé chaque seconde par l'écran d'identification. Ne rend jamais le numéro du badge.
    pub(crate) fn badge_lu(&self) -> Value {
        let absent = json!({"lecteur": false, "inconnu": false, "identifiant": null, "pose": 0});
        if !self.badge_actif() || !self.identification() {
            return absent;
        }
        let Ok(l) = self.lire_badge() else {
            return absent;
        };
        let Some(n) = l.numero else {
            return json!({"lecteur": l.lecteur, "inconnu": l.illisible, "identifiant": null, "pose": l.pose});
        };
        let trouve = self.utilisateurs().ok().and_then(|u| {
            let e = Self::empreinte_badge(&u.sel, &n).ok()?;
            u.liste.into_iter().find_map(|(id, x)| {
                x.badge
                    .is_some_and(|b| egales(b.as_bytes(), e.as_bytes()))
                    .then_some(id)
            })
        });
        json!({"lecteur": true, "inconnu": trouve.is_none(), "identifiant": trouve, "pose": l.pose})
    }

    /// Deux présentations du même badge : certains, et les téléphones, changent de numéro à chaque fois.
    pub(crate) fn badge_associer(&self, req: &Value) -> Result<Value> {
        self.borne_autonome()?;
        if !self.badge_actif() {
            bail!("activez d'abord la lecture des badges");
        }
        let id = req["identifiant"].as_str().unwrap_or_default();
        let mut u = self.utilisateurs()?;
        if !u.liste.contains_key(id) {
            bail!("utilisateur inconnu");
        }
        let l = self.lire_badge()?;
        if !l.lecteur {
            bail!("aucun lecteur de badge reconnu (ACR122U ou ACR1252U)");
        }
        if l.illisible {
            bail!("badge non lu : reposez-le au milieu du lecteur");
        }
        let n = l
            .numero
            .context("aucun badge lu : posez-le sur le lecteur")?;
        let changeant = "ce badge change de numéro à chaque lecture (téléphone, certains badges) : il ne peut pas servir";
        let mut attente = self.badge_attente.lock().unwrap();
        // ISO 14443-3 : un numéro de 4 octets qui commence par 08 est tiré au hasard.
        if n.len() == 8 && n.starts_with("08") {
            *attente = None;
            bail!(changeant);
        }
        let empreinte = Self::empreinte_badge(&u.sel, &n)?;
        if let Some((autre, _)) = u
            .liste
            .iter()
            .find(|(k, x)| *k != id && x.badge.as_deref() == Some(&empreinte))
        {
            bail!("ce badge est déjà celui de « {autre} »");
        }
        match attente.take().filter(|a| a.identifiant == id) {
            Some(a) if a.pose == l.pose => {
                *attente = Some(a);
                bail!("retirez le badge, reposez-le, puis appuyez de nouveau");
            }
            Some(a) if a.empreinte != empreinte => bail!(changeant),
            Some(_) => {
                if let Some(x) = u.liste.get_mut(id) {
                    x.badge = Some(empreinte);
                }
                self.write_json(FICHIER, &u)?;
                log::info!("badge associé à {id}");
                Ok(json!({"associe": true, "message": format!("Badge associé à « {id} ».")}))
            }
            None => {
                *attente = Some(BadgeEnAttente {
                    identifiant: id.into(),
                    empreinte,
                    pose: l.pose,
                });
                Ok(json!({
                    "associe": false,
                    "message": "Badge lu. Retirez-le, reposez-le, puis appuyez de nouveau."
                }))
            }
        }
    }

    pub(crate) fn badge_retirer(&self, req: &Value) -> Result<String> {
        let id = req["identifiant"].as_str().unwrap_or_default();
        let mut u = self.utilisateurs()?;
        let x = u.liste.get_mut(id).context("utilisateur inconnu")?;
        x.badge = None;
        self.write_json(FICHIER, &u)?;
        log::info!("badge retiré à {id}");
        Ok(format!("Badge de « {id} » retiré."))
    }
}
