//! Double validation généralisée (conception §3.10, étude E1 §2.2 ;
//! `docs/suite/comptes-administrateurs.md` §5).
//!
//! Une action sensible est d'abord DEMANDÉE par un administrateur, puis VALIDÉE par un SECOND
//! administrateur distinct (identifiant ET numéro de compte différents) avant [`DUREE_S`] ;
//! l'auto-validation est refusée et auditée ; une demande dont le demandeur n'est plus un
//! administrateur utilisable tombe. Demandes dans `<registre>/administrateurs/validations.json`,
//! sous le même verrou que les comptes. En mode « administrateur seul » (v2.10.0), le demandeur
//! confirme lui-même, après avoir redonné son mot de passe. Les actions de la quarantaine gardent leur propre
//! file (`barbacane_passerelle::quarantaine`, mêmes règles).

use anyhow::{Context, Result, bail};
use barbacane_audit::conservation::Profil;
use barbacane_passerelle::modules::Module;
use barbacane_passerelle::outils::{aleatoire, ecrire_atomique};
use barbacane_passerelle::sauvegarde::Plan;
use serde::{Deserialize, Serialize};

use crate::comptes::{BaseComptes, Comptes, Role};

/// Validité d'une demande.
pub const DUREE_S: u64 = 3600;
const DEMANDES_MAX: usize = 32;

/// Réponse à une demande enregistrée.
pub fn message_demande(seul: bool) -> &'static str {
    if seul {
        "Demande enregistrée : confirmez-la avec votre mot de passe (1 h)."
    } else {
        "Demande enregistrée : un SECOND administrateur doit la valider (1 h)."
    }
}

/// Clé née sur le support du titulaire (carte à puce, clé de sécurité PIV) : la Console n'en reçoit
/// que la demande de certificat, déjà vérifiée, et ne remet que le certificat (v2.11.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemandeCertificat {
    pub pem: String,
    /// SHA-256 de la demande (DER), à comparer avec celle du titulaire avant de valider.
    pub empreinte: String,
}

fn sur_support(d: &Option<DemandeCertificat>) -> String {
    d.as_ref().map_or_else(String::new, |d| {
        format!(
            ", clé née sur son support. Empreinte de la demande, à comparer avec celle du titulaire : {}",
            crate::pages::grouper(&d.empreinte)
        )
    })
}

/// Actions soumises à la double validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    /// Création d'un compte (tout rôle) : certificat et mot de passe provisoire remis au
    /// validateur.
    CreerCompte {
        identifiant: String,
        role: Role,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        demande_certificat: Option<DemandeCertificat>,
    },
    SupprimerCompte {
        identifiant: String,
        numero: u64,
    },
    /// Changement de rôle VERS administrateur (élévation).
    EleverCompte {
        identifiant: String,
        numero: u64,
    },
    ReactiverCompte {
        identifiant: String,
        numero: u64,
    },
    /// Nouveau certificat (.p12) pour un compte existant (l'ancien est révoqué).
    EmettreCertificat {
        identifiant: String,
        numero: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        demande_certificat: Option<DemandeCertificat>,
    },
    RevoquerCertificat {
        identifiant: String,
        numero: u64,
    },
    /// Révocation de toutes les bornes actives d'un site.
    RevoquerSite {
        site: String,
        motif: String,
    },
    /// Durée de conservation (v2.3.0).
    ChangerConservation {
        jours: u32,
    },
    /// Export Syslog (v2.3.0) ; `None` : désactivation (moins de sécurité : double validation
    /// aussi).
    ConfigurerSyslog {
        config: Option<barbacane_passerelle::syslog::ConfigSyslog>,
    },
    /// Annuaire (v2.14.0) ; `None` : arrêt. `ac` : sujet et échéance de son autorité, à relire.
    ConfigurerAnnuaire {
        config: Option<Box<crate::annuaire::ConfigAnnuaire>>,
        ac: String,
    },
    /// Lecture par Checkmk (v2.15.0) ; `None` : arrêt.
    ConfigurerCheckmk {
        config: Option<crate::checkmk::ConfigCheckmk>,
    },
    /// Clé de secours du disque d'une borne (v2.5.0) : déchiffrée par le service des clés à la
    /// validation, remise au seul DEMANDEUR (téléchargement unique).
    RemettreCleSecours {
        borne: String,
        nom: String,
    },
    /// Sauvegardes planifiées du serveur (v2.10.0) ; `None` : arrêt.
    ConfigurerSauvegarde {
        plan: Option<Plan>,
    },
    /// Préréglage (v2.10.0) : nom du profil.
    AppliquerPreregle {
        profil: String,
    },
    /// Mise à jour du serveur (v2.10.0) : ce paquet, et aucun autre.
    MettreAJourServeur {
        sha256: String,
        logiciel: String,
    },
    /// Passage en mode « administrateur seul » (v2.10.0).
    DesactiverDoubleValidation,
    /// Adresses des bornes (v2.15.0) ; `None` : données par le SI.
    ConfigurerReseau {
        plage: Option<barbacane_passerelle::reseau::Plage>,
    },
    /// Installation des bornes par le réseau (v2.16.0), risque lu et accepté.
    ActiverInstallation,
    /// Image servie `heures` heures à ces adresses MAC (v2.16.0).
    OuvrirInstallation {
        macs: Vec<String>,
        heures: u64,
    },
    /// Module ajouté ou retiré (v2.11.0) ; `module` : nom court.
    ChangerModule {
        module: String,
        present: bool,
    },
}

impl Operation {
    /// Nom court (audit, ASCII).
    pub fn nom(&self) -> &'static str {
        match self {
            Operation::CreerCompte { .. } => "creation-compte",
            Operation::SupprimerCompte { .. } => "suppression-compte",
            Operation::EleverCompte { .. } => "elevation-compte",
            Operation::ReactiverCompte { .. } => "reactivation-compte",
            Operation::EmettreCertificat { .. } => "emission-certificat",
            Operation::RevoquerCertificat { .. } => "revocation-certificat",
            Operation::RevoquerSite { .. } => "revocation-site",
            Operation::ChangerConservation { .. } => "conservation",
            Operation::ConfigurerSyslog { .. } => "syslog",
            Operation::ConfigurerAnnuaire { .. } => "annuaire",
            Operation::ConfigurerCheckmk { .. } => "checkmk",
            Operation::RemettreCleSecours { .. } => "cle-secours",
            Operation::ConfigurerSauvegarde { .. } => "sauvegarde",
            Operation::AppliquerPreregle { .. } => "preregle",
            Operation::MettreAJourServeur { .. } => "maj-serveur",
            Operation::DesactiverDoubleValidation => "administrateur-seul",
            Operation::ConfigurerReseau { .. } => "reseau-bornes",
            Operation::ActiverInstallation => "installation-reseau",
            Operation::OuvrirInstallation { .. } => "installation-fenetre",
            Operation::ChangerModule { .. } => "module",
        }
    }

    /// Libellé affiché.
    pub fn libelle(&self) -> String {
        match self {
            Operation::CreerCompte {
                identifiant,
                role,
                demande_certificat,
            } => {
                format!(
                    "Créer le compte {identifiant} ({}){}",
                    role.libelle(),
                    sur_support(demande_certificat)
                )
            }
            Operation::SupprimerCompte { identifiant, .. } => {
                format!("Supprimer le compte {identifiant}")
            }
            Operation::EleverCompte { identifiant, .. } => {
                format!("Passer {identifiant} administrateur")
            }
            Operation::ReactiverCompte { identifiant, .. } => {
                format!("Réactiver le compte {identifiant}")
            }
            Operation::EmettreCertificat {
                identifiant,
                demande_certificat,
                ..
            } => {
                format!(
                    "Émettre un nouveau certificat pour {identifiant}{}",
                    sur_support(demande_certificat)
                )
            }
            Operation::RevoquerCertificat { identifiant, .. } => {
                format!("Révoquer le certificat de {identifiant}")
            }
            Operation::RevoquerSite { site, .. } => {
                format!("Révoquer toutes les bornes du site {site}")
            }
            Operation::ChangerConservation { jours } => {
                format!("Durée de conservation : {jours} jours")
            }
            Operation::ConfigurerSyslog { config: None } => "Désactiver l'export Syslog".into(),
            Operation::ConfigurerAnnuaire { config: None, .. } => {
                "Arrêter la liaison avec l'annuaire (les comptes déjà importés restent)".into()
            }
            Operation::ConfigurerAnnuaire {
                config: Some(c),
                ac,
            } => format!(
                "Relier l'annuaire {} ({}, {}) ; autorité : {ac} (empreinte {}…) ; compte de service {} ; base {} ; filtre {} ; identifiant {}{}",
                c.nom,
                c.cible(),
                c.genre.libelle(),
                &c.ac[..16.min(c.ac.len())],
                c.compte,
                c.base,
                c.filtre_effectif(),
                c.attribut,
                if c.tls12 { " ; TLS 1.2 accepté" } else { "" }
            ),
            Operation::ConfigurerCheckmk { config: None } => {
                "Fermer la lecture par Checkmk et révoquer son certificat".into()
            }
            Operation::ConfigurerCheckmk { config: Some(c) } => format!(
                "Autoriser Checkmk à lire l'état du serveur depuis {}, sans rien commander. Empreinte de sa demande de certificat : {}",
                c.adresse,
                crate::pages::grouper(&c.demande.empreinte)
            ),
            Operation::RemettreCleSecours { nom, .. } => {
                format!("Remettre la clé de secours du disque de la borne {nom} au demandeur")
            }
            Operation::ConfigurerSauvegarde { plan: None } => {
                "Arrêter les sauvegardes planifiées du serveur".into()
            }
            Operation::ConfigurerSauvegarde { plan: Some(p) } => format!(
                "Sauvegarder le serveur : {} à {}, {} sauvegardes gardées",
                p.frequence, p.heure, p.garder
            ),
            Operation::AppliquerPreregle { profil } => format!(
                "Appliquer le préréglage {}",
                Profil::analyser(profil).map_or("inconnu", Profil::libelle)
            ),
            Operation::MettreAJourServeur { sha256, logiciel } => format!(
                "Mettre à jour le serveur en {logiciel} (paquet {}…)",
                &sha256[..16.min(sha256.len())]
            ),
            Operation::DesactiverDoubleValidation => {
                "Désactiver la double validation (mode administrateur seul)".into()
            }
            Operation::ConfigurerReseau { plage: None } => {
                "Rendre les adresses des bornes au SI (le DHCP de ce serveur s'arrête)".into()
            }
            Operation::ConfigurerReseau { plage: Some(p) } => format!(
                "Donner les adresses des bornes depuis ce serveur : {} à {}",
                p.premiere,
                p.derniere()
            ),
            Operation::ActiverInstallation => format!(
                "Permettre l'installation des bornes par le réseau (HTTPS Boot). Risque à accepter : {}",
                barbacane_passerelle::installation::RISQUE
            ),
            Operation::OuvrirInstallation { macs, heures } => format!(
                "Servir l'image d'installation pendant {heures} h à {}",
                macs.join(", ")
            ),
            Operation::ChangerModule { module, present } => format!(
                "{} le module {}",
                if *present { "Ajouter" } else { "Retirer" },
                Module::analyser(module).map_or("inconnu", Module::libelle)
            ),
            Operation::ConfigurerSyslog { config: Some(c) } => {
                let mut s = format!(
                    "Export Syslog : {} vers {}:{}",
                    c.mode.libelle(),
                    c.adresse,
                    c.port
                );
                if let Some(n) = &c.nom {
                    s.push_str(&format!(", nom attendu {n}"));
                }
                if let Some(h) = &c.ac {
                    s.push_str(&format!(", AC {}…", &h[..16.min(h.len())]));
                }
                if let Some(h) = &c.certificat_client {
                    s.push_str(&format!(", mTLS (certificat {}…)", &h[..16.min(h.len())]));
                }
                s
            }
        }
    }

    /// Cible (audit, ASCII : identifiant de compte, site, durée ou cible Syslog).
    pub fn cible(&self) -> String {
        match self {
            Operation::CreerCompte { identifiant, .. }
            | Operation::SupprimerCompte { identifiant, .. }
            | Operation::EleverCompte { identifiant, .. }
            | Operation::ReactiverCompte { identifiant, .. }
            | Operation::EmettreCertificat { identifiant, .. }
            | Operation::RevoquerCertificat { identifiant, .. } => identifiant.clone(),
            Operation::RevoquerSite { site, .. } => site.clone(),
            Operation::RemettreCleSecours { borne, .. } => borne.clone(),
            Operation::ChangerConservation { jours } => format!("{jours}j"),
            Operation::ConfigurerSyslog { config } => config
                .as_ref()
                .map(|c| c.cible())
                .unwrap_or_else(|| "desactive".into()),
            Operation::ConfigurerAnnuaire { config, .. } => config
                .as_ref()
                .map_or_else(|| "arret".into(), |c| c.cible()),
            Operation::ConfigurerCheckmk { config } => config
                .as_ref()
                .map_or_else(|| "arret".into(), |c| c.adresse.to_string()),
            Operation::ConfigurerSauvegarde { plan } => plan
                .as_ref()
                .map(|p| format!("{}:{}:{}", p.frequence, p.heure, p.garder))
                .unwrap_or_else(|| "arret".into()),
            Operation::AppliquerPreregle { profil } => profil.clone(),
            Operation::MettreAJourServeur { sha256, .. } => {
                sha256[..16.min(sha256.len())].to_owned()
            }
            Operation::DesactiverDoubleValidation => "-".into(),
            Operation::ConfigurerReseau { plage } => {
                plage.map_or_else(|| "si".into(), |p| format!("{}:{}", p.premiere, p.nombre))
            }
            Operation::ActiverInstallation => "active".into(),
            Operation::OuvrirInstallation { macs, heures } => {
                format!("{heures}h:{}-postes", macs.len())
            }
            Operation::ChangerModule { module, present } => {
                format!("{module}:{}", if *present { "ajout" } else { "retrait" })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Demande {
    pub id: String,
    pub operation: Operation,
    /// Identifiant et numéro du compte demandeur.
    pub par: String,
    pub par_numero: u64,
    pub le: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fichier {
    demandes: Vec<Demande>,
}

fn chemin(c: &Comptes) -> std::path::PathBuf {
    c.dossier().join("validations.json")
}

fn lire(c: &Comptes) -> Result<Vec<Demande>> {
    match std::fs::read(chemin(c)) {
        Ok(o) => Ok(serde_json::from_slice::<Fichier>(&o)
            .context("validations.json illisible")?
            .demandes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).context("lecture des demandes"),
    }
}

fn ecrire(c: &Comptes, demandes: Vec<Demande>) -> Result<()> {
    ecrire_atomique(
        &chemin(c),
        &serde_json::to_vec_pretty(&Fichier { demandes })?,
    )
}

/// Demandes encore valables : non expirées, demandeur toujours administrateur utilisable
/// sous le même numéro.
fn valables(d: Vec<Demande>, base: &BaseComptes, t: u64) -> Vec<Demande> {
    d.into_iter()
        .filter(|d| {
            d.le + DUREE_S > t
                && base
                    .compte(&d.par)
                    .is_some_and(|c| c.numero == d.par_numero && c.administrateur_utilisable())
        })
        .collect()
}

/// Liste des demandes en attente (lecture sous verrou).
pub fn en_attente(c: &Comptes, t: u64) -> Result<Vec<Demande>> {
    let _v = c.verrou()?;
    let base = c.lire_sans_verrou()?;
    Ok(valables(lire(c)?, &base, t))
}

/// Enregistre une demande ; `auditer(id)` est appelé avant l'écriture.
pub fn demander(
    c: &Comptes,
    operation: Operation,
    par: &str,
    t: u64,
    auditer: impl FnOnce(&str) -> Result<()>,
) -> Result<String> {
    let _v = c.verrou()?;
    let base = c.lire_sans_verrou()?;
    let compte = base
        .compte(par)
        .filter(|c| c.administrateur_utilisable())
        .context("seul un administrateur peut demander une action sensible")?;
    let mut d = valables(lire(c)?, &base, t);
    if d.len() >= DEMANDES_MAX {
        bail!("trop de demandes en attente ({DEMANDES_MAX})");
    }
    if d.iter().any(|x| x.operation == operation) {
        bail!("une demande identique attend déjà sa validation");
    }
    let id = hex::encode(aleatoire::<16>());
    auditer(&id)?;
    d.push(Demande {
        id: id.clone(),
        operation,
        par: par.into(),
        par_numero: compte.numero,
        le: t,
    });
    ecrire(c, d)?;
    Ok(id)
}

/// Refus d'une validation (pour l'audit).
#[derive(Debug)]
pub enum RefusValidation {
    Inconnue,
    AutoValidation,
    NonAdministrateur,
}

/// Retire la demande `id` pour l'exécuter, si `validateur` est un administrateur utilisable
/// DISTINCT du demandeur, ou le demandeur lui-même si `seul` (double validation désactivée et mot
/// de passe redonné : à vérifier par l'appelant). Sous verrou : `executer` reçoit la demande et la base des comptes
/// (modifiable, écrite si `executer` réussit, avec la file des demandes) ; rien n'est écrit en
/// cas d'échec, sauf le retrait de la demande quand `executer` échoue (une demande dont
/// l'exécution est refusée tombe).
pub fn valider<T>(
    c: &Comptes,
    id: &str,
    validateur: &str,
    seul: bool,
    t: u64,
    refuser: impl FnOnce(RefusValidation, Option<&Demande>) -> Result<()>,
    executer: impl FnOnce(&Demande, &mut BaseComptes) -> Result<T>,
) -> Result<T> {
    let _v = c.verrou()?;
    let mut base = c.lire_sans_verrou()?;
    let mut d = valables(lire(c)?, &base, t);
    let Some(i) = d.iter().position(|x| x.id == id) else {
        refuser(RefusValidation::Inconnue, None)?;
        bail!("demande inconnue ou expirée");
    };
    let v = base.compte(validateur).cloned();
    let Some(v) = v.filter(|v| v.administrateur_utilisable()) else {
        refuser(RefusValidation::NonAdministrateur, Some(&d[i]))?;
        bail!("seul un administrateur peut valider");
    };
    if !seul && (v.identifiant == d[i].par || v.numero == d[i].par_numero) {
        refuser(RefusValidation::AutoValidation, Some(&d[i]))?;
        bail!(
            "double validation : la demande doit être validée par un second administrateur, distinct du demandeur"
        );
    }
    let demande = d.remove(i);
    match executer(&demande, &mut base) {
        Ok(r) => {
            c.ecrire(&mut base)?;
            ecrire(c, d)?;
            Ok(r)
        }
        Err(e) => {
            ecrire(c, d)?;
            Err(e)
        }
    }
}

/// Annule une demande (tout administrateur, dont le demandeur) ; `auditer` avant l'écriture.
pub fn annuler(
    c: &Comptes,
    id: &str,
    t: u64,
    auditer: impl FnOnce(&Demande) -> Result<()>,
) -> Result<()> {
    let _v = c.verrou()?;
    let base = c.lire_sans_verrou()?;
    let mut d = valables(lire(c)?, &base, t);
    let i = d
        .iter()
        .position(|x| x.id == id)
        .context("demande inconnue ou expirée")?;
    auditer(&d[i])?;
    d.remove(i);
    ecrire(c, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> (tempfile::TempDir, Comptes) {
        let d = tempfile::tempdir().unwrap();
        let c = Comptes::ouvrir(d.path()).unwrap();
        let mut b = BaseComptes::default();
        for (id, role) in [
            ("a1", Role::Administrateur),
            ("a2", Role::Administrateur),
            ("op", Role::Operateur),
        ] {
            b.ajouter(id, role, "mot de passe de TEST long", "test", 0)
                .unwrap();
            b.compte_mut(id).unwrap().empreinte_certificat =
                Some(format!("{:064}", b.prochain_numero));
        }
        c.ecrire(&mut b).unwrap();
        (d, c)
    }

    fn op() -> Operation {
        Operation::RevoquerSite {
            site: "s".into(),
            motif: "volee".into(),
        }
    }

    #[test]
    fn auto_validation_expiration_et_non_administrateur() {
        let (_d, c) = base();
        assert!(
            demander(&c, op(), "op", 10, |_| Ok(())).is_err(),
            "opérateur"
        );
        let id = demander(&c, op(), "a1", 10, |_| Ok(())).unwrap();
        assert!(demander(&c, op(), "a2", 11, |_| Ok(())).is_err(), "doublon");
        let mut refus = Vec::new();
        let r = valider(
            &c,
            &id,
            "a1",
            false,
            20,
            |r, _| {
                refus.push(format!("{r:?}"));
                Ok(())
            },
            |_, _| Ok(()),
        );
        assert!(r.is_err());
        let r = valider(
            &c,
            &id,
            "op",
            false,
            20,
            |r, _| {
                refus.push(format!("{r:?}"));
                Ok(())
            },
            |_, _| Ok(()),
        );
        assert!(r.is_err());
        assert_eq!(refus, ["AutoValidation", "NonAdministrateur"]);
        assert_eq!(
            en_attente(&c, 20).unwrap().len(),
            1,
            "un refus ne consomme pas la demande"
        );
        // Mode administrateur seul : le demandeur confirme, un non-administrateur jamais.
        assert!(valider(&c, &id, "op", true, 21, |_, _| Ok(()), |_, _| Ok(())).is_err());
        valider(&c, &id, "a1", true, 21, |_, _| Ok(()), |_, _| Ok(())).unwrap();
        // Expirée après DUREE_S.
        let id = demander(&c, op(), "a1", 10, |_| Ok(())).unwrap();
        let r = valider(
            &c,
            &id,
            "a2",
            false,
            10 + DUREE_S,
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(r.is_err());
        // Nouvelle demande validée par a2 : exécutée une seule fois.
        let id = demander(&c, op(), "a1", 5000, |_| Ok(())).unwrap();
        let mut fois = 0;
        valider(
            &c,
            &id,
            "a2",
            false,
            5001,
            |_, _| Ok(()),
            |d, _| {
                fois += 1;
                assert_eq!(d.par, "a1");
                Ok(())
            },
        )
        .unwrap();
        assert!(valider(&c, &id, "a2", false, 5002, |_, _| Ok(()), |_, _| Ok(())).is_err());
        assert_eq!(fois, 1);
        // Demandeur désactivé : sa demande tombe.
        let id = demander(&c, op(), "a1", 6000, |_| Ok(())).unwrap();
        c.transaction(|b| {
            b.compte_mut("a1").unwrap().actif = false;
            Ok(())
        })
        .unwrap();
        assert!(en_attente(&c, 6001).unwrap().is_empty());
        assert!(valider(&c, &id, "a2", false, 6001, |_, _| Ok(()), |_, _| Ok(())).is_err());
    }
}
