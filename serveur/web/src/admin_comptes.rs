//! Actions de la rubrique « Comptes » : gestion des comptes de la Console, certificats .p12,
//! double validation, mot de passe (`docs/suite/comptes-administrateurs.md`).
//!
//! Rôle et jeton anti-CSRF sont vérifiés AVANT (`Web::repondre`). Chaque action est auditée
//! (acteur `web:<compte>`, action `Administration`) ; aucun secret n'est journalisé.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use barbacane_audit::conservation::Profil;
use barbacane_passerelle::ca::{CaBornes, CertificatEmis, CsrVerifiee, EntreeCrl, verifier_csr};
use barbacane_passerelle::modules::{self, Module};
use barbacane_passerelle::registre::Motif;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::checkmk;
use crate::comptes::{
    BaseComptes, Compte, Role, empreinte_certificat, identifiant_valide, mot_de_passe_provisoire,
    tirer,
};
use crate::http::Reponse;
use crate::pages::Contexte;
use crate::pages_comptes::{self, Remise, VueComptes};
use crate::validations::{self, DemandeCertificat, Operation, RefusValidation};
use crate::{Utilisateur, Web, page, refus};

/// Validité d'un certificat d'administrateur émis par la Console.
pub const VALIDITE_CERTIFICAT_J: u64 = 365;
/// Délai du téléchargement unique d'un `.p12`.
pub const REMISE_S: u64 = 600;
/// CRL des administrateurs republiée quand il lui reste moins que cela.
pub const RENOUVELLEMENT_CRL_S: u64 = 4 * 24 * 3600;
/// Motifs RFC 5280 : remplacé, privilège retiré.
const MOTIF_REMPLACE: u8 = 4;
const MOTIF_RETRAIT: u8 = 9;

/// CA « administrateurs » présente sur le serveur (clé en fichier 0400 ; TPM prévu en 2.4).
pub struct CaAdmin {
    pub ca: CaBornes,
    pub cert_der: Vec<u8>,
    /// Sujet DER de la CA (pour reconnaître ses CRL).
    pub sujet: Vec<u8>,
    /// CRL gérée par la Console : `<registre>/administrateurs/crl-administrateurs.pem`.
    pub crl: PathBuf,
}

/// Secret en attente de sa remise unique (mémoire seulement, jamais sur disque).
pub enum Contenu {
    /// `.p12` (son mot de passe a été affiché une fois au destinataire).
    P12(Vec<u8>),
    /// Certificat d'une clé née sur le support du titulaire : public, sans clé ni mot de passe.
    Certificat(String),
    /// Mot de passe provisoire d'un compte créé, remis au DEMANDEUR (séparation des remises).
    MotDePasse(String),
    /// Clé de secours du disque d'une borne (v2.5.0), remise au demandeur après validation :
    /// fichier texte prêt à télécharger (effacé de la mémoire à la remise ou à l'expiration).
    CleSecours(zeroize::Zeroizing<String>),
}

pub struct RemiseP12 {
    pub pour: String,
    pub identifiant: String,
    pub contenu: Contenu,
    pub expire_le: u64,
}

/// Secrets produits par une validation, à afficher une fois.
pub(crate) struct Secrets {
    identifiant: String,
    mdp_provisoire: Option<String>,
    /// Mot de passe du `.p12` (absent : certificat seul) et jeton du téléchargement.
    certificat: Option<(Option<String>, String)>,
}

pub(crate) fn action(nom: &str, parties: &[&str]) -> String {
    let mut s = nom.to_owned();
    for p in parties {
        s.push(':');
        s.push_str(p);
    }
    s.truncate(128);
    s
}

/// Demande de certificat du titulaire (PKCS#10, P-256) : signature vérifiée, donc clé détenue ; le
/// nom et les extensions qu'elle porte sont ignorés.
pub(crate) fn lire_demande(pem: &str) -> Result<CsrVerifiee> {
    if pem.len() > 4096 {
        bail!("demande de certificat trop longue (4 Kio au plus)");
    }
    verifier_csr(pem).map_err(|_| {
        anyhow::anyhow!(
            "demande de certificat refusée : fichier PEM « CERTIFICATE REQUEST » attendu, clé ECDSA P-256 (ECCP256), signature SHA-256"
        )
    })
}

impl Web {
    pub(crate) fn auditer_web(&self, acteur: &str, a: &str) -> Result<()> {
        self.stockage()?
            .auditer(acteur, Evenement::Administration { action: a.into() })
    }

    pub(crate) fn page_comptes(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
        secrets: Option<&Secrets>,
    ) -> Result<Reponse> {
        let ctx = u.contexte(t);
        let base = self.comptes.lire()?;
        let pins_a_refaire = self.comptes.pins_a_refaire(&base)?;
        let demandes = validations::en_attente(&self.comptes, t)?;
        let q = barbacane_passerelle::quarantaine::Quarantaine::ouvrir(&self.stockage()?)?
            .statut(t)?
            .demandes
            .len();
        let a_recuperer = self.remises_pour(u, t);
        let remise = secrets.map(|s| Remise {
            identifiant: &s.identifiant,
            mdp_provisoire: s.mdp_provisoire.as_deref(),
            certificat: s
                .certificat
                .as_ref()
                .map(|(m, j)| (m.as_deref(), j.as_str())),
        });
        let statut = if message.is_some_and(|(ok, _)| !ok) {
            400
        } else {
            200
        };
        Ok(page(
            statut,
            pages_comptes::comptes(
                &ctx,
                &VueComptes {
                    base: &base,
                    demandes: &demandes,
                    demandes_quarantaine: q,
                    ca_presente: self.ca_admin.is_some(),
                    pins_a_refaire: &pins_a_refaire,
                    message,
                    remise,
                    a_recuperer: &a_recuperer,
                },
            ),
        ))
    }

    // ───────────────────────────── Certificats ────────────────────────────────────────────

    /// Tire une clé P-256, émet le certificat et construit le `.p12` (mot de passe tiré).
    fn emettre(
        &self,
        identifiant: &str,
        demande: Option<&DemandeCertificat>,
        t: u64,
    ) -> Result<(CertificatEmis, String, Option<String>, Contenu)> {
        let ca = self.ca_admin.as_ref().context(
            "la clé de la CA des administrateurs n'est pas sur ce serveur : émission impossible dans la Console",
        )?;
        if let Some(d) = demande {
            let csr = lire_demande(&d.pem)?;
            let cle = rcgen::SubjectPublicKeyInfo::from_der(&csr.spki)?;
            let c = ca
                .ca
                .emettre_administrateur(&cle, identifiant, VALIDITE_CERTIFICAT_J, t)?;
            let der =
                CertificateDer::from_pem_slice(c.pem.as_bytes()).context("certificat émis")?;
            let e = empreinte_certificat(&der);
            let pem = c.pem.clone();
            return Ok((c, e, None, Contenu::Certificat(pem)));
        }
        let cle = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let c = ca
            .ca
            .emettre_administrateur(&cle, identifiant, VALIDITE_CERTIFICAT_J, t)?;
        let der = CertificateDer::from_pem_slice(c.pem.as_bytes()).context("certificat émis")?;
        let mdp = tirer(
            b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789",
            24,
        );
        let p12 = crate::pkcs12::construire(
            &cle.serialize_der(),
            &[der.as_ref(), &ca.cert_der],
            &format!("Barbacane {identifiant}"),
            &mdp,
        )?;
        Ok((c, empreinte_certificat(&der), Some(mdp), Contenu::P12(p12)))
    }

    /// Ajoute des numéros de série à la CRL gérée (sous le verrou de la CRL).
    fn revoquer_series(&self, series: &[(String, u8)], t: u64) -> Result<()> {
        let Some(ca) = &self.ca_admin else {
            return Ok(());
        };
        if series.is_empty() {
            return Ok(());
        }
        let _v = self.crl_verrou.lock().unwrap_or_else(|e| e.into_inner());
        let entrees: Vec<EntreeCrl> = series
            .iter()
            .map(|(s, m)| EntreeCrl {
                serie: s.clone(),
                le: t,
                motif: *m,
            })
            .collect();
        let n = ca.ca.publier_crl(&ca.crl, &entrees, 0, t, 0o600)?;
        self.auditer_web(
            "web",
            &action("crl-administrateurs-publiee", &[&n.to_string()]),
        )
    }

    pub(crate) fn deposer_remise(
        &self,
        pour: &str,
        identifiant: &str,
        contenu: Contenu,
        duree: u64,
        t: u64,
    ) -> String {
        let jeton = hex::encode(barbacane_passerelle::outils::aleatoire::<16>());
        let mut r = self.remises.lock().unwrap_or_else(|e| e.into_inner());
        r.retain(|_, x| x.expire_le > t);
        r.insert(
            jeton.clone(),
            RemiseP12 {
                pour: pour.into(),
                identifiant: identifiant.into(),
                contenu,
                expire_le: t + duree,
            },
        );
        jeton
    }

    /// Lie un nouveau certificat au compte (l'ancien, s'il est connu, est révoqué), téléchargé par
    /// `acteur`. Celui qui peut détenir la clé (`acteur` avec un `.p12`, `demandeur` quand la clé est
    /// née ailleurs) ne doit pas connaître le mot de passe provisoire du compte (sauf `amorcage`).
    fn lier_certificat(
        &self,
        k: &mut Compte,
        demande: Option<&DemandeCertificat>,
        (acteur, demandeur): (&str, &str),
        amorcage: bool,
        t: u64,
    ) -> Result<(Option<String>, String)> {
        let detenteur = if demande.is_some() { demandeur } else { acteur };
        if !amorcage && k.mot_de_passe_remis_a.as_deref() == Some(detenteur) {
            bail!(
                "séparation des remises : {} connaît le mot de passe provisoire de {} ; son certificat doit passer par un autre administrateur",
                detenteur.trim_start_matches("web:"),
                k.identifiant
            );
        }
        let (c, empreinte, mdp, contenu) = self.emettre(&k.identifiant, demande, t)?;
        if let Some(s) = k.serie_certificat.take() {
            self.revoquer_series(&[(s.clone(), MOTIF_REMPLACE)], t)?;
            self.auditer_web(acteur, &action("certificat-revoque", &[&k.identifiant, &s]))?;
        }
        k.empreinte_certificat = Some(empreinte);
        k.serie_certificat = Some(c.serie.clone());
        k.certificat_expire_le = Some(c.expire_le);
        k.certificat_remis_a = Some(detenteur.into());
        self.auditer_web(
            acteur,
            &action(
                if demande.is_some() {
                    "certificat-emis-sur-demande"
                } else {
                    "certificat-emis"
                },
                &[&k.identifiant, &c.serie],
            ),
        )?;
        let jeton = self.deposer_remise(acteur, &k.identifiant, contenu, REMISE_S, t);
        Ok((mdp, jeton))
    }

    // ───────────────────────────── Exécution d'une demande validée ────────────────────────

    fn executer(
        &self,
        demande: &validations::Demande,
        base: &mut BaseComptes,
        validateur: &Utilisateur,
        t: u64,
    ) -> Result<(String, Option<Secrets>)> {
        let op = &demande.operation;
        let a = validateur.acteur();
        // Confirmée par son demandeur : seulement en mode administrateur seul (`valider`).
        let seul = demande.par == validateur.compte;
        let (par, mode) = if seul {
            (a.clone(), "administrateur seul")
        } else {
            (
                format!("web:{}+{}", demande.par, validateur.compte),
                "double validation",
            )
        };
        let cible = |b: &mut BaseComptes, id: &str, numero: u64| -> Result<()> {
            match b.compte(id) {
                Some(k) if k.numero == numero => Ok(()),
                _ => bail!("compte {id} inconnu ou recréé depuis la demande"),
            }
        };
        Ok(match op {
            Operation::CreerCompte {
                identifiant,
                role,
                demande_certificat,
            } => {
                let demandeur = format!("web:{}", demande.par);
                let (m, s) = self.creer(
                    base,
                    identifiant,
                    *role,
                    demande_certificat.as_ref(),
                    (&a, &demandeur),
                    t,
                )?;
                (m, Some(s))
            }
            Operation::SupprimerCompte {
                identifiant,
                numero,
            } => {
                cible(base, identifiant, *numero)?;
                base.garder_un_administrateur(identifiant)?;
                let k = base.compte(identifiant).cloned().context("compte")?;
                if let Some(s) = &k.serie_certificat {
                    self.revoquer_series(&[(s.clone(), MOTIF_RETRAIT)], t)?;
                }
                base.comptes.retain(|c| c.identifiant != *identifiant);
                self.auditer_web(&a, &action("compte-supprime", &[identifiant]))?;
                (format!("Compte {identifiant} supprimé."), None)
            }
            Operation::EleverCompte {
                identifiant,
                numero,
            } => {
                cible(base, identifiant, *numero)?;
                base.compte_mut(identifiant).context("compte")?.role = Role::Administrateur;
                base.second_administrateur_cree = true;
                self.auditer_web(&a, &action("compte-role", &[identifiant, "administrateur"]))?;
                (format!("{identifiant} est administrateur."), None)
            }
            Operation::ReactiverCompte {
                identifiant,
                numero,
            } => {
                cible(base, identifiant, *numero)?;
                base.compte_mut(identifiant).context("compte")?.actif = true;
                self.auditer_web(&a, &action("compte-reactive", &[identifiant]))?;
                (format!("Compte {identifiant} réactivé."), None)
            }
            Operation::EmettreCertificat {
                identifiant,
                numero,
                demande_certificat,
            } => {
                cible(base, identifiant, *numero)?;
                let k = base.compte_mut(identifiant).context("compte")?;
                let demandeur = format!("web:{}", demande.par);
                let certificat = self.lier_certificat(
                    k,
                    demande_certificat.as_ref(),
                    (&a, &demandeur),
                    seul,
                    t,
                )?;
                (
                    format!("Nouveau certificat émis pour {identifiant} ; l'ancien est révoqué."),
                    Some(Secrets {
                        identifiant: identifiant.clone(),
                        mdp_provisoire: None,
                        certificat: Some(certificat),
                    }),
                )
            }
            Operation::RevoquerCertificat {
                identifiant,
                numero,
            } => {
                cible(base, identifiant, *numero)?;
                base.garder_un_administrateur(identifiant)?;
                let k = base.compte_mut(identifiant).context("compte")?;
                let serie = k.serie_certificat.take();
                k.empreinte_certificat = None;
                k.certificat_expire_le = None;
                if let Some(s) = &serie {
                    self.revoquer_series(&[(s.clone(), MOTIF_RETRAIT)], t)?;
                }
                self.auditer_web(
                    &a,
                    &action(
                        "certificat-revoque",
                        &[identifiant, serie.as_deref().unwrap_or("serie-inconnue")],
                    ),
                )?;
                (
                    match serie {
                        Some(_) => format!(
                            "Certificat de {identifiant} révoqué (CRL republiée) et délié du compte."
                        ),
                        None => format!(
                            "Certificat de {identifiant} délié du compte (numéro de série inconnu : certificat antérieur à la v2.2.0, non inscrit à la CRL)."
                        ),
                    },
                    None,
                )
            }
            Operation::ChangerConservation { jours } => {
                let r = barbacane_passerelle::conservation::changer(
                    &self.stockage()?,
                    *jours,
                    t,
                    &a,
                    &par,
                )?;
                (
                    format!(
                        "Durée de conservation : {} jours ({mode}), effective le {}.",
                        r.jours,
                        barbacane_passerelle::outils::date_utc(r.effective_le)
                    ),
                    None,
                )
            }
            Operation::ConfigurerSyslog { config } => {
                barbacane_passerelle::syslog::appliquer(
                    &self.stockage()?,
                    config.clone(),
                    t,
                    &a,
                    &par,
                )?;
                (
                    match config {
                        None => format!("Export Syslog désactivé ({mode})."),
                        Some(c) if c.mode.clair() => format!(
                            "Export Syslog EN CLAIR vers {}:{} ({mode} ; non recommandé, inscrit au journal).",
                            c.adresse, c.port
                        ),
                        Some(c) => format!(
                            "Export Syslog TLS vers {}:{} ({mode}) ; pare-feu ouvert vers cette seule cible.",
                            c.adresse, c.port
                        ),
                    },
                    None,
                )
            }
            Operation::ConfigurerAnnuaire { config, .. } => {
                crate::annuaire::appliquer(
                    &self.stockage()?,
                    config.as_deref().cloned(),
                    &a,
                    &par,
                    t,
                )?;
                (
                    match config {
                        None => format!("Annuaire arrêté ({mode}) ; les comptes importés restent."),
                        Some(c) => format!(
                            "Annuaire {} relié ({mode}) ; pare-feu ouvert vers {} seulement. Essayez-le sur la page Annuaire, puis synchronisez.",
                            c.nom,
                            c.cible()
                        ),
                    },
                    None,
                )
            }
            Operation::ConfigurerCheckmk { config } => {
                let s = self.stockage()?;
                let _v = self.crl_verrou.lock().unwrap_or_else(|e| e.into_inner());
                (
                    match config {
                        None => {
                            checkmk::arreter(&s, self.ca_admin.as_ref(), &a, t)?;
                            format!("Lecture par Checkmk fermée ({mode}), certificat révoqué.")
                        }
                        Some(c) => {
                            checkmk::activer(&s, self.ca_admin.as_ref(), c, (&a, &par), t)?;
                            format!(
                                "Checkmk autorisé à lire depuis {} ({mode}). Son certificat est sur la page Supervision par Checkmk.",
                                c.adresse
                            )
                        }
                    },
                    None,
                )
            }
            Operation::RemettreCleSecours { borne, nom } => {
                let texte = self.ouvrir_cle_secours(borne, nom, &demande.par, &a, t)?;
                let pour = format!("web:{}", demande.par);
                self.deposer_remise(
                    &pour,
                    borne,
                    Contenu::CleSecours(texte),
                    crate::disques::REMISE_S,
                    t,
                );
                self.auditer_web(&a, &action("cle-secours-ouverte", &[borne, &demande.par]))?;
                (
                    format!(
                        "Clé de secours de la borne {nom} déchiffrée : remise au seul demandeur ({}), téléchargement unique dans « Disques des bornes » (1 h).",
                        demande.par
                    ),
                    None,
                )
            }
            Operation::ConfigurerSauvegarde { plan } => {
                barbacane_passerelle::sauvegarde::regler(&self.stockage()?, plan.as_ref(), &a)?;
                (
                    match plan {
                        None => format!("Sauvegardes planifiées arrêtées ({mode})."),
                        Some(p) => format!(
                            "Sauvegardes planifiées : {} à {} ({mode}).",
                            p.frequence, p.heure
                        ),
                    },
                    None,
                )
            }
            Operation::AppliquerPreregle { profil } => {
                let p = Profil::analyser(profil).context("préréglage inconnu")?;
                let faits =
                    barbacane_passerelle::preregles::appliquer(&self.stockage()?, p, &a, &par, t)?;
                (
                    format!(
                        "Préréglage {} appliqué ({mode}) : {}.",
                        p.libelle(),
                        if faits.is_empty() {
                            "rien à changer".to_owned()
                        } else {
                            faits.join(" ; ")
                        }
                    ),
                    None,
                )
            }
            Operation::MettreAJourServeur { sha256, logiciel } => {
                barbacane_passerelle::maj_serveur::demander(&self.stockage()?, sha256, &a)?;
                (
                    format!(
                        "Mise à jour du serveur en {logiciel} lancée ({mode}). La Console va se couper quelques minutes : reconnectez-vous ensuite sur cette page."
                    ),
                    None,
                )
            }
            Operation::DesactiverDoubleValidation => {
                self.auditer_web(&a, "double-validation-desactivee")?;
                self.comptes.definir_seul(true, &a, t)?;
                (
                    "Double validation désactivée : chaque administrateur confirme désormais seul ses demandes.".to_owned(),
                    None,
                )
            }
            op @ (Operation::ActiverInstallation | Operation::OuvrirInstallation { .. }) => {
                use barbacane_passerelle::installation;
                match op {
                    Operation::OuvrirInstallation { macs, heures } => {
                        installation::ouvrir(&self.stockage()?, macs, *heures, &a, t)?;
                    }
                    _ => installation::activer(&self.stockage()?, true, &a, t)?,
                }
                (
                    format!(
                        "{} ({mode}). Le serveur l'applique : rechargez cette page dans une minute.",
                        crate::installation::applique(op, t)
                    ),
                    None,
                )
            }
            Operation::ConfigurerReseau { plage } => {
                barbacane_passerelle::reseau::regler(&self.stockage()?, *plage, &a, t)?;
                (
                    format!(
                        "{} ({mode}). Le serveur l'applique : rechargez cette page dans une minute.",
                        match plage {
                            None => "Les adresses des bornes sont rendues au SI".to_owned(),
                            Some(p) => format!(
                                "Ce serveur donnera les adresses {} à {}",
                                p.premiere,
                                p.derniere()
                            ),
                        }
                    ),
                    None,
                )
            }
            Operation::ChangerModule { module, present } => {
                let m = Module::analyser(module).context("module inconnu")?;
                modules::regler(&self.stockage()?, m, *present, &a, t)?;
                (
                    format!(
                        "Module « {} » {} ({mode}).",
                        m.libelle(),
                        if *present { "ajouté" } else { "retiré" }
                    ),
                    None,
                )
            }
            Operation::RevoquerSite { site, motif } => {
                let m = Motif::analyser(motif).context("motif")?;
                let uuids = self.admin(validateur)?.revoquer_site(site, m, t)?;
                (
                    format!(
                        "Site {site} : {} ; CRL republiée.",
                        crate::pages::nombre(uuids.len(), "borne révoquée", "bornes révoquées")
                    ),
                    None,
                )
            }
        })
    }

    /// Création, exécutée par `acteur` (le validateur, ou le seul administrateur à l'amorçage)
    /// à la demande de `demandeur`. Séparation des remises : le `.p12` va à `acteur`, le mot de
    /// passe provisoire au `demandeur` (deux administrateurs distincts : aucun ne peut se
    /// connecter seul au nouveau compte) ; à l'amorçage, les deux vont au seul administrateur. Clé née
    /// sur le support du titulaire : c'est le `demandeur` qui l'a fournie, le mot de passe va donc à `acteur`.
    fn creer(
        &self,
        base: &mut BaseComptes,
        identifiant: &str,
        role: Role,
        demande: Option<&DemandeCertificat>,
        (acteur, demandeur): (&str, &str),
        t: u64,
    ) -> Result<(String, Secrets)> {
        if self.ca_admin.is_none() {
            bail!(
                "la clé de la CA des administrateurs n'est pas sur ce serveur : création impossible dans la Console"
            );
        }
        let amorcage = acteur == demandeur;
        let provisoire = mot_de_passe_provisoire();
        let mdp_a_acteur = amorcage || demande.is_some();
        let mdp_a = if mdp_a_acteur { acteur } else { demandeur };
        base.ajouter(identifiant, role, &provisoire, mdp_a, t)?;
        base.compte_mut(identifiant).context("compte")?.cree_par = acteur.into();
        self.auditer_web(acteur, &action("compte-cree", &[identifiant, role.nom()]))?;
        let k = base.compte_mut(identifiant).context("compte")?;
        let certificat = self.lier_certificat(k, demande, (acteur, demandeur), amorcage, t)?;
        let mdp_provisoire = if mdp_a_acteur {
            Some(provisoire)
        } else {
            self.deposer_remise(
                demandeur,
                identifiant,
                Contenu::MotDePasse(provisoire),
                validations::DUREE_S,
                t,
            );
            None
        };
        let suite = if mdp_a_acteur {
            String::new()
        } else {
            format!(
                " Le mot de passe provisoire est remis au demandeur ({}) : il le récupère sur cette page (« Remises en attente »).",
                demandeur.trim_start_matches("web:")
            )
        };
        Ok((
            format!("Compte {identifiant} créé ({}).{suite}", role.libelle()),
            Secrets {
                identifiant: identifiant.into(),
                mdp_provisoire,
                certificat: Some(certificat),
            },
        ))
    }

    // ───────────────────────────── Routes ─────────────────────────────────────────────────

    /// POST des rubriques Comptes et Validations ; `None` si la route n'en est pas.
    pub(crate) fn post_comptes(
        &self,
        chemin: &str,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Option<Reponse>> {
        if !chemin.starts_with("/comptes/")
            && !chemin.starts_with("/validations/")
            && chemin != "/bornes/revoquer-site"
        {
            return Ok(None);
        }
        let champ = |k: &str| f.get(k).map(String::as_str).unwrap_or("").trim();
        let a = u.acteur();
        let id = champ("identifiant");
        if chemin == "/comptes/p12" {
            return self.telecharger_p12(champ("jeton"), u, t).map(Some);
        }
        if chemin == "/comptes/remise" {
            return self.remettre_mot_de_passe(champ("jeton"), u, t).map(Some);
        }
        let demande = |op: Operation| -> Result<String> {
            let (nom, cible) = (op.nom(), op.cible());
            validations::demander(&self.comptes, op, &u.compte, t, |d| {
                self.auditer_web(&a, &action("demande", &[nom, &cible, d]))
            })
            .map(|_| validations::message_demande(self.comptes.seul()).to_owned())
        };
        let numero = |id: &str| -> Result<u64> {
            Ok(self
                .comptes
                .lire()?
                .compte(id)
                .context("compte inconnu")?
                .numero)
        };
        // Facultatif : clé née sur le support du titulaire. Vérifiée dès la demande.
        let demande_certificat = || -> Result<Option<DemandeCertificat>> {
            let pem = champ("demande_certificat");
            if pem.is_empty() {
                return Ok(None);
            }
            Ok(Some(DemandeCertificat {
                empreinte: lire_demande(pem)?.empreinte,
                pem: pem.into(),
            }))
        };
        let mut secrets: Option<Secrets> = None;
        let r: Result<String> = match chemin {
            "/comptes/creer" => (|| {
                let role = Role::analyser(champ("role")).context("rôle inconnu")?;
                if !identifiant_valide(id) {
                    bail!("identifiant invalide ([a-z0-9._-], 1 à 32)");
                }
                let base = self.comptes.lire()?;
                if base.compte(id).is_some() {
                    bail!("identifiant déjà utilisé");
                }
                let demande_certificat = demande_certificat()?;
                // Amorçage : un seul administrateur utilisable, jamais de second auparavant → il
                // crée seul le second administrateur.
                if role == Role::Administrateur && base.amorcage_possible() {
                    let (m, s) = self.comptes.transaction(|b| {
                        if !b.amorcage_possible() {
                            bail!("état des comptes changé : recommencez");
                        }
                        self.auditer_web(
                            &a,
                            &action(
                                "creation-sans-double-validation",
                                &[id, "seul-administrateur"],
                            ),
                        )?;
                        self.creer(b, id, role, demande_certificat.as_ref(), (&a, &a), t)
                    })?;
                    secrets = Some(s);
                    return Ok(format!(
                        "{m} Seul administrateur : création sans second administrateur (inscrite au journal){}.",
                        if self.comptes.seul() {
                            ""
                        } else {
                            " ; les actions sensibles exigent désormais deux administrateurs"
                        }
                    ));
                }
                if self.ca_admin.is_none() {
                    bail!(
                        "la clé de la CA des administrateurs n'est pas sur ce serveur : création impossible dans la Console"
                    );
                }
                demande(Operation::CreerCompte {
                    identifiant: id.into(),
                    role,
                    demande_certificat,
                })
            })(),
            "/comptes/supprimer" => numero(id).and_then(|n| {
                self.comptes.lire()?.garder_un_administrateur(id)?;
                demande(Operation::SupprimerCompte {
                    identifiant: id.into(),
                    numero: n,
                })
            }),
            "/comptes/reactiver" => numero(id).and_then(|n| {
                demande(Operation::ReactiverCompte {
                    identifiant: id.into(),
                    numero: n,
                })
            }),
            "/comptes/emettre" => numero(id).and_then(|n| {
                if self.ca_admin.is_none() {
                    bail!("la clé de la CA des administrateurs n'est pas sur ce serveur");
                }
                demande(Operation::EmettreCertificat {
                    identifiant: id.into(),
                    numero: n,
                    demande_certificat: demande_certificat()?,
                })
            }),
            "/comptes/revoquer" => numero(id).and_then(|n| {
                self.comptes.lire()?.garder_un_administrateur(id)?;
                demande(Operation::RevoquerCertificat {
                    identifiant: id.into(),
                    numero: n,
                })
            }),
            "/comptes/role" => (|| {
                let role = Role::analyser(champ("role")).context("rôle inconnu")?;
                if role == Role::Administrateur {
                    let n = numero(id)?;
                    if self
                        .comptes
                        .lire()?
                        .compte(id)
                        .is_some_and(|k| k.role == role)
                    {
                        bail!("{id} est déjà administrateur");
                    }
                    return demande(Operation::EleverCompte {
                        identifiant: id.into(),
                        numero: n,
                    });
                }
                self.comptes.transaction(|b| {
                    b.garder_un_administrateur(id)?;
                    let k = b.compte_mut(id).context("compte inconnu")?;
                    k.role = role;
                    self.auditer_web(&a, &action("compte-role", &[id, role.nom()]))?;
                    Ok(format!(
                        "{id} : rôle {} (sa session est fermée).",
                        role.libelle()
                    ))
                })
            })(),
            // PIN de borne (v2.6.0) : retrait = sens sûr, sans double validation ; propagé aux
            // bornes au battement suivant (nouvelle version de la liste).
            "/comptes/retirer-pin" => self.comptes.transaction(|b| {
                if !b.retirer_pin_borne(id)? {
                    bail!("{id} n'a pas de PIN de borne");
                }
                self.auditer_web(&a, &action("pin-borne-retire", &[id]))?;
                Ok(format!(
                    "PIN de borne de {id} retiré : les bornes le refusent dès leur prochain battement."
                ))
            }),
            "/comptes/desactiver" => self.comptes.transaction(|b| {
                b.garder_un_administrateur(id)?;
                let k = b.compte_mut(id).context("compte inconnu")?;
                k.actif = false;
                self.auditer_web(&a, &action("compte-desactive", &[id]))?;
                Ok(format!("Compte {id} désactivé (sa session est fermée)."))
            }),
            "/comptes/reinitialiser" => (|| {
                let seul = self.confirme_seul(f, u, t)?;
                if id == u.compte {
                    bail!("utilisez « Changer mon mot de passe » pour votre propre compte");
                }
                let provisoire = mot_de_passe_provisoire();
                self.comptes.transaction(|b| {
                    if b.compte(id).context("compte inconnu")?.certificat_remis_a.as_deref()
                        == Some(a.as_str())
                        && !seul
                    {
                        bail!("séparation des remises : vous avez reçu le certificat de {id} ; un autre administrateur doit réinitialiser son mot de passe");
                    }
                    b.definir_mot_de_passe(id, &provisoire, true, t)?;
                    b.compte_mut(id).context("compte")?.mot_de_passe_remis_a = Some(a.clone());
                    self.auditer_web(&a, &action("mot-de-passe-reinitialise", &[id]))
                })?;
                self.verrous.succes(&[format!("compte:{id}")]);
                secrets = Some(Secrets {
                    identifiant: id.into(),
                    mdp_provisoire: Some(provisoire),
                    certificat: None,
                });
                Ok(format!(
                    "Mot de passe de {id} réinitialisé : changement imposé à sa prochaine connexion."
                ))
            })(),
            "/bornes/revoquer-site" => (|| {
                let site = champ("site");
                if !barbacane_passerelle::registre::site_valide(site) {
                    bail!("site invalide");
                }
                if champ("confirmation") != site {
                    bail!("le nom retapé ne correspond pas au site : rien n'a été demandé");
                }
                let motif = champ("motif");
                if Motif::analyser(motif).is_none_or(|m| m == Motif::Remplace) {
                    bail!("motif invalide");
                }
                let n = self
                    .stockage()?
                    .lire()?
                    .bornes
                    .iter()
                    .filter(|b| {
                        b.site == site
                            && b.statut == barbacane_passerelle::registre::StatutBorne::Active
                    })
                    .count();
                if n == 0 {
                    bail!("aucune borne active sur ce site");
                }
                demande(Operation::RevoquerSite {
                    site: site.into(),
                    motif: motif.into(),
                })
            })(),
            "/validations/valider" => (|| {
                let d = champ("demande");
                let seul = self.confirme_seul(f, u, t)?;
                let (m, s) = validations::valider(
                    &self.comptes,
                    d,
                    &u.compte,
                    seul,
                    t,
                    |raison, dem| {
                        let r = match raison {
                            RefusValidation::Inconnue => "inconnue",
                            RefusValidation::AutoValidation => "auto-validation",
                            RefusValidation::NonAdministrateur => "non-administrateur",
                        };
                        self.auditer_web(
                            &a,
                            &action(
                                "validation-refusee",
                                &[r, dem.map(|x| x.id.as_str()).unwrap_or("-")],
                            ),
                        )
                    },
                    |dem, base| {
                        self.auditer_web(
                            &a,
                            &action(
                                if dem.par == u.compte {
                                    "validation-seul"
                                } else {
                                    "validation"
                                },
                                &[dem.operation.nom(), &dem.operation.cible(), &dem.id],
                            ),
                        )?;
                        self.executer(dem, base, u, t)
                    },
                )?;
                secrets = s;
                Ok(m)
            })(),
            "/validations/annuler" => {
                validations::annuler(&self.comptes, champ("demande"), t, |d| {
                    self.auditer_web(&a, &action("annulation", &[d.operation.nom(), &d.id]))
                })
                .map(|_| "Demande annulée.".to_owned())
            }
            _ => return Ok(Some(refus(404, "Action introuvable."))),
        };
        // Page d'où vient la demande.
        let retour = champ("retour");
        let page = |m: (bool, &str)| match retour {
            "journal" => self.page_journal(u, t, Some(m), None),
            "annuaire" => self.page_annuaire(u, t, Some(m)),
            "checkmk" => self.page_checkmk(u, t, Some(m)),
            "serveur" => self.page_serveur(u, t, Some(m)),
            "reseau" => self.page_reseau(u, t, Some(m), ""),
            "installation" => self.page_installation(u, t, Some(m), ""),
            "reglages" => self.page_reglages(u, None, t, Some(m)),
            _ => self.page_comptes(u, t, Some(m), None),
        };
        Ok(Some(match r {
            Ok(m) if secrets.is_some() => {
                self.page_comptes(u, t, Some((true, &m)), secrets.as_ref())?
            }
            Ok(m) => page((true, &m))?,
            Err(e) => {
                // Tout refus est inscrit au journal (route et cible, jamais le motif détaillé).
                let route = chemin.trim_start_matches('/').replace('/', "-");
                let cible = if identifiant_valide(id) { id } else { "-" };
                self.auditer_web(&a, &action("refus", &[&route, cible]))?;
                page((false, &format!("Refusé : {e:#}")))?
            }
        }))
    }

    /// Retire une remise destinée à `u` (une seule fois) ; `genre` : nature attendue.
    pub(crate) fn retirer_remise_de(
        &self,
        jeton: &str,
        u: &Utilisateur,
        genre: fn(&Contenu) -> bool,
        t: u64,
    ) -> Option<RemiseP12> {
        let mut m = self.remises.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, x| x.expire_le > t);
        match m.get(jeton) {
            Some(x) if x.pour == u.acteur() && genre(&x.contenu) => m.remove(jeton),
            _ => None,
        }
    }

    fn retirer_remise(&self, jeton: &str, u: &Utilisateur, p12: bool, t: u64) -> Option<RemiseP12> {
        if p12 {
            self.retirer_remise_de(
                jeton,
                u,
                |c| matches!(c, Contenu::P12(_) | Contenu::Certificat(_)),
                t,
            )
        } else {
            self.retirer_remise_de(jeton, u, |c| matches!(c, Contenu::MotDePasse(_)), t)
        }
    }

    /// Remises de mot de passe en attente pour `u` : (jeton, identifiant).
    pub(crate) fn remises_pour(&self, u: &Utilisateur, t: u64) -> Vec<(String, String)> {
        let m = self.remises.lock().unwrap_or_else(|e| e.into_inner());
        m.iter()
            .filter(|(_, x)| {
                x.expire_le > t
                    && x.pour == u.acteur()
                    && matches!(x.contenu, Contenu::MotDePasse(_))
            })
            .map(|(j, x)| (j.clone(), x.identifiant.clone()))
            .collect()
    }

    fn remettre_mot_de_passe(&self, jeton: &str, u: &Utilisateur, t: u64) -> Result<Reponse> {
        let Some(RemiseP12 {
            identifiant,
            contenu: Contenu::MotDePasse(m),
            ..
        }) = self.retirer_remise(jeton, u, false, t)
        else {
            self.auditer_web(&u.acteur(), "remise-refusee")?;
            return Ok(refus(
                404,
                "Remise déjà faite, expirée (1 h) ou destinée à un autre administrateur : faites réinitialiser le mot de passe.",
            ));
        };
        self.auditer_web(&u.acteur(), &action("mot-de-passe-remis", &[&identifiant]))?;
        let s = Secrets {
            identifiant: identifiant.clone(),
            mdp_provisoire: Some(m),
            certificat: None,
        };
        self.page_comptes(
            u,
            t,
            Some((
                true,
                &format!("Mot de passe provisoire de {identifiant} (une seule fois)."),
            )),
            Some(&s),
        )
    }

    fn telecharger_p12(&self, jeton: &str, u: &Utilisateur, t: u64) -> Result<Reponse> {
        let r = self.retirer_remise(jeton, u, true, t);
        let (identifiant, octets, extension) = match r {
            Some(RemiseP12 {
                identifiant,
                contenu: Contenu::P12(o),
                ..
            }) => (identifiant, o, "p12"),
            Some(RemiseP12 {
                identifiant,
                contenu: Contenu::Certificat(pem),
                ..
            }) => (identifiant, pem.into_bytes(), "pem"),
            _ => {
                self.auditer_web(&u.acteur(), "p12-refuse")?;
                return Ok(refus(
                    404,
                    "Certificat déjà téléchargé, expiré (10 min) ou réservé à l'administrateur qui l'a obtenu : demandez un nouveau certificat.",
                ));
            }
        };
        self.auditer_web(
            &u.acteur(),
            &action(&format!("{extension}-telecharge"), &[&identifiant]),
        )?;
        let mut rep = Reponse::texte(200, "");
        rep.type_contenu = if extension == "p12" {
            "application/x-pkcs12"
        } else {
            "application/x-pem-file"
        };
        rep.corps = octets;
        rep.entetes.push((
            "Content-Disposition",
            format!("attachment; filename=\"barbacane-{identifiant}.{extension}\""),
        ));
        Ok(rep)
    }

    // ───────────────────────────── Administrateur seul (v2.10.0) ──────────────────────────

    /// Mot de passe redemandé pour une action ; mêmes verrous que la connexion.
    pub(crate) fn confirmer(&self, mdp: &str, u: &Utilisateur, t: u64) -> Result<()> {
        let cles = [format!("compte:{}", u.compte)];
        if self.verrous.verrouille(&cles, t) {
            self.auditer_web(&u.acteur(), "confirmation-verrouillee")?;
            bail!("trop d'échecs : réessayez plus tard");
        }
        if !self
            .comptes
            .lire()?
            .compte(&u.compte)
            .is_some_and(|k| k.verifier(mdp))
        {
            self.verrous.echec(&cles, t);
            self.auditer_web(&u.acteur(), "confirmation-refusee")?;
            bail!("mot de passe incorrect");
        }
        self.verrous.succes(&cles);
        Ok(())
    }

    /// Vrai si la double validation est désactivée ET le mot de passe redonné avec cette action.
    pub(crate) fn confirme_seul(
        &self,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<bool> {
        let mdp = f.get("mot_de_passe").map(String::as_str).unwrap_or("");
        if mdp.is_empty() || !self.comptes.seul() {
            return Ok(false);
        }
        self.confirmer(mdp, u, t)?;
        Ok(true)
    }

    // ───────────────────────────── Mot de passe ───────────────────────────────────────────

    pub(crate) fn page_mot_de_passe(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
    ) -> Reponse {
        let ctx: Contexte = u.contexte(t);
        page(
            if message.is_some_and(|(ok, _)| !ok) {
                400
            } else {
                200
            },
            pages_comptes::mot_de_passe(&ctx, u.doit_changer, message),
        )
    }

    pub(crate) fn page_pin_borne(
        &self,
        u: &Utilisateur,
        t: u64,
        message: Option<(bool, &str)>,
    ) -> Result<Reponse> {
        let ctx: Contexte = u.contexte(t);
        let base = self.comptes.lire()?;
        let k = base.compte(&u.compte).context("compte inconnu")?;
        Ok(page(
            if message.is_some_and(|(ok, _)| !ok) {
                400
            } else {
                200
            },
            pages_comptes::pin_borne(
                &ctx,
                k.pin_borne.as_ref().map(|p| p.defini_le),
                k.administre_les_bornes(),
                self.comptes.pins_a_refaire(&base)?.contains(&k.numero),
                message,
            ),
        ))
    }

    /// `POST /pin-borne` (mot de passe de la Console exigé) et `POST /pin-borne/retirer`.
    pub(crate) fn post_pin_borne(
        &self,
        chemin: &str,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Reponse> {
        let champ = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
        let a = u.acteur();
        if chemin == "/pin-borne/retirer" {
            let r = self.comptes.transaction(|b| {
                if !b.retirer_pin_borne(&u.compte)? {
                    bail!("aucun PIN de borne défini");
                }
                self.auditer_web(&a, &action("pin-borne-retire", &[&u.compte]))
            });
            return match r {
                Ok(()) => self.page_pin_borne(u, t, Some((true, "PIN de borne retiré."))),
                Err(e) => self.page_pin_borne(u, t, Some((false, &format!("Refusé : {e:#}")))),
            };
        }
        let cles = [format!("compte:{}", u.compte)];
        if self.verrous.verrouille(&cles, t) {
            self.auditer_web(&a, "pin-borne-verrouille")?;
            return self.page_pin_borne(
                u,
                t,
                Some((false, "Trop d'échecs : réessayez plus tard.")),
            );
        }
        let r: Result<()> = (|| {
            if champ("nouveau") != champ("confirmation") {
                bail!("la confirmation ne correspond pas");
            }
            let secrets =
                barbacane_passerelle::utilisateurs::Utilisateurs::ouvrir(&self.stockage()?)?;
            let poivre = secrets.poivre_pins_bornes()?;
            self.comptes
                .controler_poivre(&secrets.repere_poivre()?, |n| {
                    self.auditer_web(&a, &action("pins-bornes-a-refaire", &[&n.to_string()]))
                })?;
            let numero = self.comptes.transaction(|b| {
                let k = b.compte(&u.compte).context("compte inconnu")?;
                if !k.verifier(champ("actuel")) {
                    bail!("mot de passe actuel incorrect");
                }
                let numero = k.numero;
                b.definir_pin_borne(&u.compte, champ("nouveau"), &poivre, t)?;
                self.auditer_web(&a, "pin-borne-defini")?;
                Ok(numero)
            })?;
            self.comptes.pin_refait(numero)
        })();
        match r {
            Ok(()) => {
                self.verrous.succes(&cles);
                self.page_pin_borne(
                    u,
                    t,
                    Some((
                        true,
                        "PIN de borne enregistré : les bornes en ligne le reçoivent à leur prochain battement.",
                    )),
                )
            }
            Err(e) => {
                if format!("{e:#}").contains("actuel incorrect") {
                    self.verrous.echec(&cles, t);
                }
                self.auditer_web(&a, "pin-borne-refuse")?;
                self.page_pin_borne(u, t, Some((false, &format!("Refusé : {e:#}"))))
            }
        }
    }

    pub(crate) fn changer_mot_de_passe(
        &self,
        f: &BTreeMap<String, String>,
        u: &Utilisateur,
        t: u64,
    ) -> Result<Reponse> {
        let champ = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
        let cles = [format!("compte:{}", u.compte)];
        if self.verrous.verrouille(&cles, t) {
            self.auditer_web(&u.acteur(), "mot-de-passe-verrouille")?;
            return Ok(self.page_mot_de_passe(
                u,
                t,
                Some((false, "Trop d'échecs : réessayez plus tard.")),
            ));
        }
        let r: Result<()> = (|| {
            if champ("nouveau") != champ("confirmation") {
                bail!("la confirmation ne correspond pas");
            }
            self.comptes.transaction(|b| {
                let k = b.compte(&u.compte).context("compte inconnu")?;
                if !k.verifier(champ("actuel")) {
                    bail!("mot de passe actuel incorrect");
                }
                b.definir_mot_de_passe(&u.compte, champ("nouveau"), false, t)?;
                self.auditer_web(&u.acteur(), "mot-de-passe-change")
            })
        })();
        match r {
            Ok(()) => {
                self.verrous.succes(&cles);
                let mut rep = Reponse::redirection("/tableau");
                rep.statut = 303;
                Ok(rep)
            }
            Err(e) => {
                if format!("{e:#}").contains("actuel incorrect") {
                    self.verrous.echec(&cles, t);
                }
                self.auditer_web(&u.acteur(), "mot-de-passe-refuse")?;
                Ok(self.page_mot_de_passe(u, t, Some((false, &format!("Refusé : {e:#}")))))
            }
        }
    }
}
