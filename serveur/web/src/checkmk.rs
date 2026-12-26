//! Supervision du serveur par Checkmk (v2.15.0, `docs/suite/checkmk.md`).
//!
//! - Checkmk vient lire une page de la Console, au format de son agent (sections `check_mk` et
//!   `local`) : aucun agent installé, aucun port ni règle de pare-feu en plus, aucune commande reçue ;
//! - certificat client à part (CA « administrateurs »), né d'une demande faite sur Checkmk : sa clé
//!   n'en sort jamais. Il n'ouvre que [`ROUTE_LECTURE`], depuis une seule adresse IPv4 ;
//! - la page ne contient que des états, des nombres et des dates : aucun nom de personne, de borne ou de
//!   site, aucun message du journal ;
//! - rien n'est ouvert tant qu'un administrateur ne l'a pas demandé, et un second validé.
//!
//! Fichiers, dans `<registre>/checkmk/` (barbacane-svc, 0600) : `actif.json`, `sante.json` (relevé).

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use barbacane_passerelle::admin::Admin;
use barbacane_passerelle::ca::{CertificatEmis, EntreeCrl};
use barbacane_passerelle::outils::{date_utc, ecrire_atomique, maintenant};
use barbacane_passerelle::registre::{Alerte, StatutDemande, Stockage};
use barbacane_passerelle::reseau;
use barbacane_passerelle::sante::{self, RELEVE_MAX_S, Sante};
use barbacane_passerelle::sauvegarde::{self, EtatServeur, Reglage};
use barbacane_passerelle::syslog::{adresse_valide, certificats, lire_borne};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::admin_comptes::{CaAdmin, VALIDITE_CERTIFICAT_J, action, lire_demande};
use crate::comptes::{Comptes, empreinte_certificat};
use crate::http::{Reponse, Requete};
use crate::validations::DemandeCertificat;
use crate::{Web, annuaire, journal, pages};

/// Seule adresse ouverte au certificat de Checkmk.
pub const ROUTE_LECTURE: &str = "/checkmk/lecture";
/// Nom inscrit dans le certificat ; ce n'est pas un compte de la Console.
const NOM: &str = "checkmk";
/// Une lecture refusée est inscrite au journal une fois par heure au plus.
const REFUS_S: u64 = 3600;
const JOUR: u64 = 86400;
/// Motif de révocation RFC 5280 : remplacé.
const MOTIF_REMPLACE: u8 = 4;

/// Réglage demandé, puis validé.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigCheckmk {
    pub adresse: Ipv4Addr,
    pub demande: DemandeCertificat,
}

/// Réglage en service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actif {
    pub adresse: Ipv4Addr,
    /// SHA-256 du certificat (DER) : le seul reconnu.
    pub empreinte: String,
    pub serie: String,
    pub expire_le: u64,
    /// Certificat (PEM), public.
    pub certificat: String,
    pub regle_le: u64,
    pub par: String,
}

fn dossier(s: &Stockage) -> PathBuf {
    s.dossier().join("checkmk")
}

pub fn lire_actif(s: &Stockage) -> Result<Option<Actif>> {
    lire_borne(&dossier(s).join("actif.json"), 16 * 1024)?
        .map(|o| serde_json::from_slice(&o).context("réglage de Checkmk illisible"))
        .transpose()
}

/// Contrôle ce qui est saisi : adresse et demande de certificat.
pub fn preparer(adresse: &str, demande: &str) -> Result<ConfigCheckmk> {
    let adresse: Ipv4Addr = adresse
        .parse()
        .ok()
        .filter(|a| adresse_valide(*a))
        .context("adresse IPv4 du serveur Checkmk attendue (exemple : 10.0.0.5)")?;
    Ok(ConfigCheckmk {
        adresse,
        demande: DemandeCertificat {
            empreinte: lire_demande(demande)?.empreinte,
            pem: demande.into(),
        },
    })
}

fn auditer(s: &Stockage, acteur: &str, a: String) -> Result<()> {
    s.auditer(acteur, Evenement::Administration { action: a })
}

/// Émet le certificat et ouvre la lecture ; le certificat précédent n'est plus reconnu.
pub(crate) fn activer(
    s: &Stockage,
    ca: Option<&CaAdmin>,
    c: &ConfigCheckmk,
    (acteur, par): (&str, &str),
    t: u64,
) -> Result<Actif> {
    let ca = ca.context(
        "la clé de la CA des administrateurs n'est pas sur ce serveur : certificat de Checkmk impossible à émettre",
    )?;
    let cle = rcgen::SubjectPublicKeyInfo::from_der(&lire_demande(&c.demande.pem)?.spki)?;
    let CertificatEmis {
        pem,
        serie,
        expire_le,
        ..
    } = ca
        .ca
        .emettre_administrateur(&cle, NOM, VALIDITE_CERTIFICAT_J, t)?;
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).context("certificat émis")?;
    let avant = lire_actif(s).ok().flatten();
    let a = Actif {
        adresse: c.adresse,
        empreinte: empreinte_certificat(&der),
        serie,
        expire_le,
        certificat: pem,
        regle_le: t,
        par: par.into(),
    };
    auditer(
        s,
        acteur,
        action("checkmk-regle", &[&a.adresse.to_string(), &a.serie]),
    )?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dossier(s))?;
    ecrire_atomique(&dossier(s).join("actif.json"), &serde_json::to_vec(&a)?)?;
    if let Some(x) = avant {
        revoquer(s, ca, &x.serie, t)?;
    }
    Ok(a)
}

/// Ferme la lecture tout de suite, puis révoque le certificat.
pub(crate) fn arreter(s: &Stockage, ca: Option<&CaAdmin>, acteur: &str, t: u64) -> Result<()> {
    // Réglage illisible : fermé quand même, sans série à révoquer.
    let avant = lire_actif(s).unwrap_or(None);
    auditer(s, acteur, "checkmk-arrete".into())?;
    for f in ["actif.json", "sante.json"] {
        match std::fs::remove_file(dossier(s).join(f)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    match (avant, ca) {
        (Some(x), Some(ca)) => revoquer(s, ca, &x.serie, t),
        _ => Ok(()),
    }
}

fn revoquer(s: &Stockage, ca: &CaAdmin, serie: &str, t: u64) -> Result<()> {
    let e = EntreeCrl {
        serie: serie.into(),
        le: t,
        motif: MOTIF_REMPLACE,
    };
    let n = ca.ca.publier_crl(&ca.crl, &[e], 0, t, 0o600)?;
    auditer(
        s,
        "web",
        action("crl-administrateurs-publiee", &[&n.to_string()]),
    )
}

// ───────────────────────────── Ce que Checkmk lit ─────────────────────────────────────────────

/// États de Checkmk.
pub const OK: u8 = 0;
pub const ATTENTION: u8 = 1;
pub const CRITIQUE: u8 = 2;
pub const INCONNU: u8 = 3;

/// Services tirés du relevé du système, fait seulement quand la lecture est ouverte.
pub const RELEVES: [&str; 2] = ["Barbacane Services", "Barbacane Disques"];

/// Un service de Checkmk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub etat: u8,
    pub nom: &'static str,
    /// Mesures (`nom=valeur`), pour les courbes ; les seuils sont décidés ici.
    pub mesures: Vec<String>,
    pub texte: String,
}

type Constat = Result<(u8, Vec<String>, String)>;

fn service(nom: &'static str, c: Constat) -> Service {
    let (etat, mesures, texte) = c.unwrap_or_else(|e| {
        // Le détail peut nommer un fichier : il reste sur le serveur.
        eprintln!("web : checkmk : {nom} : {e:#}");
        (
            INCONNU,
            Vec::new(),
            "lecture impossible sur le serveur".into(),
        )
    });
    Service {
        etat,
        nom,
        mesures,
        texte,
    }
}

/// Certificats et CRL dont l'échéance arrêterait le serveur.
pub struct Echeances {
    pub certificats: Vec<(&'static str, PathBuf)>,
    pub crls: Vec<(&'static str, PathBuf)>,
}

impl Echeances {
    fn nouvelles(
        p: &barbacane_passerelle::Config,
        ca_administrateurs: PathBuf,
        crl_administrateurs: PathBuf,
    ) -> Echeances {
        Echeances {
            certificats: vec![
                ("du serveur", p.chaine_serveur.clone()),
                ("de l'autorité des bornes", p.ca_bornes.clone()),
                ("de l'autorité des administrateurs", ca_administrateurs),
            ],
            crls: vec![
                ("bornes", p.crl_bornes.clone()),
                ("administrateurs", crl_administrateurs),
            ],
        }
    }
}

fn pluriel(n: usize, un: &str, plusieurs: &str) -> String {
    pages::nombre(n, un, plusieurs)
}

fn systeme(x: Option<&Sante>, t: u64) -> Constat {
    let Some(x) = x.filter(|x| x.le + RELEVE_MAX_S >= t) else {
        return Ok((
            CRITIQUE,
            Vec::new(),
            match x {
                None => "aucun relevé du système : attendre deux minutes après l'activation".into(),
                Some(x) => format!("aucun relevé du système depuis le {}", date_utc(x.le)),
            },
        ));
    };
    let mut v = Vec::new();
    if !x.arretes.is_empty() {
        v.push(format!("à l'arrêt : {}", x.arretes.join(", ")));
    }
    if x.echecs > 0 {
        v.push(pluriel(
            x.echecs as usize,
            "unité du système en échec",
            "unités du système en échec",
        ));
    }
    let etat = match (x.arretes.is_empty(), x.echecs) {
        (false, _) => CRITIQUE,
        (true, 1..) => ATTENTION,
        _ => OK,
    };
    if v.is_empty() {
        v.push("tous les services tournent".into());
    }
    Ok((etat, vec![format!("echecs={}", x.echecs)], v.join(", ")))
}

fn disques(x: Option<&Sante>, t: u64) -> Constat {
    let x = x
        .filter(|x| x.le + RELEVE_MAX_S >= t && !x.volumes.is_empty())
        .context("aucun relevé récent")?;
    let pire = x
        .volumes
        .iter()
        .max_by_key(|v| v.occupe())
        .context("aucun volume")?;
    let n = pire.occupe();
    Ok((
        match n {
            90.. => CRITIQUE,
            80.. => ATTENTION,
            _ => OK,
        },
        vec![format!("occupe={n}")],
        format!(
            "volume le plus rempli : {} à {n} %, {} Mio libres",
            pire.point,
            pire.libres >> 20
        ),
    ))
}

/// État transmis par root chaque heure ; `None` s'il est trop ancien pour décider.
fn recent(e: Option<&EtatServeur>, t: u64) -> Option<&EtatServeur> {
    e.filter(|e| e.le + crate::serveur::ETAT_MAX_S >= t)
}

const ETAT_ABSENT: &str = "le serveur ne transmet plus son état à la Console";

fn sauvegardes(s: &Stockage, e: Option<&EtatServeur>, t: u64) -> Constat {
    let reglage = sauvegarde::lire(s)?;
    let derniere = e.and_then(EtatServeur::derniere_reussie);
    let mesures = derniere
        .map(|r| format!("age_s={}", t.saturating_sub(r.le)))
        .into_iter()
        .collect();
    let quand = derniere.map_or("aucune réussie".into(), |r| {
        format!("dernière réussie le {}", date_utc(r.le))
    });
    Ok(match (&reglage, recent(e, t)) {
        (Reglage::Absent | Reglage::Arrete, _) => (
            ATTENTION,
            mesures,
            format!("aucune sauvegarde planifiée, {quand}"),
        ),
        (_, None) => (CRITIQUE, mesures, format!("{ETAT_ABSENT}, {quand}")),
        (_, e) if !sauvegarde::alertes(&reglage, e, t).is_empty() => (
            CRITIQUE,
            mesures,
            format!("en échec ou en retard, {quand}, détail dans la Console, page Serveur"),
        ),
        _ => (OK, mesures, quand),
    })
}

fn integrite(e: Option<&EtatServeur>, t: u64) -> Constat {
    let Some(e) = recent(e, t) else {
        return Ok((CRITIQUE, Vec::new(), ETAT_ABSENT.into()));
    };
    let Some(i) = &e.integrite else {
        return Ok((ATTENTION, Vec::new(), "aucun contrôle encore fait".into()));
    };
    let mesures = vec![format!("ecarts={}", i.ecarts)];
    let quand = format!("contrôle du {}", date_utc(i.le));
    Ok(if i.ecarts > 0 {
        (
            CRITIQUE,
            mesures,
            format!(
                "fichiers du système modifiés : {}, {quand}",
                pluriel(i.ecarts as usize, "écart", "écarts")
            ),
        )
    } else if sauvegarde::alerte_integrite(Some(i), t).is_some() {
        (
            CRITIQUE,
            mesures,
            format!("contrôle arrêté, dernier {quand}"),
        )
    } else {
        (OK, mesures, format!("fichiers du système intacts, {quand}"))
    })
}

fn mise_a_jour(e: Option<&EtatServeur>, x: Option<&Sante>, t: u64) -> Constat {
    let version = concat!("version ", env!("CARGO_PKG_VERSION"));
    let r = recent(e, t).and_then(|e| e.maj.resultat.as_ref());
    Ok(if r.is_some_and(|r| !r.reussie) {
        (
            ATTENTION,
            Vec::new(),
            format!("{version}, dernière mise à jour non appliquée, détail dans la Console"),
        )
    } else if x.is_some_and(|x| x.redemarrer) {
        (
            ATTENTION,
            Vec::new(),
            format!("{version}, redémarrage attendu"),
        )
    } else {
        (OK, Vec::new(), version.into())
    })
}

fn fin_certificat(f: &Path) -> Result<u64> {
    let pem = lire_borne(f, 64 * 1024)?.with_context(|| format!("{} absent", f.display()))?;
    certificats(&pem)?
        .iter()
        .map(|der| {
            let (_, x) = x509_parser::parse_x509_certificate(der)
                .map_err(|e| anyhow::anyhow!("{} : {e}", f.display()))?;
            Ok(x.validity().not_after.timestamp().max(0) as u64)
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .min()
        .context("aucun certificat")
}

fn fin_crl(f: &Path) -> Result<u64> {
    let mut fin = u64::MAX;
    for c in CertificateRevocationListDer::pem_file_iter(f)
        .with_context(|| format!("{}", f.display()))?
    {
        let suivante = crate::crl_emetteur_fin(&c?)?.1.context("CRL sans fin")?;
        fin = fin.min(suivante.timestamp().max(0) as u64);
    }
    if fin == u64::MAX {
        bail!("{} : aucune CRL", f.display());
    }
    Ok(fin)
}

fn echeances(a: Option<&Actif>, x: &Echeances, t: u64) -> Constat {
    let (mut etat, mut v) = (OK, Vec::new());
    let mut proche = u64::MAX;
    let mut noter = |quoi: String, fin: u64, attention: u64, critique: u64| {
        let reste = fin.saturating_sub(t);
        if reste < attention {
            etat = etat.max(if reste < critique {
                CRITIQUE
            } else {
                ATTENTION
            });
            v.push(if reste == 0 {
                format!("{quoi} : expiré depuis le {}", date_utc(fin))
            } else {
                format!("{quoi} : jusqu'au {}", date_utc(fin))
            });
        }
        reste / JOUR
    };
    for (nom, f) in &x.certificats {
        proche = proche.min(noter(
            format!("certificat {nom}"),
            fin_certificat(f)?,
            30 * JOUR,
            7 * JOUR,
        ));
    }
    if let Some(a) = a {
        proche = proche.min(noter(
            "certificat de Checkmk".into(),
            a.expire_le,
            30 * JOUR,
            7 * JOUR,
        ));
    }
    // Listes de révocation : 7 jours, refaites par le serveur bien avant ; en retard, tout est refusé.
    for (nom, f) in &x.crls {
        noter(
            format!("liste de révocation ({nom})"),
            fin_crl(f)?,
            2 * JOUR,
            JOUR,
        );
    }
    let texte = if v.is_empty() {
        format!("premier certificat à renouveler dans {proche} jours")
    } else {
        v.join(", ")
    };
    Ok((etat, vec![format!("jours={proche}")], texte))
}

fn bornes(s: &Stockage, t: u64) -> Constat {
    let lignes = s.lire()?.supervision(t);
    let actives = lignes.iter().filter(|l| l.active).count();
    let n = |a: Alerte| lignes.iter().filter(|l| l.alertes.contains(&a)).count();
    let comptes = [
        (n(Alerte::Silence), "muettes", "muette", "muettes"),
        (
            n(Alerte::HorsService),
            "hors_service",
            "hors service",
            "hors service",
        ),
        (
            n(Alerte::Horloge),
            "horloge",
            "à l'heure fausse",
            "à l'heure fausse",
        ),
        (
            n(Alerte::Expiration),
            "certificats",
            "au certificat à renouveler",
            "aux certificats à renouveler",
        ),
    ];
    let mut mesures = vec![format!("actives={actives}")];
    let mut v = vec![pluriel(actives, "borne active", "bornes actives")];
    let mut etat = OK;
    for (n, mesure, un, plusieurs) in comptes {
        mesures.push(format!("{mesure}={n}"));
        if n > 0 {
            etat = ATTENTION;
            v.push(pluriel(n, un, plusieurs));
        }
    }
    Ok((etat, mesures, v.join(", ")))
}

fn antivirus(s: &Stockage, t: u64) -> Constat {
    let lignes = s.lire()?.supervision(t);
    let actives: Vec<_> = lignes.iter().filter(|l| l.active).collect();
    let retard = actives
        .iter()
        .filter(|l| l.alertes.contains(&Alerte::Signatures))
        .count();
    let Some(age) = actives.iter().filter_map(|l| l.signatures_jours).max() else {
        return Ok((
            OK,
            Vec::new(),
            "aucune borne n'a encore donné l'âge de sa base".into(),
        ));
    };
    Ok((
        if retard > 0 { ATTENTION } else { OK },
        vec![format!("age_jours={age}"), format!("en_retard={retard}")],
        format!(
            "base la plus ancienne : {}, {}",
            pluriel(age as usize, "jour", "jours"),
            pluriel(retard, "borne en retard", "bornes en retard")
        ),
    ))
}

fn enrolements(s: &Stockage, t: u64) -> Constat {
    let n = s
        .lire()?
        .demandes
        .iter()
        .filter(|d| d.statut == StatutDemande::EnAttente && d.expire_le > t)
        .count();
    let r = reseau::lire(s)?;
    let e = reseau::lire_etat(s)?.unwrap_or_default();
    let inconnus = if r.gere {
        reseau::inconnues(&r, &e).len()
    } else {
        0
    };
    let mut v = Vec::new();
    if n > 0 {
        v.push(format!(
            "nouvel équipement : {} dans la Console, page Enrôlement",
            pluriel(
                n,
                "borne attend une décision",
                "bornes attendent une décision"
            )
        ));
    }
    if inconnus > 0 {
        v.push(format!(
            "nouvel équipement : {} sur le réseau des bornes, page Serveur",
            pluriel(inconnus, "machine inconnue", "machines inconnues")
        ));
    }
    // Refus, autre serveur DHCP, suivi arrêté : le détail (adresses) reste dans la Console.
    if reseau::alertes(s, t).len() > usize::from(inconnus > 0) {
        v.push("adresses des bornes : à vérifier dans la Console, page Serveur".into());
    }
    Ok((
        if v.is_empty() { OK } else { ATTENTION },
        vec![format!("demandes={n}"), format!("inconnus={inconnus}")],
        if v.is_empty() {
            "aucune demande".into()
        } else {
            v.join(", ")
        },
    ))
}

fn liaison_annuaire(s: &Stockage, t: u64) -> Constat {
    if annuaire::config_active(s)?.is_none() {
        return Ok((OK, Vec::new(), "non relié".into()));
    }
    Ok(match annuaire::alertes(s, t).len() {
        0 => (OK, Vec::new(), "synchronisé".into()),
        _ => (
            ATTENTION,
            Vec::new(),
            "à vérifier dans la Console, page Annuaire".into(),
        ),
    })
}

fn export_syslog(s: &Stockage, t: u64) -> Constat {
    let actif = barbacane_passerelle::syslog::lire_actif(s)?;
    if actif.as_ref().is_none_or(|a| a.config.is_none()) {
        return Ok((OK, Vec::new(), "non réglé".into()));
    }
    let etat = barbacane_passerelle::syslog::lire_etat(s)?;
    let n = etat.as_ref().map_or(0, |e| e.en_attente);
    Ok((
        if journal::alertes(actif.as_ref(), etat.as_ref(), t).is_empty() {
            OK
        } else {
            ATTENTION
        },
        vec![format!("en_attente={n}")],
        if journal::alertes(actif.as_ref(), etat.as_ref(), t).is_empty() {
            "journal remis au collecteur".into()
        } else {
            "à vérifier dans la Console, page Journal".into()
        },
    ))
}

/// Services présentés à Checkmk, toujours les mêmes : un service qui disparaît serait une alerte.
pub fn services(s: &Stockage, a: Option<&Actif>, x: &Echeances, t: u64) -> Vec<Service> {
    let sante = sante::lire(s).unwrap_or_else(|e| {
        eprintln!("web : checkmk : {e:#}");
        None
    });
    let sante = sante.as_ref();
    let etat = sauvegarde::lire_etat(s).unwrap_or_else(|e| {
        eprintln!("web : checkmk : {e:#}");
        None
    });
    let etat = etat.as_ref();
    vec![
        service(RELEVES[0], systeme(sante, t)),
        service(RELEVES[1], disques(sante, t)),
        service("Barbacane Sauvegardes", sauvegardes(s, etat, t)),
        service("Barbacane Intégrité", integrite(etat, t)),
        service("Barbacane Version", mise_a_jour(etat, sante, t)),
        service("Barbacane Certificats", echeances(a, x, t)),
        service("Barbacane Bornes", bornes(s, t)),
        service("Barbacane Antivirus", antivirus(s, t)),
        service("Barbacane Enrôlements", enrolements(s, t)),
        service("Barbacane Annuaire", liaison_annuaire(s, t)),
        service("Barbacane Syslog", export_syslog(s, t)),
    ]
}

/// Sortie au format de l'agent Checkmk. Une ligne par service, sans rien qui puisse en ajouter une.
pub fn rendre(v: &[Service]) -> String {
    let mut o = concat!(
        "<<<check_mk>>>\nVersion: Barbacane-",
        env!("CARGO_PKG_VERSION"),
        "\nAgentOS: linux\n<<<local:sep(0)>>>\n"
    )
    .to_owned();
    for s in v {
        let mesures = if s.mesures.is_empty() {
            "-".into()
        } else {
            s.mesures.join("|")
        };
        let texte: String = s
            .texte
            .chars()
            // « \n » écrit en toutes lettres vaudrait un retour à la ligne pour Checkmk.
            .map(|c| if c.is_control() || c == '\\' { ' ' } else { c })
            .collect();
        o.push_str(&format!("{} \"{}\" {mesures} {texte}\n", s.etat, s.nom));
    }
    o
}

// ───────────────────────────── Console ────────────────────────────────────────────────────────

/// Dernière lecture et dernier refus inscrit (depuis le démarrage de la Console).
#[derive(Default)]
pub(crate) struct Lectures {
    pub derniere: AtomicU64,
    refus: AtomicU64,
}

impl Web {
    pub(crate) fn echeances(&self) -> Echeances {
        let geree = self.ca_admin.as_ref().map(|c| c.crl.clone());
        Echeances::nouvelles(
            &self.passerelle,
            self.config.ca_administrateurs.clone(),
            geree
                .filter(|c| c.exists())
                .unwrap_or_else(|| self.config.crl_administrateurs.clone()),
        )
    }

    /// Requête présentée avec le certificat de Checkmk : la lecture, ou un refus, et rien d'autre.
    /// `None` : un autre certificat, traité comme celui d'un administrateur.
    pub(crate) fn lecture_checkmk(
        &self,
        r: &Requete,
        empreinte: &str,
        pair: Option<IpAddr>,
        t: u64,
    ) -> Option<Reponse> {
        let s = self.stockage().ok()?;
        let a = lire_actif(&s)
            .ok()
            .flatten()
            .filter(|a| a.empreinte == empreinte)?;
        let pair = pair.map(|p| p.to_canonical());
        if pair != Some(IpAddr::V4(a.adresse)) || r.methode != "GET" || r.chemin != ROUTE_LECTURE {
            let avant = self.lectures.refus.load(Ordering::Relaxed);
            if avant + REFUS_S <= t {
                self.lectures.refus.store(t, Ordering::Relaxed);
                let pair = pair.map_or("inconnue".into(), |p| p.to_string());
                if let Err(e) = auditer(&s, "web", action("checkmk-refuse", &[&pair])) {
                    eprintln!("web : checkmk : {e:#}");
                }
            }
            return Some(Reponse::texte(403, "Refusé.\n"));
        }
        self.lectures.derniere.store(t, Ordering::Relaxed);
        let v = services(&s, Some(&a), &self.echeances(), t);
        Some(Reponse::texte(200, &rendre(&v)))
    }
}

// ───────────────────────────── Commande (console du serveur) ─────────────────────────────────

/// `barbacane-web checkmk REGISTRE.conf ACTION`, sous barbacane-svc. Dès qu'un compte de la Console
/// existe, le réglage passe par elle et sa double validation.
pub fn commande(registre: &Path, args: &[&str], entree: &str) -> Result<Value> {
    let config = barbacane_passerelle::Config::lire(registre)?;
    let admin = Admin::ouvrir(config.clone())?;
    let (s, acteur, t) = (&admin.stockage, admin.acteur(), maintenant());
    let comptes = Comptes::ouvrir(s.dossier())?;
    let web = registre
        .parent()
        .context("chemin de la configuration")?
        .join("web");
    let ca = web.join("ca-administrateurs.pem");
    let hors_console = || {
        if comptes.existe() {
            bail!(
                "la Console est ouverte : régler Checkmk dans la Console, page Serveur, Supervision par Checkmk"
            );
        }
        Ok(())
    };
    let ouvrir_ca = || -> Result<Option<CaAdmin>> {
        config
            .cles
            .as_deref()
            .map(barbacane_cles::Client::new)
            .map_or(Ok(None), |c| {
                crate::ca_admin_du_service(c, &ca, s.dossier())
            })
    };
    let resume = |a: &Actif| {
        json!({"adresse": a.adresse, "certificat_expire_le": date_utc(a.expire_le),
            "regle_le": date_utc(a.regle_le), "par": a.par, "certificat": a.certificat})
    };
    match args {
        ["etat"] => Ok(match lire_actif(s)? {
            None => json!({"actif": false}),
            Some(a) => {
                let mut v = resume(&a);
                v["actif"] = json!(true);
                v
            }
        }),
        ["essayer"] => {
            let crl = comptes.dossier().join("crl-administrateurs.pem");
            let x = Echeances::nouvelles(
                &config,
                ca.clone(),
                if crl.exists() {
                    crl
                } else {
                    web.join("crl-administrateurs.pem")
                },
            );
            let v = services(s, lire_actif(s)?.as_ref(), &x, t);
            Ok(json!({
                "services": v.iter().map(|x| json!({"nom": x.nom, "etat": mot(x.etat), "detail": x.texte}))
                    .collect::<Vec<_>>(),
                "sortie": rendre(&v)}))
        }
        ["configurer", adresse] => {
            hors_console()?;
            let a = activer(
                s,
                ouvrir_ca()?.as_ref(),
                &preparer(adresse, entree.trim())?,
                (acteur, acteur),
                t,
            )?;
            Ok(resume(&a))
        }
        ["controler", adresse] => {
            hors_console()?;
            let c = preparer(adresse, entree.trim())?;
            Ok(json!({"adresse": c.adresse, "empreinte_demande": c.demande.empreinte}))
        }
        ["arreter"] => {
            hors_console()?;
            arreter(s, ouvrir_ca()?.as_ref(), acteur, t)?;
            Ok(json!("lecture par Checkmk fermée, certificat révoqué"))
        }
        _ => bail!("action : etat, essayer, controler ADRESSE, configurer ADRESSE, arreter"),
    }
}

/// Mot de Checkmk pour un état.
pub fn mot(etat: u8) -> &'static str {
    match etat {
        OK => "OK",
        ATTENTION => "WARN",
        CRITIQUE => "CRIT",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use barbacane_passerelle::sante::Volume;
    use barbacane_passerelle::sauvegarde::Integrite;

    const T: u64 = 1_800_000_000;

    #[test]
    fn sortie_sans_ligne_injectee() {
        let v = [Service {
            etat: OK,
            nom: "Barbacane Essai",
            mesures: vec!["a=1".into(), "b=2".into()],
            texte: "x\n<<<autre>>>\r\n2 \"Faux\" - y\\nz".into(),
        }];
        let o = rendre(&v);
        assert_eq!(o.lines().count(), 5);
        assert!(o.ends_with("0 \"Barbacane Essai\" a=1|b=2 x <<<autre>>>  2 \"Faux\" - y nz\n"));
    }

    #[test]
    fn adresses_refusees() {
        for a in [
            "",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "a.b",
            "10.0.0.0/8",
        ] {
            assert!(
                preparer(a, "").unwrap_err().to_string().contains("IPv4"),
                "{a}"
            );
        }
        assert!(
            preparer("10.0.0.5", "x")
                .unwrap_err()
                .to_string()
                .contains("CERTIFICATE REQUEST")
        );
    }

    #[test]
    fn releve_du_systeme() {
        let mut x = Sante {
            le: T,
            volumes: vec![Volume {
                point: "/var".into(),
                octets: 100 << 20,
                libres: 30 << 20,
            }],
            ..Default::default()
        };
        assert_eq!(systeme(Some(&x), T).unwrap().0, OK);
        assert_eq!(disques(Some(&x), T).unwrap().0, OK);
        x.volumes[0].libres = 15 << 20;
        assert_eq!(disques(Some(&x), T).unwrap().0, ATTENTION);
        x.volumes[0].libres = 10 << 20;
        assert_eq!(disques(Some(&x), T).unwrap().0, CRITIQUE);
        x.echecs = 1;
        assert_eq!(systeme(Some(&x), T).unwrap().0, ATTENTION);
        x.arretes = vec!["pare-feu".into()];
        assert_eq!(systeme(Some(&x), T).unwrap().0, CRITIQUE);
        // Relevé trop ancien ou absent : jamais « OK ».
        assert_eq!(systeme(Some(&x), T + RELEVE_MAX_S + 1).unwrap().0, CRITIQUE);
        assert_eq!(systeme(None, T).unwrap().0, CRITIQUE);
        assert!(disques(None, T).is_err());
    }

    #[test]
    fn etat_transmis_par_root() {
        let mut e = EtatServeur {
            le: T,
            ..Default::default()
        };
        assert_eq!(integrite(Some(&e), T).unwrap().0, ATTENTION);
        e.integrite = Some(Integrite {
            le: T,
            reference: 1,
            ecarts: 0,
        });
        assert_eq!(integrite(Some(&e), T).unwrap().0, OK);
        assert_eq!(
            integrite(Some(&e), T + 4 * 3600).unwrap().0,
            CRITIQUE,
            "état périmé"
        );
        e.integrite = Some(Integrite {
            le: T,
            reference: 1,
            ecarts: 2,
        });
        assert_eq!(integrite(Some(&e), T).unwrap().0, CRITIQUE);
    }
}
