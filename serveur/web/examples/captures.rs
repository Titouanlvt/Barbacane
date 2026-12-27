//! Rend les pages de l'interface avec des données d'EXEMPLE dans un dossier, en thème Jour et
//! Nuit, pour les captures de la documentation (`tests/web/captures.sh`).
//!
//! ```text
//! cargo run -p barbacane-web --example captures -- DOSSIER
//! ```
//! Les pages sont celles du serveur (mêmes fonctions de rendu) ; seuls les chemins
//! `/statique/…` deviennent relatifs pour une ouverture en `file://`.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use barbacane_audit::conservation::{Profil, Reglage as ReglageJournal};
use barbacane_audit::{Bilan, Enregistrement, Evenement, PointExporte, empreinte_initiale};
use barbacane_passerelle::installation::{EtatInstallation, Fenetre, Installation, Telechargement};
use barbacane_passerelle::maj::{EtatMaj, EtatMajBorne, Paquet, SuiviBorne};
use barbacane_passerelle::passages::{Resume, Stocke};
use barbacane_passerelle::preregles;
use barbacane_passerelle::quarantaine::{self, Action, Element, Statut};
use barbacane_passerelle::registre::{
    Alerte, Borne, Demande, LigneSupervision, Registre, StatutBorne, StatutDemande,
};
use barbacane_passerelle::reseau::{
    Bail, Borne as Equipement, EtatReseau, Inconnue, Plage, Reseau,
};
use barbacane_passerelle::sauvegarde::{EtatServeur, Plan, Reglage};
use barbacane_passerelle::secours::FicheSecours;
use barbacane_passerelle::syslog::{Actif, ConfigSyslog, Etat as EtatSyslog, Mode};
use barbacane_passerelle::utilisateurs::{
    BaseUtilisateurs, BilanImport, CleUsb, EchecsBorne, Import, Origine, ReglageSite, Utilisateur,
};
use barbacane_protocole::EtatBorne;
use barbacane_protocole::passage::{FichierPassage, RapportPassage, Verdict};
use barbacane_protocole::secours::{CleSecoursChiffree, DepotSecours};
use barbacane_protocole::utilisateurs::{EntreeNonEnrolees, ModeUtilisateurs};
use barbacane_web::annuaire::{self, ConfigAnnuaire, Genre};
use barbacane_web::checkmk::{self, ConfigCheckmk, Service};
use barbacane_web::comptes::{BaseComptes, Role};
use barbacane_web::disques::{self, LigneDisque};
use barbacane_web::installation as page_installation;
use barbacane_web::iso_bornes;
use barbacane_web::journal;
use barbacane_web::pages::{self, Contexte, JetonAffiche};
use barbacane_web::pages_annuaire;
use barbacane_web::pages_checkmk;
use barbacane_web::pages_comptes::{self, Remise, VueComptes};
use barbacane_web::pages_passages;
use barbacane_web::pages_utilisateurs::{self as pu, LigneSite, VueUtilisateurs};
use barbacane_web::quarantaine as page_quarantaine;
use barbacane_web::reseau as page_reseau;
use barbacane_web::serveur;
use barbacane_web::validations::{self, DemandeCertificat, Operation};

const T: u64 = 1_795_600_000;

fn ligne(
    nom: &str,
    site: &str,
    etat: Option<EtatBorne>,
    vue: u64,
    ecart: i64,
    alertes: Vec<Alerte>,
) -> LigneSupervision {
    LigneSupervision {
        uuid: format!(
            "{:08x}-7c1e-4f0a-9b2d-5e8f0a1b2c3d",
            nom.len() as u32 * 7919 + vue as u32
        ),
        nom: nom.into(),
        site: site.into(),
        active: true,
        version_logiciel: Some("2.14.0".into()),
        etat,
        derniere_vue: Some(T - vue),
        ecart_horloge_s: Some(ecart),
        signatures_jours: Some(1),
        expire_le: T + 71 * 86400,
        alertes,
    }
}

fn page_annuaire(ctx: &pages::Contexte) -> String {
    let ac = "b1".repeat(32);
    let config = ConfigAnnuaire {
        genre: Genre::ActiveDirectory,
        nom: "dc1.exemple.invalid".into(),
        adresse: "10.0.0.5".parse().unwrap(),
        port: 636,
        ac: ac.clone(),
        compte: "CN=svc-barbacane,OU=Services,DC=exemple,DC=invalid".into(),
        secret: "0".repeat(32),
        base: "DC=exemple,DC=invalid".into(),
        groupe: "CN=Barbacane,OU=Groupes,DC=exemple,DC=invalid".into(),
        filtre: String::new(),
        attribut: "sAMAccountName".into(),
        tls12: false,
    };
    pages_annuaire::page(
        ctx,
        &pages_annuaire::Vue {
            actif: Some(&annuaire::Actif {
                config: Some(config),
                regle_le: T - 86400,
                par: "bob".into(),
            }),
            etat: Some(&annuaire::Etat {
                le: T - 1200,
                reussie_le: Some(T - 1200),
                erreur: None,
                bilan: Some(BilanImport {
                    actifs: 214,
                    ajoutes: 2,
                    conflits: 1,
                    ..BilanImport::default()
                }),
                desactives: 11,
            }),
            alertes: &["1 personne de l'annuaire n'est pas importée : un compte local porte déjà le même identifiant. Reliez-le (page Utilisateurs) ou renommez-le.".into()],
            demandes: &[],
            resumes: &BTreeMap::from([(
                ac,
                "CN=AC de l'exemple (jusqu'au 2031-06-01 00:00:00 UTC)".to_owned(),
            )]),
            message: None,
        },
    )
}

/// `n` équipements déclarés (0 : adresses données par le SI) et `k` inconnus, aux noms les plus longs admis.
fn vue_reseau<'a>(
    n: u8,
    k: u8,
    message: Option<(bool, &'a str)>,
    saisie: &'a str,
) -> page_reseau::Vue<'a> {
    let plage = Plage::nouvelle("10.20.0.100", "150").unwrap();
    let bornes: Vec<Equipement> = (0..n)
        .zip(plage.adresses())
        .map(|(i, a)| Equipement {
            mac: format!("0c:9d:92:12:34:{i:02x}"),
            nom: match i {
                0 => "Hall nord".into(),
                1 => "Accueil du bâtiment principal, porte est".into(),
                2 => "W".repeat(40),
                3 => String::new(),
                _ => format!("Borne {i}"),
            },
            adresse: Some(a),
        })
        .collect();
    page_reseau::Vue {
        etat: EtatReseau {
            le: T,
            serveur: "10.20.0.5/24".into(),
            actif: n > 0,
            etranger: (k > 10).then(|| "10.20.0.1".parse().unwrap()),
            baux: bornes
                .iter()
                .take(2)
                .map(|b| Bail {
                    mac: b.mac.clone(),
                    adresse: b.adresse.unwrap(),
                    expire_le: T + 40000,
                })
                .collect(),
            inconnues: (0..k)
                .map(|i| Inconnue {
                    mac: format!("d8:5e:d3:00:00:{i:02x}"),
                    vue_le: T - 60 * u64::from(i),
                    signalee: true,
                })
                .collect(),
            ..Default::default()
        },
        reglage: Some(Reseau {
            gere: n > 0,
            regle_le: 1,
            plage: (n > 0).then_some(plage),
            bornes,
        }),
        alertes: match k {
            0 => vec![],
            1 | 2 => vec!["Nouvel équipement sur le réseau des bornes : d8:5e:d3:00:00:00. Aucune adresse ne lui a été donnée. À autoriser ou à débrancher, page Serveur, Réseau des bornes.".into()],
            _ => vec![
                "64 nouveaux équipements sur le réseau des bornes, ou plus. Aucune adresse ne leur a été donnée. À autoriser ou à débrancher, page Serveur, Réseau des bornes.".into(),
                "Un autre serveur DHCP répond sur le réseau des bornes (10.20.0.1) : débranchez-le, ou rendez les adresses au SI, page Serveur, Réseau des bornes.".into(),
            ],
        },
        demandes: &[],
        message,
        saisie,
    }
}

/// Installation par le réseau : désactivée (`n` = 0), ou permise ; `ouverte` à `n` postes.
fn vue_installation<'a>(
    n: usize,
    ouverte: bool,
    message: Option<(bool, &'a str)>,
    saisie: &'a str,
) -> page_installation::Vue<'a> {
    let macs: Vec<String> = (0..n).map(|i| format!("0c:9d:92:12:34:{i:02x}")).collect();
    let etat = EtatInstallation {
        le: T,
        url: "https://10.20.0.5/borne.iso".into(),
        certificat: "-----BEGIN CERTIFICATE-----".into(),
        empreinte: "4f1e92c07ab35d68".repeat(4),
        ouverte,
        telechargements: macs
            .iter()
            .take(if ouverte { n } else { 0 })
            .enumerate()
            .map(|(i, m)| Telechargement {
                le: T - 300 * i as u64,
                adresse: [10, 20, 0, 100 + i as u8].into(),
                mac: (i != 1).then(|| m.clone()),
                complet: i > 0,
            })
            .collect(),
        ..Default::default()
    };
    page_installation::Vue {
        reglage: Some(Installation {
            active: n > 0,
            regle_le: 0,
            fenetre: ouverte.then_some(Fenetre {
                fin: T + 7200,
                macs,
            }),
        }),
        etat: if n > 0 { etat } else { Default::default() },
        alertes: if ouverte {
            vec![format!(
                "Installation par le réseau ouverte jusqu'au 2026-11-25 11:06:40 UTC pour {n} poste{}. Fermez-la dès que les bornes sont installées.",
                if n > 1 { "s" } else { "" }
            )]
        } else {
            vec![]
        },
        demandes: &[],
        message,
        saisie,
    }
}

/// Supervision Checkmk : ouverte, avec des défauts et une demande ; ou fermée, après une saisie refusée.
fn page_checkmk(ctx: &pages::Contexte, ouverte: bool) -> String {
    let pem = |genre: &str| {
        format!(
            "-----BEGIN {genre}-----\n{}-----END {genre}-----\n",
            format!("{}\n", "MIIBexemple0123".repeat(4)).repeat(9)
        )
    };
    let service = |nom, etat, texte: &str| Service {
        etat,
        nom,
        mesures: Vec::new(),
        texte: texte.into(),
    };
    let services = [
        service("Barbacane Services", 0, "tous les services tournent"),
        service(
            "Barbacane Disques",
            1,
            "volume le plus rempli : /var/lib/barbacane-serveur à 84 %, 151322 Mio libres",
        ),
        service(
            "Barbacane Sauvegardes",
            2,
            "en échec ou en retard, dernière réussie le 2026-11-20 02:31:07 UTC, détail dans la Console, page Serveur",
        ),
        service(
            "Barbacane Intégrité",
            0,
            "fichiers du système intacts, contrôle du 2026-11-25 04:10:00 UTC",
        ),
        service("Barbacane Version", 0, "version 2.16.0"),
        service(
            "Barbacane Certificats",
            1,
            "certificat de l'autorité des administrateurs : jusqu'au 2026-12-19 08:00:00 UTC, certificat de Checkmk : jusqu'au 2026-12-20 08:00:00 UTC",
        ),
        service(
            "Barbacane Bornes",
            1,
            "12 bornes actives, 2 muettes, 1 hors service",
        ),
        service(
            "Barbacane Antivirus",
            0,
            "base la plus ancienne : 2 jours, 0 borne en retard",
        ),
        service("Barbacane Enrôlements", 0, "aucune demande"),
        service("Barbacane Annuaire", 3, "lecture impossible sur le serveur"),
        service("Barbacane Syslog", 0, "non réglé"),
    ];
    let demande = validations::Demande {
        id: "c4".repeat(8),
        operation: Operation::ConfigurerCheckmk {
            config: Some(ConfigCheckmk {
                adresse: "192.168.100.200".parse().unwrap(),
                demande: DemandeCertificat {
                    pem: pem("CERTIFICATE REQUEST"),
                    empreinte: "7a".repeat(32),
                },
            }),
        },
        par: "bob".into(),
        par_numero: 2,
        le: T - 300,
    };
    pages_checkmk::page(
        ctx,
        &pages_checkmk::Vue {
            actif: ouverte
                .then(|| checkmk::Actif {
                    adresse: "192.168.100.200".parse().unwrap(),
                    empreinte: "5c".repeat(32),
                    serie: "0a1b".into(),
                    expire_le: T + 300 * 86400,
                    certificat: pem("CERTIFICATE"),
                    regle_le: T - 86400,
                    par: "web:prenom-compose.nom-tres-long+web:bob".into(),
                })
                .as_ref(),
            derniere_lecture: Some(T - 42),
            services: &services,
            racine: &pem("CERTIFICATE"),
            commande: &pages_checkmk::commande("barbacane.administration.exemple-tres-long.fr", 443),
            demandes: if ouverte {
                std::slice::from_ref(&demande)
            } else {
                &[]
            },
            message: (!ouverte).then_some((
                false,
                "Refusé : demande de certificat refusée : fichier PEM « CERTIFICATE REQUEST » attendu, clé ECDSA P-256 (ECCP256), signature SHA-256",
            )),
        },
    )
}

fn main() {
    let sortie = std::env::args().nth(1).expect("usage : captures DOSSIER");
    let sortie = Path::new(&sortie);
    std::fs::create_dir_all(sortie.join("statique/polices")).unwrap();
    std::fs::write(
        sortie.join("statique/barbacane.css"),
        barbacane_web::css().replace("/statique/polices/", "polices/"),
    )
    .unwrap();
    for p in [
        "symbole.svg",
        "polices/AtkinsonHyperlegible-Regular.ttf",
        "polices/AtkinsonHyperlegible-Bold.ttf",
        "polices/BarlowCondensed-SemiBold.ttf",
        "polices/BarlowCondensed-Bold.ttf",
        "polices/JetBrainsMono.ttf",
    ] {
        let r = barbacane_web::statique(&format!("/statique/{p}")).unwrap();
        std::fs::write(sortie.join("statique").join(p), r.corps).unwrap();
    }
    let ctx = Contexte {
        compte: "admin.site-1",
        role: Role::Administrateur,
        csrf: "exemple",
        maintenant: T,
        seul: false,
        retires: &[],
    };
    let mut lignes = vec![
        ligne(
            "b-s1-01",
            "site-1",
            Some(EtatBorne::EnService),
            30,
            1,
            vec![],
        ),
        ligne(
            "b-s1-02",
            "site-1",
            Some(EtatBorne::EnService),
            12,
            -2,
            vec![],
        ),
        ligne(
            "b-s1-03",
            "site-1",
            Some(EtatBorne::Maintenance),
            4,
            0,
            vec![],
        ),
        ligne(
            "b-s2-01",
            "site-2",
            Some(EtatBorne::EnService),
            540,
            0,
            vec![Alerte::Silence],
        ),
        ligne(
            "b-s2-02",
            "site-2",
            Some(EtatBorne::EnService),
            41,
            412,
            vec![Alerte::Horloge],
        ),
    ];
    let mut revoquee = ligne("b-s3-01", "site-3", None, 9 * 86400, 0, vec![]);
    revoquee.active = false;
    lignes.push(revoquee);
    let demande = Demande {
        id: "3f9c2a7e51b04d8e9a61c0d2e4f6a8b1".into(),
        site: "site-2".into(),
        csr_pem: String::new(),
        empreinte: "0".repeat(64),
        version_logiciel: "2.14.0".into(),
        deposee_le: T - 180,
        expire_le: T + 86400 - 180,
        statut: StatutDemande::EnAttente,
        machine: Some("5e".repeat(32)),
    };
    let borne = Borne {
        uuid: lignes[3].uuid.clone(),
        nom: "b-s2-01".into(),
        site: "site-2".into(),
        statut: StatutBorne::Active,
        certificat_pem: String::new(),
        serie: "4c1d9e0a7b3f52866d01e9a4c2b7f310".into(),
        serie_precedente: None,
        emis_le: T - 19 * 86400,
        expire_le: T + 71 * 86400,
        derniere_vue: Some(T - 540),
        ecart_horloge_s: Some(0),
        dernier_battement: None,
        machine: Some("5e".repeat(32)),
    };
    let registre = |bornes| Registre {
        bornes,
        ..Registre::default()
    };
    let longue = |fin: &str| Borne {
        nom: format!("accueil-batiment-principal-est-{fin}"),
        ..borne.clone()
    };
    let mut suivi = BTreeMap::new();
    let mut noms = BTreeMap::new();
    for (l, e) in lignes.iter().zip([
        EtatMajBorne::Appliquee,
        EtatMajBorne::Appliquee,
        EtatMajBorne::Telechargee,
        EtatMajBorne::Proposee,
        EtatMajBorne::Echec,
    ]) {
        suivi.insert(
            l.uuid.clone(),
            SuiviBorne {
                version_maj: 202611181500,
                etat: e,
                le: T - 3600,
            },
        );
        noms.insert(l.uuid.clone(), l.nom.clone());
    }
    let maj = EtatMaj {
        version: 1,
        plancher: Some(202611170000),
        paquets: vec![
            Paquet {
                version_maj: 202611171453,
                sha256: "3ee0fcec".repeat(8),
                taille: 48_234_112,
                depose_le: T - 3 * 86400,
            },
            Paquet {
                version_maj: 202611181500,
                sha256: "9a1b7d02".repeat(8),
                taille: 51_002_368,
                depose_le: T - 86400,
            },
            Paquet {
                version_maj: 202611191030,
                sha256: "c4e85f31".repeat(8),
                taille: 51_118_080,
                depose_le: T - 7200,
            },
        ],
        diffusee: Some(202611181500),
        bornes: suivi,
    };
    let evenements = [
        (
            "web:admin.site-1",
            Evenement::Administration {
                action: "connexion".into(),
            },
        ),
        (
            "web:admin.site-1",
            Evenement::JetonCree {
                site: "site-2".into(),
                expire_le: T + 3600,
            },
        ),
        (
            "passerelle",
            Evenement::EnrolementDemande {
                demande: demande.id.clone(),
                empreinte: "5d".repeat(32),
            },
        ),
        (
            "web:admin.site-1",
            Evenement::EnrolementValide {
                demande: demande.id.clone(),
                borne: lignes[1].uuid.clone(),
            },
        ),
        (
            "passerelle",
            Evenement::BattementAnormal {
                borne: lignes[4].uuid.clone(),
                anomalie: barbacane_audit::Anomalie::HorlogeDerivee,
                ecart_s: 412,
            },
        ),
        (
            "web:admin.site-1",
            Evenement::MajDiffusee {
                version_maj: 202611181500,
            },
        ),
        (
            "web:admin.site-1",
            Evenement::Revocation {
                borne: "0a1b2c3d-7c1e-4f0a-9b2d-5e8f0a1b2c3d".into(),
                motif: "volee".into(),
            },
        ),
        (
            "audit",
            Evenement::PointDeControle {
                jusqua: 7,
                empreinte: "ab".repeat(48),
                cle: "0123456789abcdef".into(),
                signature: "cd".repeat(96),
            },
        ),
    ];
    let evenements_journal: Vec<Result<Enregistrement, String>> = evenements
        .into_iter()
        .enumerate()
        .rev()
        .map(|(i, (acteur, evenement))| {
            Ok(Enregistrement {
                v: 1,
                n: i as u64 + 1,
                le: T - 3600 + 300 * i as u64,
                acteur: acteur.into(),
                evenement,
                prec: empreinte_initiale(),
            })
        })
        .collect();
    let bilan = Bilan {
        enregistrements: 8,
        points: vec![PointExporte {
            n: 8,
            le: T - 3600 + 2100,
            empreinte: "ab".repeat(48),
        }],
        non_scelles: 0,
        derniere: "7e".repeat(48),
        dernier: 8,
        premier: 1,
        purges: 0,
        segments: 1,
        exports_purges: 0,
        cle: "0123456789abcdef".into(),
    };
    // Utilisateurs, sites, clés USB (données d'EXEMPLE ; PIN fictif).
    let mut base = BaseUtilisateurs::default();
    for (i, (id, pin, echecs, verrou)) in [
        ("a.martin", true, 0, false),
        ("b.durand", true, 5, true),
        ("c.leroy", false, 0, false),
        ("j.dupont", true, 1, false),
    ]
    .into_iter()
    .enumerate()
    {
        base.utilisateurs.push(Utilisateur {
            identifiant: id.into(),
            pseudonyme: format!(
                "u-{:016x}",
                0x3a7f_19c2_0d4e_8b61_u64.wrapping_mul(i as u64 + 3)
            ),
            actif: true,
            ajoute_le: T - 86400 * 30,
            retire_le: None,
            pin: pin.then(|| "(dérivé)".into()),
            pin_le: pin.then_some(T - 86400),
            pin_a_changer: false,
            echecs,
            verrouille_le: verrou.then_some(T - 600),
            derniere_verification: pin.then_some(T - 600 * (i as u64 + 1)),
            origine: Origine {
                local: i == 3,
                ..Origine::default()
            },
        });
    }
    base.dernier_import = Some(Import {
        le: T - 7200,
        source: "annuaire".into(),
        actifs: 4,
    });
    base.bornes.insert(
        "b2".into(),
        EchecsBorne {
            echecs: 0,
            dernier_echec: T - 60,
            blocages: 1,
            bloquee_jusqua: T + 840,
        },
    );
    base.cles_usb.push(CleUsb {
        id: "usb-5e21a9c4".into(),
        fabricant: "0781".into(),
        serie: "4C530001230517112263".into(),
        libelle: "Clé de sortie du SOC".into(),
        site: Some("site-1".into()),
        entree: false,
        sortie: true,
        enrolee_le: T - 86400 * 3,
    });
    let ctx_audit = Contexte {
        compte: "bob",
        role: Role::Auditeur,
        csrf: "exemple",
        maintenant: T,
        seul: false,
        retires: &[],
    };
    let sites = [
        LigneSite {
            site: "site-1".into(),
            bornes: 3,
            reglage: ReglageSite {
                mode: ModeUtilisateurs::Authentification,
                entree_non_enrolees: EntreeNonEnrolees::Interdite,
            },
            cles: 1,
        },
        LigneSite {
            site: "site-2".into(),
            bornes: 2,
            reglage: ReglageSite::default(),
            cles: 0,
        },
    ];
    let trouve = base.utilisateur("j.dupont").cloned();
    // Disques des bornes (v2.5.0) : une borne chiffrée avec sa clé de secours déposée (valeurs
    // d'EXEMPLE, aucune vraie clé), une borne installée avant la 2.5.0, une borne sans dépôt.
    let fiche = |uuid: &str, chiffre: bool| FicheSecours {
        version: 1,
        borne: uuid.into(),
        recu_le: T - 86400 * 2,
        depot: DepotSecours {
            version: 1,
            disque_chiffre: chiffre,
            luks_uuid: chiffre.then(|| "5b0e3c1a-9d2f-4e7b-8a61-0c4f2e9d7b13".into()),
            cle: chiffre.then(|| CleSecoursChiffree {
                cle_serveur: "3c".repeat(32),
                ephemere: format!("04{}", "a5".repeat(64)),
                nonce: "0f".repeat(12),
                chiffre: "d1".repeat(64),
            }),
            cree_le: T - 86400 * 2,
        },
    };
    let disques_lignes = [
        LigneDisque {
            uuid: "0000bf2a-7c1e-4f0a-9b2d-5e8f0a1b2c3d".into(),
            nom: "b-s1-01".into(),
            site: "site-1".into(),
            active: true,
            fiche: Some(fiche("0000bf2a-7c1e-4f0a-9b2d-5e8f0a1b2c3d", true)),
        },
        LigneDisque {
            uuid: "0000c3d4-7c1e-4f0a-9b2d-5e8f0a1b2c3d".into(),
            nom: "b-s1-02".into(),
            site: "site-1".into(),
            active: true,
            fiche: Some(fiche("0000c3d4-7c1e-4f0a-9b2d-5e8f0a1b2c3d", false)),
        },
        LigneDisque {
            uuid: "0000e9a1-7c1e-4f0a-9b2d-5e8f0a1b2c3d".into(),
            nom: "b-s2-03".into(),
            site: "site-2".into(),
            active: true,
            fiche: None,
        },
    ];
    let disques_demandes = [barbacane_web::validations::Demande {
        id: "d-7f3a91c2".into(),
        operation: barbacane_web::validations::Operation::RemettreCleSecours {
            borne: "0000bf2a-7c1e-4f0a-9b2d-5e8f0a1b2c3d".into(),
            nom: "b-s1-01".into(),
        },
        par: "admin.site-2".into(),
        par_numero: 2,
        le: T - 300,
    }];
    // Serveur, réglages (v2.10.0).
    let etat: EtatServeur = serde_json::from_value(serde_json::json!({
        "le": T - 600, "version": "2.14.0", "mode": "production", "profil": "dr",
        "source_heure": "10.0.3.10", "a_faire": [], "destinataire": true,
        "supports": [
            {"uuid": "1", "nom": "coffre-1", "derniere": {"le": T - 86400 / 2, "fichier": "x.cms", "octets": 48_300_000, "support": "coffre-1"}},
            {"uuid": "2", "nom": "coffre-2"}
        ],
        "maj": {"paquet": {"sha256": "9c1f".repeat(16), "logiciel": "2.16.0", "version": 21600, "date": "2027-02-01", "octets": 612_000_000}}
    }))
    .unwrap();
    let d = tempfile::tempdir().unwrap();
    let stock = barbacane_passerelle::registre::Stockage::ouvrir(d.path()).unwrap();
    let ctx_seul = Contexte {
        compte: "admin.site-1",
        role: Role::Administrateur,
        csrf: "exemple",
        maintenant: T,
        seul: true,
        retires: &[],
    };
    let demande_seul = [barbacane_web::validations::Demande {
        id: "d-1".into(),
        operation: barbacane_web::validations::Operation::MettreAJourServeur {
            sha256: "9c1f".repeat(16),
            logiciel: "2.16.0".into(),
        },
        par: "admin.site-1".into(),
        par_numero: 1,
        le: T - 60,
    }];
    let vue = |demandes| serveur::Vue {
        reglage: Reglage::Actif(Plan::nouveau("quotidien", "02:30", 14).unwrap()),
        etat: Some(etat.clone()),
        profil: Profil::Dr,
        reseau: Default::default(),
        installation: Default::default(),
        checkmk: true,
        alertes: vec![],
        demandes,
        message: None,
    };
    let demande_reseau = [barbacane_web::validations::Demande {
        id: "d-2".into(),
        operation: barbacane_web::validations::Operation::ConfigurerReseau {
            plage: Some(Plage::nouvelle("10.20.0.100", "150").unwrap()),
        },
        ..demande_seul[0].clone()
    }];
    let demande_installation = [
        validations::Demande {
            id: "d-3".into(),
            operation: Operation::ActiverInstallation,
            ..demande_seul[0].clone()
        },
        validations::Demande {
            id: "d-4".into(),
            operation: Operation::OuvrirInstallation {
                macs: (0..20).map(|i| format!("0c:9d:92:12:34:{i:02x}")).collect(),
                heures: 8,
            },
            ..demande_seul[0].clone()
        },
    ];
    let controles = |seul| {
        preregles::controles(
            &stock,
            Profil::Dr,
            &preregles::Faits {
                etat: Some(&etat),
                administrateurs: 2,
                seul,
            },
            T,
        )
        .unwrap()
    };
    let apercu = preregles::apercu(&stock, Profil::Dr).unwrap();
    // Comptes de la Console (v2.2.0) : empreintes et hachages fictifs.
    let compte = |n: u64, id: &str, role: &str, reste: serde_json::Value| {
        let mut k = serde_json::json!({
            "numero": n, "identifiant": id, "role": role, "actif": true,
            "empreinte_certificat": "4f1e92c07ab35d68".repeat(4),
            "serie_certificat": "4c1d9e0a7b3f52866d01e9a4c2b7f310",
            "certificat_expire_le": T + 300 * 86400, "hachage": "(dérivé)",
            "changer_mot_de_passe": false, "cree_le": T - 90 * 86400,
            "cree_par": "web:admin.site-1", "dernier_acces": T - 3600 * n,
            "mot_de_passe_change_le": T - 80 * 86400
        });
        for (c, v) in reste.as_object().unwrap() {
            k[c] = v.clone();
        }
        k
    };
    let pin = serde_json::json!({"sel": "00", "empreinte": "00", "defini_le": T - 5 * 86400});
    let base_comptes: BaseComptes = serde_json::from_value(serde_json::json!({
        "version": 2, "prochain_numero": 6, "second_administrateur_cree": true,
        "comptes": [
            compte(1, "admin.site-1", "administrateur", serde_json::json!({"pin_borne": pin})),
            compte(2, "admin.site-2", "administrateur", serde_json::json!({})),
            compte(3, "marie-antoinette.de-la-tour", "operateur", serde_json::json!({"pin_borne": pin})),
            compte(4, "bob", "auditeur", serde_json::json!({
                "changer_mot_de_passe": true, "empreinte_certificat": null,
                "serie_certificat": null, "certificat_expire_le": null, "dernier_acces": null
            })),
            compte(5, "ancien", "lecture", serde_json::json!({"actif": false})),
        ]
    }))
    .unwrap();
    let comptes_demandes = [
        validations::Demande {
            id: "d-2".into(),
            operation: Operation::CreerCompte {
                identifiant: "c.leroy".into(),
                role: Role::Operateur,
                demande_certificat: Some(DemandeCertificat {
                    pem: String::new(),
                    empreinte: "4f0a9b2d5e8f0a1b".repeat(4),
                }),
            },
            par: "admin.site-2".into(),
            par_numero: 2,
            le: T - 600,
        },
        validations::Demande {
            id: "d-3".into(),
            operation: Operation::RevoquerSite {
                site: "site-3".into(),
                motif: "volee".into(),
            },
            par: "admin.site-1".into(),
            par_numero: 1,
            le: T - 120,
        },
    ];
    let recuperer = [("jeton".to_owned(), "c.leroy".to_owned())];
    let aucun_pin = Default::default();
    let vue_comptes = |remise| VueComptes {
        base: &base_comptes,
        demandes: &comptes_demandes,
        demandes_quarantaine: 1,
        ca_presente: true,
        pins_a_refaire: &aucun_pin,
        message: None,
        remise,
        a_recuperer: &recuperer,
    };
    // Passages : tous les verdicts, un rapport en plusieurs parties.
    let verdicts = [
        Verdict::Sain,
        Verdict::Menace,
        Verdict::Refuse,
        Verdict::Erreur,
    ];
    let passages: Vec<Resume> = (0..12usize)
        .map(|i| Resume {
            borne: lignes[i % 5].uuid.clone(),
            id: format!("{:08x}-6a43-4c8e-9a51-2f7d0f3c9e11", 0x1c6f_4b0e + i * 977),
            partie: 1,
            parties: if i == 3 { 12 } else { 1 },
            verdict: verdicts[if i < 4 { i } else { 0 }],
            support: "c41d9e0a7b3f5286".repeat(4),
            horodatage: T - 700 * i as u64,
            recu_le: T - 690 * i as u64,
            fichiers: 1 + 4211 * i as u64,
            menaces: u64::from(i == 1),
            refuses: u64::from(i == 2) * 3,
        })
        .collect();
    let passage = Stocke {
        recu_le: T - 690,
        rapport: RapportPassage {
            version: 1,
            id: passages[1].id.clone(),
            horodatage: T - 700,
            verdict: Verdict::Menace,
            support: passages[1].support.clone(),
            partie: 1,
            parties: 1,
            fichiers: verdicts
                .iter()
                .enumerate()
                .map(|(i, v)| FichierPassage {
                    taille: 68 + 7_340_032_123 * i as u64,
                    sha256: "9a1b7d02c4e85f31".repeat(4),
                    verdict: *v,
                })
                .collect(),
        },
    };
    // Conservation et export Syslog.
    let reglage = ReglageJournal {
        version: 1,
        jours: 365,
        precedent: None,
        effective_le: T - 20 * 86400,
        regle_le: T - 27 * 86400,
        par: "web:admin.site-1+admin.site-2".into(),
    };
    let config_syslog = ConfigSyslog {
        mode: Mode::Tls,
        adresse: "10.0.3.100".parse().unwrap(),
        port: 6514,
        nom: Some("collecteur.exemple.fr".into()),
        ac: Some("5d".repeat(32)),
        certificat_client: Some("7e".repeat(32)),
    };
    let actif: Actif = serde_json::from_value(serde_json::json!({
        "version": 1, "config": config_syslog, "regle_le": T - 9 * 86400,
        "par": "web:admin.site-1+admin.site-2"
    }))
    .unwrap();
    let etat_syslog: EtatSyslog = serde_json::from_value(serde_json::json!({
        "etat": "injoignable", "cible": "tls:10.0.3.100:6514", "depuis": T - 7200, "curseur": 18_204,
        "dernier": 18_377, "en_attente": 173, "debordement": false, "pertes": 0,
        "remis_le": T - 7200, "maj_le": T - 20,
        "derniere_erreur": "connexion à 10.0.3.100:6514 : Connection refused (os error 111)"
    }))
    .unwrap();
    let resumes = BTreeMap::from([
        (
            "5d".repeat(32),
            "CN=AC interne du collecteur, O=Exemple, expire le 2030-01-01".to_owned(),
        ),
        (
            "7e".repeat(32),
            "CN=barbacane-syslog, expire le 2028-01-01".to_owned(),
        ),
    ]);
    let csr = format!(
        "-----BEGIN CERTIFICATE REQUEST-----\n{}-----END CERTIFICATE REQUEST-----\n",
        format!("{}\n", "MIIBHTCBpAIBADAlMSMwIQYDVQQDDBpi".repeat(2)).repeat(6)
    );
    let demandes_journal = [validations::Demande {
        id: "d-4".into(),
        operation: Operation::ConfigurerSyslog {
            config: Some(config_syslog.clone()),
        },
        par: "admin.site-2".into(),
        par_numero: 2,
        le: T - 300,
    }];
    let iso = [
        (
            "generique",
            "Borne connectée — générique (enrôlement par jeton saisi)",
            true,
            Some("3ee0fcec9a1b7d02".repeat(4)),
        ),
        ("hors-ligne", "Borne autonome — sans serveur", false, None),
    ];
    let element = |i: u64| Element {
        id: format!("{:032x}", 0x3f9c_2a7e_51b0_4d8e_u64.wrapping_mul(i + 7)),
        borne: lignes[1].uuid.clone(),
        recu_le: T - 86400 * i,
        expire_le: T + 86400 * (30 - i),
        sha256: "ab".repeat(32),
        taille: 48_234_112 * (i + 1),
        cle_enveloppee: String::new(),
    };
    let elements = [element(0), element(1)];
    let quarantaine_active = Statut {
        active: true,
        raison: None,
        demandes: vec![quarantaine::Demande {
            id: "q-1".into(),
            action: Action::Export {
                element: elements[0].id.clone(),
            },
            par: "web:admin.site-2".into(),
            le: T - 300,
        }],
    };
    let quarantaine_inactive = Statut {
        active: false,
        raison: Some("Désactivée par défaut.".into()),
        demandes: vec![],
    };
    let pages_rendues = [
        ("comptes", pages_comptes::comptes(&ctx, &vue_comptes(None))),
        (
            "comptes-seul",
            pages_comptes::comptes(
                &ctx_seul,
                &vue_comptes(Some(Remise {
                    identifiant: "c.leroy",
                    mdp_provisoire: Some("K7QF2M9XWA4R6TB3NC5P"),
                    certificat: Some((Some("DYHJEU43218K7QF2M9XW"), "jeton")),
                })),
            ),
        ),
        (
            "mot-de-passe",
            pages_comptes::mot_de_passe(&ctx, true, None),
        ),
        (
            "pin-borne",
            pages_comptes::pin_borne(&ctx, Some(T - 5 * 86400), true, false, None),
        ),
        ("passages", pages_passages::liste(&ctx, &passages, &noms)),
        (
            "passage",
            pages_passages::detail(&ctx, &passages[1].borne, &passage, &noms),
        ),
        (
            "journal",
            journal::page(
                &ctx,
                &journal::Vue {
                    reglage: Some(&reglage),
                    profil: Profil::Dr,
                    passages: 1204,
                    segments: 41,
                    plus_ancien: Some(T - 41 * 86400),
                    actif: Some(&actif),
                    etat: Some(&etat_syslog),
                    demandes: &demandes_journal,
                    csr: Some(&csr),
                    certificat_client: config_syslog.certificat_client.as_deref(),
                    resumes: &resumes,
                    message: None,
                },
            ),
        ),
        (
            "iso-bornes",
            iso_bornes::page(
                &ctx,
                &iso,
                &[iso_bornes::Personnalisee {
                    id: "0".repeat(32),
                    site: "site-2".into(),
                    expire_le: T + 3000,
                }],
                None,
            ),
        ),
        (
            "quarantaine",
            page_quarantaine::page(&ctx, &quarantaine_active, &elements, None),
        ),
        (
            "quarantaine-inactive",
            page_quarantaine::page(&ctx, &quarantaine_inactive, &[], None),
        ),
        ("erreur", pages::erreur(403, "Rôle non autorisé.")),
        (
            "resultat",
            pages::resultat(
                &ctx,
                pages::Rubrique::Enrolement,
                "Borne enrôlée",
                true,
                "Borne b-s2-03 enrôlée sur le site site-2.",
                "/tableau",
            ),
        ),
        ("serveur", serveur::page_serveur(&ctx, &vue(&[]))),
        (
            "installation-vide",
            page_installation::page(&ctx, &vue_installation(0, false, None, "")),
        ),
        (
            "installation-permise",
            page_installation::page(&ctx, &vue_installation(1, false, None, "")),
        ),
        (
            "installation-ouverte",
            page_installation::page(&ctx, &vue_installation(3, true, None, "")),
        ),
        (
            "installation-longue",
            page_installation::page(
                &ctx_seul,
                &page_installation::Vue {
                    demandes: &demande_installation,
                    ..vue_installation(20, true, None, "")
                },
            ),
        ),
        (
            "installation-refus",
            page_installation::page(
                &ctx,
                &page_installation::Vue {
                    alertes: vec!["Installation par le réseau impossible : l'ISO des bornes a changé (empreinte fausse) : rien n'est servi.".into()],
                    etat: EtatInstallation {
                        refus: Some("empreinte fausse".into()),
                        ..vue_installation(1, false, None, "").etat
                    },
                    ..vue_installation(
                        1,
                        false,
                        Some((
                            false,
                            "Refusé : ligne 2 : adresse MAC attendue, par exemple 0c:9d:92:12:34:56",
                        )),
                        "0c:9d:92:12:34:56\n0c:9d:92:12:34 Accueil du bâtiment principal, porte B",
                    )
                },
            ),
        ),
        (
            "serveur-seul",
            serveur::page_serveur(&ctx_seul, &vue(&demande_seul)),
        ),
        (
            "reseau-vide",
            page_reseau::page(&ctx, &vue_reseau(0, 0, None, "")),
        ),
        (
            "reseau",
            page_reseau::page(&ctx, &vue_reseau(4, 2, None, "")),
        ),
        (
            "reseau-long",
            page_reseau::page(
                &ctx_seul,
                &page_reseau::Vue {
                    demandes: &demande_reseau,
                    ..vue_reseau(120, 64, None, "")
                },
            ),
        ),
        (
            "reseau-refus",
            page_reseau::page(
                &ctx,
                &vue_reseau(
                    4,
                    1,
                    Some((
                        false,
                        "Refusé : ligne 2 : adresse MAC attendue, par exemple 0c:9d:92:12:34:56",
                    )),
                    "0c:9d:92:12:34:56 Hall nord\n0c:9d:92:12:34 Accueil du bâtiment principal, porte B",
                ),
            ),
        ),
        (
            "reglages",
            serveur::page_reglages(
                &ctx,
                &serveur::VueReglages {
                    actuel: Profil::Standard,
                    vu: Profil::Dr,
                    apercu: &apercu,
                    controles: &controles(false),
                    demandes: &[],
                    message: None,
                },
            ),
        ),
        (
            "tableau-vide",
            pages::tableau(&ctx, &[], 0, &[], &[], &[], &[]),
        ),
        (
            "maj-vide",
            pages::maj(&ctx, &EtatMaj::default(), &BTreeMap::new(), None),
        ),
        ("connexion", pages::connexion("exemple", None)),
        (
            "tableau",
            pages::tableau(&ctx, &lignes, 1, &[], &[], &[], &[]),
        ),
        (
            "enrolement",
            pages::enrolement(
                &ctx,
                std::slice::from_ref(&demande),
                Some(JetonAffiche {
                    texte: "43218-K7QF2M9XWA4R6TB3NC5PDYHJEU",
                    expire_le: T + 3600,
                    site: "site-2",
                }),
                None,
            ),
        ),
        // Examen d'une demande (v2.15.0) : chaque verdict sur la machine, noms les plus longs.
        (
            "demande",
            pages::demande(&ctx, &demande, &registre(vec![borne.clone()]), None),
        ),
        (
            "demande-refus",
            pages::demande(
                &ctx,
                &demande,
                &registre(vec![longue("a"), longue("b")]),
                Some(pages::SaisieDemande {
                    erreur: "cette machine est celle de la borne accueil-batiment-principal-est-a (active, site site-2, 5b0c1f7e-8d2a-4c3b-9e6f-1a2b3c4d5e6f) : corriger le choix, ou confirmer après avoir vérifié la machine sur place",
                    nom: "accueil-batiment-principal-nord1",
                    remplace: "",
                    machine: true,
                }),
            ),
        ),
        (
            "demande-plusieurs",
            pages::demande(
                &ctx,
                &demande,
                &registre(vec![longue("a"), longue("b")]),
                None,
            ),
        ),
        (
            "demande-revoquee",
            pages::demande(
                &ctx,
                &demande,
                &registre(vec![Borne {
                    statut: StatutBorne::Revoquee {
                        le: T - 86400,
                        motif: barbacane_passerelle::registre::Motif::Volee,
                    },
                    ..borne.clone()
                }]),
                None,
            ),
        ),
        (
            "demande-autre-site",
            pages::demande(
                &ctx,
                &demande,
                &registre(vec![Borne {
                    site: "laboratoire-de-recherche-numero-"
                        .trim_end_matches('-')
                        .into(),
                    ..borne.clone()
                }]),
                None,
            ),
        ),
        (
            "demande-sans-preuve",
            pages::demande(
                &ctx,
                &Demande {
                    machine: None,
                    ..demande.clone()
                },
                &registre(vec![borne.clone()]),
                None,
            ),
        ),
        ("revocation", pages::revocation(&ctx, &borne, None)),
        (
            "maj",
            pages::maj(
                &ctx,
                &maj,
                &noms,
                Some((
                    true,
                    "Paquet 202611191030 accepté (signature des bornes vérifiée), 51118080 octets. Diffusez-le pour le proposer aux bornes.",
                )),
            ),
        ),
        ("audit", pages::audit(&ctx, &evenements_journal, 1, 1)),
        ("verification", pages::verification(&ctx, Ok(bilan))),
        (
            "utilisateurs",
            pu::utilisateurs(
                &ctx,
                &VueUtilisateurs {
                    base: &base,
                    annuaire_configure: true,
                    recherche: Some(("j.dupont", trouve.as_ref())),
                    pin: Some(("j.dupont", "58204716")),
                    message: None,
                    maintenant: T,
                },
            ),
        ),
        (
            "utilisateurs-auditeur",
            pu::utilisateurs(
                &ctx_audit,
                &VueUtilisateurs {
                    base: &base,
                    annuaire_configure: true,
                    recherche: None,
                    pin: None,
                    message: None,
                    maintenant: T,
                },
            ),
        ),
        ("annuaire", page_annuaire(&ctx)),
        ("checkmk", page_checkmk(&ctx, true)),
        ("checkmk-fermee", page_checkmk(&ctx, false)),
        ("sites", pu::sites(&ctx, &sites, None)),
        ("cles-usb", pu::cles_usb(&ctx, &base, None)),
        (
            "disques",
            disques::page(&ctx, &disques_lignes, &[], &disques_demandes, None),
        ),
    ];
    for (nom, html) in pages_rendues {
        let html = html.replace("\"/statique/", "\"statique/");
        std::fs::write(
            sortie.join(format!("{nom}-jour.html")),
            html.replacen(
                "<html lang=\"fr\">",
                "<html lang=\"fr\" data-theme=\"jour\">",
                1,
            ),
        )
        .unwrap();
        std::fs::write(
            sortie.join(format!("{nom}-nuit.html")),
            html.replacen(
                "<html lang=\"fr\">",
                "<html lang=\"fr\" data-theme=\"nuit\">",
                1,
            ),
        )
        .unwrap();
    }
    println!("{}", sortie.display());
}
