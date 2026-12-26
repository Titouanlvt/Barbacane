//! Clé de secours du disque (v2.5.0) de bout en bout : vraie passerelle branchée sur le service
//! des clés d'essai (clé d'échange), agent enrôlé, vérification de l'attestation par le
//! « service root » (fonctions de `barbacane_agent::secours`), dépôt chiffré, ouverture par la
//! seule socket « console » ; attestation fausse, autre CA, autre nom : refusés.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use barbacane_agent::coffre::CoffreFichier;
use barbacane_agent::config::Config as ConfigAgent;
use barbacane_agent::secours::{self, depot_non_chiffre, sceller_depot, verifier_cle};
use barbacane_agent::{Agent, Mode};
use barbacane_cles::Client;
use barbacane_cles::service::{Role, essai};
use barbacane_passerelle::admin::Admin;
use barbacane_passerelle::outils::maintenant;
use barbacane_passerelle::{Config, Mode as ModePki, Passerelle, servir, servir_enrolement};
use barbacane_protocole::secours::CleSecoursServeur;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};

const CLE: &str = "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv";
const LUKS: &str = "0b4a3d6e-1f2a-4c5d-8e9f-a0b1c2d3e4f5";

struct Banc {
    d: tempfile::TempDir,
    pki: PathBuf,
    config: Config,
    console: Admin,
    cles_console: Client,
}

fn banc() -> Banc {
    let d = tempfile::tempdir().unwrap();
    let pki = d.path().join("pki");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../serveur/pki/racine-test.sh");
    let s = Command::new(script).arg(&pki).output().unwrap();
    assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
    let svc = essai(
        &d.path().join("cles"),
        &[
            ("serveur", &pki.join("serveur/cle.pem")),
            ("ca-bornes", &pki.join("ca-bornes/cle.pem")),
        ],
        Some(&pki.join("ca-bornes/cert.pem")),
        None,
    )
    .unwrap();
    let es = TcpListener::bind("127.0.0.1:0").unwrap();
    let ee = TcpListener::bind("127.0.0.1:0").unwrap();
    let crl = d.path().join("crl-bornes.pem");
    std::fs::copy(pki.join("ca-bornes/crl.pem"), &crl).unwrap();
    let config = Config {
        adresse: "127.0.0.1".parse().unwrap(),
        port: es.local_addr().unwrap().port(),
        port_enrolement: ee.local_addr().unwrap().port(),
        chaine_serveur: pki.join("serveur/chaine.pem"),
        cle_serveur: None,
        ca_bornes: pki.join("ca-bornes/cert.pem"),
        cle_ca_bornes: None,
        crl_bornes: crl,
        registre: d.path().join("etat"),
        cles: Some(svc.config.socket(Role::Passerelle)),
        mode: ModePki::Test,
        racine: Some(pki.join("racine/cert.pem")),
    };
    let p = Passerelle::nouvelle(config.clone()).unwrap();
    let p2 = p.clone();
    std::thread::spawn(move || servir(es, p));
    std::thread::spawn(move || servir_enrolement(ee, p2));
    let mut c = config.clone();
    c.cles = Some(svc.config.socket(Role::Console));
    Banc {
        console: Admin::ouvrir(c).unwrap(),
        cles_console: Client::new(&svc.config.socket(Role::Console)),
        d,
        pki,
        config,
    }
}

fn empreinte(chemin: &Path) -> String {
    let ca = CertificateDer::from_pem_file(chemin).unwrap();
    hex::encode(ring::digest::digest(&ring::digest::SHA256, &ca))
}

fn config_agent(b: &Banc, ca: &Path, nom: &str) -> ConfigAgent {
    let texte = format!(
        "adresse = \"127.0.0.1\"\nnom_serveur = \"{nom}\"\nport_enrolement = {}\nport_service = {}\nca_serveur = \"{}\"\nempreinte_ca_serveur = \"{}\"\netat = \"{}\"\nexecution = \"{}\"\n",
        b.config.port_enrolement,
        b.config.port,
        ca.display(),
        empreinte(ca),
        b.d.path().join("agent").display(),
        b.d.path().join("run").display(),
    );
    ConfigAgent::analyser(&texte).unwrap()
}

fn enroler(b: &Banc) -> (Agent<CoffreFichier>, String) {
    let c = config_agent(
        b,
        &b.pki.join("ca-serveur/cert.pem"),
        "passerelle.barbacane.invalid",
    );
    let coffre = CoffreFichier::nouveau(&c.etat);
    let mut a = Agent::nouveau(c, coffre).unwrap();
    let j = b.console.creer_jeton("site-1", maintenant()).unwrap();
    std::fs::write(a.config.etat.join("jeton"), format!("{}\n", j.formater())).unwrap();
    a.cycle();
    assert_eq!(a.etat.mode, Mode::AttenteValidation, "{}", a.etat.message);
    let e = a.etat.empreinte.clone().unwrap();
    let d = b.console.demandes(maintenant()).unwrap();
    let id = &d.iter().find(|d| d.empreinte == e).unwrap().id;
    let uuid = b
        .console
        .valider(id, &e, Some("borne-secours"), maintenant())
        .unwrap();
    assert_eq!(a.cycle(), Duration::ZERO, "{}", a.etat.message);
    (a, uuid)
}

#[test]
fn cle_de_secours_deposee_chiffree_ouverte_par_la_console() {
    let b = banc();
    let (mut a, uuid) = enroler(&b);
    // Battement accepté → demande de la clé d'échange pour le service root.
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    let demande = std::fs::read(a.config.etat.join(secours::DEMANDE)).unwrap();
    // « Service root » : vérifie l'attestation (CA épinglée de l'ISO), scelle, dépose.
    let spki = verifier_cle(&a.config, &demande, UnixTime::now()).unwrap();
    assert_eq!(
        spki,
        b.cles_console.publique("secours").unwrap(),
        "clé d'échange du TPM du serveur"
    );
    let d = sceller_depot(&spki, LUKS, &format!("🔐 clé :\n{CLE}\n"), 7).unwrap();
    assert!(
        !serde_json::to_string(&d).unwrap().contains(CLE),
        "jamais en clair"
    );
    std::fs::write(
        a.config.etat.join(secours::DEPOT),
        serde_json::to_vec(&d).unwrap(),
    )
    .unwrap();
    std::fs::remove_file(a.config.etat.join(secours::DEMANDE)).unwrap();
    a.cycle();
    assert!(
        a.config.etat.join(secours::DEPOSE).exists(),
        "{}",
        a.etat.message
    );
    // Sur le serveur : fiche de la borne, chiffrée ; aucune trace de la clé en clair.
    let reg = b.config.registre.join("secours");
    let fiche = std::fs::read_to_string(reg.join(format!("{uuid}.json"))).unwrap();
    assert!(fiche.contains(LUKS) && !fiche.contains(CLE));
    let audit = std::fs::read_to_string(b.config.registre.join("audit.jsonl")).unwrap();
    assert!(audit.contains(&format!("secours-deposee:{uuid}")));
    // Ouverture : socket « console » du service des clés seulement.
    let f: barbacane_passerelle::secours::FicheSecours = serde_json::from_str(&fiche).unwrap();
    let c = f.depot.cle.unwrap();
    assert_eq!(
        b.cles_console.ouvrir_secours(LUKS, &c).unwrap().as_str(),
        CLE
    );
    let passerelle = Client::new(b.config.cles.as_deref().unwrap());
    assert!(passerelle.ouvrir_secours(LUKS, &c).is_err());
    // Pas de second dépôt tant que rien ne change.
    let avant = std::fs::metadata(reg.join(format!("{uuid}.json")))
        .unwrap()
        .modified()
        .unwrap();
    a.cycle();
    let apres = std::fs::metadata(reg.join(format!("{uuid}.json")))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(avant, apres);

    // Le service root apprend que le serveur a la clé ; l'ancienne ne s'efface qu'à ce moment.
    let confirme = a.config.etat.join(secours::CONFIRME);
    let envoye = std::fs::read(a.config.etat.join(secours::DEPOT)).unwrap();
    assert_eq!(
        std::fs::read_to_string(&confirme).unwrap(),
        barbacane_protocole::secours::sha256_hex(&envoye)
    );
    std::fs::remove_file(&confirme).unwrap();

    // Serveur restauré d'une sauvegarde plus ancienne : il n'a plus la dernière clé, la borne la croit
    // déposée. Elle la représente dans l'heure (ici : période échue), sans nouvelle clé.
    let fiche_borne = reg.join(format!("{uuid}.json"));
    std::fs::remove_file(&fiche_borne).unwrap();
    a.cycle();
    assert!(!fiche_borne.exists(), "pas à chaque battement");
    a.secours_depose = None;
    a.cycle();
    assert!(fiche_borne.exists(), "{}", a.etat.message);
    assert!(
        std::fs::read_to_string(&fiche_borne)
            .unwrap()
            .contains(LUKS)
    );
    assert!(confirme.exists());

    // Déjà connu du serveur : représenté sans rien réécrire ni réauditer.
    let audit = std::fs::read_to_string(b.config.registre.join("audit.jsonl")).unwrap();
    a.secours_depose = None;
    a.cycle();
    let suite = std::fs::read_to_string(b.config.registre.join("audit.jsonl")).unwrap();
    let n = |t: &str| t.matches("secours-deposee").count();
    assert_eq!((n(&audit), n(&suite)), (2, 2));

    // Serveur réinstallé puis restauré : autre clé d'échange, dépôt illisible pour lui. Nouvelle clé demandée.
    let mut autre = d.clone();
    autre.cle.as_mut().unwrap().cle_serveur = "0".repeat(64);
    std::fs::write(
        a.config.etat.join(secours::DEPOT),
        serde_json::to_vec(&autre).unwrap(),
    )
    .unwrap();
    a.secours_depose = None;
    a.cycle();
    assert!(!a.config.etat.join(secours::DEPOT).exists());
    assert!(a.config.etat.join(secours::DEMANDE).exists());
}

#[test]
fn demande_sans_suite_pas_refaite_a_chaque_battement() {
    let b = banc();
    let (mut a, _) = enroler(&b);
    a.cycle();
    let d = a.config.etat.join(secours::DEMANDE);
    // Échec du service root (TPM qui n'ouvre plus le disque) : demande retirée, aucun dépôt.
    std::fs::remove_file(&d).unwrap();
    a.cycle();
    assert!(!d.exists());
    // Agent relancé : nouvelle demande.
    let c = a.config.clone();
    let coffre = CoffreFichier::nouveau(&c.etat);
    let mut a = Agent::nouveau(c, coffre).unwrap();
    a.cycle();
    assert!(d.exists(), "{}", a.etat.message);
}

#[test]
fn attestation_fausse_autre_ca_autre_nom_refuses() {
    let b = banc();
    let (mut a, _) = enroler(&b);
    a.cycle();
    let demande = std::fs::read(a.config.etat.join(secours::DEMANDE)).unwrap();
    assert!(verifier_cle(&a.config, &demande, UnixTime::now()).is_ok());
    // Agent compromis : substitue sa propre clé d'échange (P-256 valide) → signature fausse.
    let mut m: CleSecoursServeur = serde_json::from_slice(&demande).unwrap();
    let autre = barbacane_protocole::secours::spki_p256(
        &hex::decode("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5").unwrap(),
    );
    m.spki = hex::encode(&autre);
    let e = verifier_cle(&a.config, &serde_json::to_vec(&m).unwrap(), UnixTime::now())
        .unwrap_err()
        .to_string();
    assert!(e.contains("FAUSSE"), "{e}");
    // Autre CA épinglée (CA des bornes : n'a pas émis le certificat du serveur).
    let c = config_agent(
        &b,
        &b.pki.join("ca-bornes/cert.pem"),
        "passerelle.barbacane.invalid",
    );
    assert!(verifier_cle(&c, &demande, UnixTime::now()).is_err());
    // Nom du serveur différent de celui de l'ISO.
    let c = config_agent(
        &b,
        &b.pki.join("ca-serveur/cert.pem"),
        "autre.barbacane.invalid",
    );
    let e = verifier_cle(&c, &demande, UnixTime::now())
        .unwrap_err()
        .to_string();
    assert!(e.contains("NON authentifiée"), "{e}");
}

#[test]
fn disque_non_chiffre_signale() {
    let b = banc();
    let (mut a, uuid) = enroler(&b);
    std::fs::write(
        a.config.etat.join(secours::DEPOT),
        serde_json::to_vec(&depot_non_chiffre(5)).unwrap(),
    )
    .unwrap();
    a.cycle();
    let f = b.config.registre.join(format!("secours/{uuid}.json"));
    let fiche = std::fs::read_to_string(&f).unwrap();
    assert!(fiche.contains("\"disque_chiffre\": false"), "{fiche}");
    // Fichier hostile (trop gros) : supprimé, rien d'envoyé.
    std::fs::write(a.config.etat.join(secours::DEPOT), vec![b'x'; 20_000]).unwrap();
    a.cycle();
    assert!(!a.config.etat.join(secours::DEPOT).exists());
}
