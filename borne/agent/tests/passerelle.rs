//! Agent contre une VRAIE passerelle (en cours de processus) et une PKI de TEST générée par
//! `serveur/pki/racine-test.sh` (openssl requis) : enrôlement, validation, battement visible
//! dans la supervision, renouvellement à mi-vie, mode dégradé, révocation, CA non épinglée.

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use barbacane_agent::coffre::CoffreFichier;
use barbacane_agent::config::Config as ConfigAgent;
use barbacane_agent::{Agent, EtatPublic, Mode, validite};
use barbacane_passerelle::admin::Admin;
use barbacane_passerelle::maj::EtatMajBorne;
use barbacane_passerelle::outils::maintenant;
use barbacane_passerelle::registre::Motif;
use barbacane_passerelle::{Config, Passerelle, servir, servir_enrolement};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

const JOUR: u64 = 24 * 3600;

struct Banc {
    dossier: tempfile::TempDir,
    pki: PathBuf,
    config: Config,
    admin: Admin,
}

fn banc() -> Banc {
    let dossier = tempfile::tempdir().unwrap();
    let pki = dossier.path().join("pki");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../serveur/pki/racine-test.sh");
    let sortie = Command::new(script).arg(&pki).output().unwrap();
    assert!(
        sortie.status.success(),
        "racine-test.sh : {}",
        String::from_utf8_lossy(&sortie.stderr)
    );
    let ecoute_service = TcpListener::bind("127.0.0.1:0").unwrap();
    let ecoute_enrolement = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = Config {
        adresse: "127.0.0.1".parse().unwrap(),
        port: ecoute_service.local_addr().unwrap().port(),
        port_enrolement: ecoute_enrolement.local_addr().unwrap().port(),
        chaine_serveur: pki.join("serveur/chaine.pem"),
        cle_serveur: Some(pki.join("serveur/cle.pem")),
        ca_bornes: pki.join("ca-bornes/cert.pem"),
        cle_ca_bornes: Some(pki.join("ca-bornes/cle.pem")),
        cles: None,
        mode: barbacane_passerelle::Mode::Test,
        racine: None,
        crl_bornes: pki.join("ca-bornes/crl.pem"),
        registre: dossier.path().join("registre"),
    };
    let p = Passerelle::nouvelle(config.clone()).unwrap();
    let p2 = p.clone();
    std::thread::spawn(move || servir(ecoute_service, p));
    std::thread::spawn(move || servir_enrolement(ecoute_enrolement, p2));
    Banc {
        admin: Admin::ouvrir(config.clone()).unwrap(),
        dossier,
        pki,
        config,
    }
}

fn empreinte(chemin: &Path) -> String {
    let ca = CertificateDer::from_pem_file(chemin).unwrap();
    hex::encode(ring::digest::digest(&ring::digest::SHA256, &ca))
}

/// Configuration de l'agent ; `ca` : la CA épinglée dans « l'ISO ».
fn config_agent(b: &Banc, ca: &Path, port_service: u16) -> ConfigAgent {
    let etat = b.dossier.path().join("agent");
    let texte = format!(
        "adresse = \"127.0.0.1\"\nport_enrolement = {}\nport_service = {port_service}\nca_serveur = \"{}\"\nempreinte_ca_serveur = \"{}\"\netat = \"{}\"\nexecution = \"{}\"\n",
        b.config.port_enrolement,
        ca.display(),
        empreinte(ca),
        etat.display(),
        b.dossier.path().join("run").display(),
    );
    ConfigAgent::analyser(&texte).unwrap()
}

fn agent(b: &Banc) -> Agent<CoffreFichier> {
    let c = config_agent(b, &b.pki.join("ca-serveur/cert.pem"), b.config.port);
    let coffre = CoffreFichier::nouveau(&c.etat);
    let mut a = Agent::nouveau(c, coffre).unwrap();
    // Base antivirale du jour : ne pas dépendre du ClamAV de la machine qui lance le test.
    a.signatures = b.dossier.path().join("signatures");
    std::fs::create_dir_all(&a.signatures).unwrap();
    std::fs::write(a.signatures.join("daily.cvd"), "").unwrap();
    a
}

fn deposer_jeton(b: &Banc, a: &Agent<CoffreFichier>) {
    let j = b.admin.creer_jeton("site-1", maintenant()).unwrap();
    std::fs::write(a.config.etat.join("jeton"), format!("{}\n", j.formater())).unwrap();
}

fn etat_publie(a: &Agent<CoffreFichier>) -> EtatPublic {
    serde_json::from_slice(&std::fs::read(a.config.execution.join("etat.json")).unwrap()).unwrap()
}

/// Jeton, demande, validation (à l'heure `t`, empreinte retapée), installation. Renvoie l'uuid.
fn enroler(b: &Banc, a: &mut Agent<CoffreFichier>, t: u64) -> String {
    deposer_jeton(b, a);
    a.cycle();
    assert_eq!(a.etat.mode, Mode::AttenteValidation, "{}", a.etat.message);
    assert!(
        !a.config.etat.join("jeton").exists(),
        "jeton consommé après le dépôt"
    );
    let empreinte = a.etat.empreinte.clone().unwrap();
    assert_eq!(
        etat_publie(a).empreinte.as_deref(),
        Some(empreinte.as_str())
    );
    // Pas de certificat tant que l'administrateur n'a pas validé.
    a.cycle();
    assert_eq!(a.etat.mode, Mode::AttenteValidation);
    let demandes = b.admin.demandes(maintenant()).unwrap();
    let d = demandes.iter().find(|d| d.empreinte == empreinte).unwrap();
    let uuid = b
        .admin
        .valider(&d.id, &empreinte, Some("borne-agent"), t)
        .unwrap();
    assert_eq!(a.cycle(), Duration::ZERO, "{}", a.etat.message);
    uuid
}

#[test]
fn enrolement_battement_supervision_revocation() {
    let b = banc();
    let mut a = agent(&b);
    a.cycle();
    assert_eq!(a.etat.mode, Mode::NonEnrolee);
    let uuid = enroler(&b, &mut a, maintenant());
    let mode = std::fs::metadata(a.config.etat.join("cle.pem"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "clé privée 0600");
    assert!(!a.config.etat.join("cle-attente.pem").exists());

    // Battement accepté et visible dans la supervision.
    let attente = a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    assert_eq!(attente, Duration::from_secs(60));
    assert_eq!(etat_publie(&a).mode, Mode::Connectee);
    let l = b.admin.supervision(maintenant()).unwrap();
    let l = l.iter().find(|l| l.uuid == uuid).unwrap();
    assert!(l.active && l.derniere_vue.is_some(), "battement enregistré");
    assert_eq!(
        l.version_logiciel.as_deref(),
        Some(barbacane_agent::VERSION_LOGICIEL)
    );
    assert!(l.alertes.is_empty(), "{:?}", l.alertes);

    // Révocation : l'agent passe en « refusée » proprement, ne panique pas, ne reboucle pas.
    b.admin.revoquer(&uuid, Motif::Volee, maintenant()).unwrap();
    assert_eq!(a.cycle(), barbacane_agent::PERIODE_JETON);
    assert_eq!(a.etat.mode, Mode::Refusee, "{}", a.etat.message);
    a.cycle();
    assert_eq!(etat_publie(&a).mode, Mode::Refusee);
    // Agent redémarré : reste refusé.
    let mut a = agent(&b);
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Refusee);

    // Nouvel enrôlement décidé par l'administrateur : nouvelle clé, nouvelle identité.
    let uuid2 = enroler(&b, &mut a, maintenant());
    assert_ne!(uuid, uuid2);
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
}

#[test]
fn renouvellement_a_mi_vie() {
    let b = banc();
    let mut a = agent(&b);
    // Validée il y a 50 jours : au-delà de la mi-vie d'un certificat de 90 jours.
    enroler(&b, &mut a, maintenant() - 50 * JOUR);
    let lire_fin = |a: &Agent<CoffreFichier>| {
        let pem = std::fs::read(a.config.etat.join("chaine.pem")).unwrap();
        let c = CertificateDer::pem_slice_iter(&pem)
            .next()
            .unwrap()
            .unwrap();
        validite(&c).unwrap().1
    };
    let avant = lire_fin(&a);
    assert!(avant < maintenant() + 41 * JOUR);
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    let apres = lire_fin(&a);
    assert!(
        apres > maintenant() + 89 * JOUR,
        "nouveau certificat de 90 jours"
    );
    assert!(!a.config.etat.join("cle-nouvelle.pem").exists());
    // Le nouveau certificat sert ; l'ancien est alors remplacé (CRL) sans gêner l'agent.
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    assert_eq!(lire_fin(&a), apres, "pas de second renouvellement");
}

#[test]
fn serveur_absent_mode_degrade_puis_reprise() {
    let b = banc();
    let mut a = agent(&b);
    enroler(&b, &mut a, maintenant());
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee);
    // Serveur « éteint » : un port où plus rien n'écoute.
    let ferme = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let c = config_agent(&b, &b.pki.join("ca-serveur/cert.pem"), ferme);
    let mut hors = Agent::nouveau(c.clone(), CoffreFichier::nouveau(&c.etat)).unwrap();
    let d1 = hors.cycle();
    assert_eq!(hors.etat.mode, Mode::Degradee, "{}", hors.etat.message);
    let d2 = hors.cycle();
    assert!(d2 > d1, "essais espacés ({d1:?} puis {d2:?})");
    for _ in 0..20 {
        assert!(hors.cycle() <= Duration::from_secs(300));
    }
    assert_eq!(etat_publie(&hors).mode, Mode::Degradee);
    assert!(hors.file().is_empty());
    // Identité intacte : le serveur revient, la liaison reprend.
    let mut a = agent(&b);
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
}

#[test]
fn ca_non_epinglee_aucun_echange() {
    let b = banc();
    // « ISO » d'un autre serveur : CA épinglée = CA bornes (le certificat du serveur n'en
    // descend pas). La demande n'est jamais envoyée, le jeton est conservé.
    let c = config_agent(&b, &b.pki.join("ca-bornes/cert.pem"), b.config.port);
    let mut a = Agent::nouveau(c.clone(), CoffreFichier::nouveau(&c.etat)).unwrap();
    deposer_jeton(&b, &a);
    a.cycle();
    assert_eq!(a.etat.mode, Mode::NonEnrolee);
    assert!(
        a.etat.message.contains("NON authentifié"),
        "{}",
        a.etat.message
    );
    assert!(a.config.etat.join("jeton").exists(), "jeton conservé");
    assert!(b.admin.demandes(maintenant()).unwrap().is_empty());
    // Fichier de CA remplacé (empreinte ne correspondant plus) : l'agent refuse de démarrer.
    let mut c2 = c.clone();
    c2.empreinte_ca_serveur = empreinte(&b.pki.join("ca-serveur/cert.pem"));
    assert!(Agent::nouveau(c2.clone(), CoffreFichier::nouveau(&c2.etat)).is_err());
}

#[test]
fn jeton_d_un_autre_port_ou_mal_forme_supprime() {
    let b = banc();
    let mut a = agent(&b);
    let autre = barbacane_protocole::Jeton::nouveau(1, &[7; 16]).formater();
    std::fs::write(a.config.etat.join("jeton"), autre).unwrap();
    a.cycle();
    assert!(!a.config.etat.join("jeton").exists());
    assert!(a.etat.message.contains("port"), "{}", a.etat.message);
    std::fs::write(a.config.etat.join("jeton"), "n'importe quoi").unwrap();
    a.cycle();
    assert!(!a.config.etat.join("jeton").exists());
    assert_eq!(a.etat.mode, Mode::NonEnrolee);
}

// ───────────── Mises à jour relayées par le serveur (§9 du protocole) ─────────────

fn executer(c: &mut Command) {
    let s = c.output().unwrap();
    assert!(
        s.status.success(),
        "{c:?} : {}{}",
        String::from_utf8_lossy(&s.stdout),
        String::from_utf8_lossy(&s.stderr)
    );
}

/// Clé minisign jetable, plancher 100 et paquet `n` déposé puis diffusé (vrais scripts de
/// préparation, comme `serveur/passerelle/tests/maj.rs`). Renvoie le `.bcu` d'origine.
fn diffuser(b: &Banc, n: u64) -> PathBuf {
    let racine = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let d = b.dossier.path().join("maj-prep");
    if !d.exists() {
        std::fs::create_dir_all(&d).unwrap();
        executer(
            Command::new("minisign")
                .args(["-G", "-W", "-p"])
                .arg(d.join("bornes.pub"))
                .arg("-s")
                .arg(d.join("bornes.key")),
        );
        std::fs::copy(d.join("bornes.pub"), b.admin.maj.chemin_cle()).unwrap();
        executer(
            Command::new(racine.join("serveur/maj/barbacane-plancher-prepare"))
                .arg("--cle")
                .arg(d.join("bornes.key"))
                .args(["--version-min", "100", "--sortie"])
                .arg(d.join("plancher")),
        );
        b.admin
            .maj_plancher(&d.join("plancher/plancher.json"))
            .unwrap();
    }
    let liste = d.join("images.sha256");
    std::fs::write(&liste, format!("{}  essai.iso\n", "ab".repeat(32))).unwrap();
    executer(
        Command::new(racine.join("borne/update/barbacane-update-prepare"))
            .arg("--cle")
            .arg(d.join("bornes.key"))
            .arg("--sortie")
            .arg(d.join("sortie"))
            .args([
                "--version",
                &n.to_string(),
                "--sans-clamav",
                "--images-officielles",
            ])
            .arg(&liste),
    );
    let bcu = d.join("sortie").join(format!("barbacane-maj-{n}.bcu"));
    b.admin.maj_deposer(&bcu).unwrap();
    b.admin.maj_diffuser(n).unwrap();
    bcu
}

fn suivi(b: &Banc, uuid: &str) -> Option<EtatMajBorne> {
    b.admin.maj_etat().unwrap().bornes.get(uuid).map(|s| s.etat)
}

#[test]
fn mise_a_jour_telechargee_deposee_rapportee_jamais_appliquee() {
    let b = banc();
    let mut a = agent(&b);
    let uuid = enroler(&b, &mut a, maintenant());
    let bcu = diffuser(&b, 200);
    let maj = a.config.etat.join("maj");

    // Battement : proposition, téléchargement mTLS, empreinte conforme, dépôt pour admind.
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    assert_eq!(
        std::fs::read(maj.join("barbacane-maj-200.bcu")).unwrap(),
        std::fs::read(&bcu).unwrap(),
        "paquet reçu identique"
    );
    assert_eq!(
        std::fs::read_to_string(maj.join("barbacane-maj-200.bcu.minisig")).unwrap(),
        std::fs::read_to_string(format!("{}.minisig", bcu.display())).unwrap()
    );
    assert!(maj.join("annonce.json").is_file());
    let e = etat_publie(&a).mise_a_jour.unwrap();
    assert!(e.prete && !e.rapport_en_attente && e.version_maj == 200);
    assert_eq!(suivi(&b, &uuid), Some(EtatMajBorne::Telechargee));
    // Rien d'appliqué par l'agent ; pas de second téléchargement au battement suivant.
    let avant = std::fs::metadata(maj.join("barbacane-maj-200.bcu"))
        .unwrap()
        .modified()
        .unwrap();
    std::thread::sleep(Duration::from_millis(20));
    a.cycle();
    assert_eq!(
        std::fs::metadata(maj.join("barbacane-maj-200.bcu"))
            .unwrap()
            .modified()
            .unwrap(),
        avant
    );

    // admind rend le résultat (application décidée par l'administrateur) → rapport au serveur.
    std::fs::write(
        maj.join("resultat.json"),
        r#"{"version_maj":200,"resultat":"appliquee"}"#,
    )
    .unwrap();
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    assert_eq!(suivi(&b, &uuid), Some(EtatMajBorne::Appliquee));
    assert_eq!(std::fs::read_dir(&maj).unwrap().count(), 0, "dossier soldé");
    // Le paquet tout juste appliqué n'est pas redemandé (refus du serveur, sinon).
    assert_eq!(a.etat.message, "liaison avec le serveur établie");
    assert_eq!(etat_publie(&a).mise_a_jour, None);
    // Plus proposée : plus rien n'est téléchargé.
    a.cycle();
    assert_eq!(std::fs::read_dir(&maj).unwrap().count(), 0);

    // Résultat d'une version, autre version proposée au même battement : elle est bien téléchargée.
    diffuser(&b, 201);
    std::fs::write(
        maj.join("resultat.json"),
        r#"{"version_maj":200,"resultat":"appliquee"}"#,
    )
    .unwrap();
    a.cycle();
    assert!(maj.join("barbacane-maj-201.bcu").is_file());
    assert!(!maj.join("resultat.json").exists());
    assert_eq!(suivi(&b, &uuid), Some(EtatMajBorne::Telechargee));
}

#[test]
fn paquet_altere_sur_le_serveur_ecarte() {
    let b = banc();
    let mut a = agent(&b);
    let uuid = enroler(&b, &mut a, maintenant());
    diffuser(&b, 200);
    // Paquet modifié sur le serveur après le dépôt (empreinte annoncée = celle du dépôt).
    let stocke = b.config.registre.join("maj/paquets/barbacane-maj-200.bcu");
    let mut o = std::fs::read(&stocke).unwrap();
    let n = o.len();
    o[n / 2] ^= 1;
    std::fs::write(&stocke, o).unwrap();
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee);
    assert!(a.etat.message.contains("empreinte"), "{}", a.etat.message);
    let maj = a.config.etat.join("maj");
    assert!(!maj.join("annonce.json").exists());
    assert!(!maj.join("barbacane-maj-200.bcu").exists());
    assert!(!maj.join(".reception").exists());
    assert_eq!(etat_publie(&a).mise_a_jour, None);
    let _ = uuid;
}

/// Rapport de passage tel qu'admind le dépose (aucun nom de fichier).
fn passage(id: &str) -> Vec<u8> {
    use barbacane_protocole::passage::{FichierPassage, RapportPassage, Verdict};
    barbacane_protocole::encoder(&RapportPassage {
        version: barbacane_protocole::VERSION,
        id: id.into(),
        horodatage: maintenant(),
        verdict: Verdict::Sain,
        support: "d".repeat(64),
        partie: 1,
        parties: 1,
        fichiers: vec![FichierPassage {
            taille: 3,
            sha256: "e".repeat(64),
            verdict: Verdict::Sain,
        }],
    })
    .unwrap()
}

#[test]
fn rapports_de_passage_envoyes_rejoues_retires_apres_200() {
    use barbacane_passerelle::passages::Passages;
    let b = banc();
    let mut a = agent(&b);
    let uuid = enroler(&b, &mut a, maintenant());
    const ID1: &str = "1c6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11";
    const ID2: &str = "2c6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11";
    assert!(
        a.file()
            .ajouter(&format!("0001-{ID1}-0001"), &passage(ID1))
            .unwrap()
    );
    // Coupure : serveur injoignable → rien n'est retiré.
    let ferme = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let c = config_agent(&b, &b.pki.join("ca-serveur/cert.pem"), ferme);
    let mut hors = Agent::nouveau(c.clone(), CoffreFichier::nouveau(&c.etat)).unwrap();
    hors.cycle();
    assert_eq!(hors.etat.mode, Mode::Degradee);
    assert_eq!((hors.file().len(), hors.etat.rapports_en_attente), (1, 1));
    // Retour du serveur : envoyé puis retiré après 200.
    let mut a = agent(&b);
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    assert!(a.file().is_empty(), "{}", a.etat.message);
    let p = Passages::ouvrir(&b.admin.stockage).unwrap();
    assert_eq!(p.derniers(10).unwrap().len(), 1);
    assert_eq!(p.derniers(10).unwrap()[0].borne, uuid);
    // Rejeu (accusé perdu avant le retrait) : 200, pas de doublon côté serveur.
    assert!(
        a.file()
            .ajouter(&format!("0002-{ID1}-0001"), &passage(ID1))
            .unwrap()
    );
    // Élément non conforme au schéma (nom ajouté) : mis de côté, jamais envoyé.
    let mut v: serde_json::Value = serde_json::from_slice(&passage(ID2)).unwrap();
    v["fichiers"][0]["nom"] = "secret.docx".into();
    assert!(
        a.file()
            .ajouter(
                &format!("0003-{ID2}-0001"),
                &serde_json::to_vec(&v).unwrap()
            )
            .unwrap()
    );
    assert_eq!(a.transmettre_passages().unwrap(), 1);
    assert!(a.file().is_empty());
    assert_eq!(p.derniers(10).unwrap().len(), 1, "idempotent");
    assert!(
        a.config
            .etat
            .join(format!("rejet-0003-{ID2}-0001.json"))
            .exists()
    );
    let audit = String::from_utf8(b.admin.stockage.journal_audit().lire().unwrap()).unwrap();
    assert_eq!(audit.matches("\"rapport_passage\"").count(), 1);
    assert!(!audit.contains("secret"));
}

#[test]
fn file_pleine_borne_hors_service() {
    let b = banc();
    let mut c = config_agent(&b, &b.pki.join("ca-serveur/cert.pem"), 1);
    c.file_max = 1;
    let a = Agent::nouveau(c.clone(), CoffreFichier::nouveau(&c.etat)).unwrap();
    const ID: &str = "1c6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11";
    assert!(
        a.file()
            .ajouter(&format!("0001-{ID}-0001"), &passage(ID))
            .unwrap()
    );
    assert!(a.file().pleine());
    assert!(
        !a.file()
            .ajouter(&format!("0002-{ID}-0001"), &passage(ID))
            .unwrap()
    );
}

// ───────────────────── Utilisateurs et clés USB (serveur-utilisateurs.md §4) ─────────────────

use barbacane_agent::utilisateurs::{POLITIQUE, Relais, politique_enregistree};
use barbacane_passerelle::utilisateurs::Utilisateurs;
use barbacane_protocole::utilisateurs::{
    DecisionUtilisateur, EntreeNonEnrolees, ModeUtilisateurs, ReponseVerification, Sens,
};

fn relais(a: &Agent<CoffreFichier>) -> Relais<CoffreFichier> {
    Relais::nouveau(&a.config, CoffreFichier::nouveau(&a.config.etat)).unwrap()
}

fn relayer(r: &Relais<CoffreFichier>, req: serde_json::Value) -> ReponseVerification {
    let o = r.traiter(&serde_json::to_vec(&req).unwrap());
    serde_json::from_slice(&o).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&o)))
}

/// Aucun fichier sous `dossier` ne contient `motif`.
fn absent_partout(dossier: &Path, motif: &str) {
    for e in std::fs::read_dir(dossier).unwrap().flatten() {
        let p = e.path();
        let m = std::fs::symlink_metadata(&p).unwrap();
        if m.is_dir() {
            absent_partout(&p, motif);
        } else if m.is_file() {
            let o = std::fs::read(&p).unwrap();
            assert!(
                !o.windows(motif.len()).any(|w| w == motif.as_bytes()),
                "{motif} trouvé dans {}",
                p.display()
            );
        }
    }
}

#[test]
fn politique_et_mode_aucun() {
    let b = banc();
    let mut a = agent(&b);
    enroler(&b, &mut a, maintenant());
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    let p = politique_enregistree(&a.config.etat).expect("politique téléchargée");
    assert_eq!(p.mode, ModeUtilisateurs::Aucun, "défaut D13");
    // Mode Aucun : toute vérification est refusée par le serveur.
    let r = relayer(
        &relais(&a),
        serde_json::json!({"op":"verification","identifiant":"x"}),
    );
    assert_eq!(r.decision, DecisionUtilisateur::Refusee);

    // Clé non enrôlée refusée selon la politique ; sortie vers la clé enrôlée seulement.
    let u = Utilisateurs::ouvrir(&b.admin.stockage).unwrap();
    let t = maintenant();
    u.definir_entree("site-1", EntreeNonEnrolees::Interdite, "web:alice", t)
        .unwrap();
    u.enroler_cle(
        "0781",
        "4C530001",
        "SOC",
        Some("site-1"),
        true,
        true,
        "web:alice",
        t,
    )
    .unwrap();
    a.cycle();
    let p2 = politique_enregistree(&a.config.etat).unwrap();
    assert!(p2.version_politique > p.version_politique);
    assert!(!p2.autorise("1234", "INCONNUE", Sens::Entree));
    assert!(!p2.autorise("1234", "INCONNUE", Sens::Sortie));
    assert!(p2.autorise("0781", "4c530001", Sens::Entree));
    assert!(p2.autorise("0781", "4c530001", Sens::Sortie));
    // Serveur injoignable ensuite : la dernière politique reste.
    assert!(a.config.etat.join(POLITIQUE).exists());
}

#[test]
fn pin_faux_refuse_verrouillage_pin_jamais_ecrit() {
    let b = banc();
    let mut a = agent(&b);
    enroler(&b, &mut a, maintenant());
    a.cycle();
    let u = Utilisateurs::ouvrir(&b.admin.stockage).unwrap();
    let t = maintenant();
    u.importer(&["j.dupont".into()], "annuaire", "web:alice", t)
        .unwrap();
    u.definir_mode(
        "site-1",
        ModeUtilisateurs::Authentification,
        false,
        "web:alice",
        t,
    )
    .unwrap();
    a.cycle();
    assert_eq!(
        politique_enregistree(&a.config.etat).unwrap().mode,
        ModeUtilisateurs::Authentification
    );
    let pin = u.reinitialiser_pin("j.dupont", "web:alice", t).unwrap();
    let r = relais(&a);
    let v = |pin: &str| {
        relayer(
            &r,
            serde_json::json!({"op":"verification","identifiant":"j.dupont","pin":pin}),
        )
    };
    assert_eq!(v(&pin).decision, DecisionUtilisateur::PinAChanger);
    let nouveau = "48291637";
    let c = relayer(
        &r,
        serde_json::json!({"op":"pin","identifiant":"j.dupont","pin":pin,"nouveau_pin":nouveau}),
    );
    assert_eq!(c.decision, DecisionUtilisateur::Acceptee);
    let ok = v(nouveau);
    assert_eq!(ok.decision, DecisionUtilisateur::Acceptee);
    assert!(ok.session.is_some());
    // PIN faux → refus ; 5 échecs → compte verrouillé (bon PIN refusé), borne bloquée.
    for _ in 0..5 {
        assert_eq!(v("11223344").decision, DecisionUtilisateur::Refusee);
    }
    let bloque = v(nouveau);
    assert_eq!(bloque.decision, DecisionUtilisateur::Refusee);
    assert!(
        bloque.attente_s.is_some_and(|s| s > 0),
        "borne bloquée annoncée"
    );
    // Requête mal formée : refus local, rien n'est envoyé.
    let o = r.traiter(br#"{"op":"verification","identifiant":"j.dupont","pin":"12"}"#);
    assert!(String::from_utf8_lossy(&o).contains("erreur"));
    // Par la vraie socket aussi.
    let exec = a.config.execution.clone();
    let r2 = relais(&a);
    std::thread::spawn(move || r2.servir(&exec));
    let sock = a
        .config
        .execution
        .join(barbacane_agent::utilisateurs::RELAIS);
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    use std::io::{BufRead, Write};
    let mut s = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    s.write_all(b"{\"op\":\"verification\",\"identifiant\":\"j.dupont\",\"pin\":\"11223344\"}\n")
        .unwrap();
    let mut l = String::new();
    std::io::BufReader::new(s).read_line(&mut l).unwrap();
    assert!(l.contains("\"refusee\""), "{l}");
    let m = std::fs::metadata(&sock).unwrap().permissions().mode();
    assert_eq!(m & 0o777, 0o600, "socket réservée à l'agent et à root");
    // Aucun PIN dans aucun fichier (agent, registre, audit).
    for p in [pin.as_str(), nouveau, "11223344"] {
        absent_partout(b.dossier.path(), p);
    }
}

/// v2.5.0 : réinstallation d'une borne (passage au disque chiffré) SANS perte de l'enrôlement :
/// la nouvelle installation (nouvelle clé, nouveau jeton du même site) remplace le certificat de
/// la borne ; uuid, nom et site sont gardés ; l'ancienne installation est refusée.
#[test]
fn reinstallation_garde_l_enrolement() {
    let b = banc();
    let mut ancienne = agent(&b);
    let uuid = enroler(&b, &mut ancienne, maintenant());
    ancienne.cycle();
    assert_eq!(
        ancienne.etat.mode,
        Mode::Connectee,
        "{}",
        ancienne.etat.message
    );
    let serie_avant = b.admin.stockage.lire().unwrap().bornes[0].serie.clone();
    // Nouvelle installation : autre dossier d'état (disque effacé), nouvelle clé.
    let mut c = config_agent(&b, &b.pki.join("ca-serveur/cert.pem"), b.config.port);
    c.etat = b.dossier.path().join("agent-reinstallee");
    let coffre = CoffreFichier::nouveau(&c.etat);
    let mut nouvelle = Agent::nouveau(c, coffre).unwrap();
    deposer_jeton(&b, &nouvelle);
    nouvelle.cycle();
    assert_eq!(
        nouvelle.etat.mode,
        Mode::AttenteValidation,
        "{}",
        nouvelle.etat.message
    );
    let e = nouvelle.etat.empreinte.clone().unwrap();
    let d = b.admin.demandes(maintenant()).unwrap();
    let id = d.iter().find(|d| d.empreinte == e).unwrap().id.clone();
    // Mauvaise empreinte ou borne inconnue : refus, rien ne change.
    assert!(
        b.admin
            .valider_remplacement(&id, &"0".repeat(64), &uuid, maintenant())
            .is_err()
    );
    assert!(
        b.admin
            .valider_remplacement(
                &id,
                &e,
                "0b6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11",
                maintenant()
            )
            .is_err()
    );
    // Clé de secours de l'ancien disque : elle n'ouvrira pas le nouveau, la Console ne la propose plus.
    let secours = barbacane_passerelle::secours::Secours::ouvrir(&b.admin.stockage).unwrap();
    let depot = barbacane_agent::secours::depot_non_chiffre(5);
    secours.recevoir(&uuid, &depot, "passerelle", 5).unwrap();
    b.admin
        .valider_remplacement(&id, &e, &uuid, maintenant())
        .unwrap();
    assert!(secours.fiche(&uuid).unwrap().is_none());
    assert_eq!(
        nouvelle.cycle(),
        Duration::ZERO,
        "{}",
        nouvelle.etat.message
    );
    nouvelle.cycle();
    assert_eq!(
        nouvelle.etat.mode,
        Mode::Connectee,
        "{}",
        nouvelle.etat.message
    );
    let reg = b.admin.stockage.lire().unwrap();
    assert_eq!(reg.bornes.len(), 1, "même borne, aucune nouvelle identité");
    let borne = &reg.bornes[0];
    assert_eq!(
        (borne.uuid.as_str(), borne.nom.as_str()),
        (uuid.as_str(), "borne-agent")
    );
    assert_ne!(borne.serie, serie_avant);
    assert!(
        reg.revocations
            .iter()
            .any(|r| r.serie == serie_avant && r.motif == Motif::Remplace),
        "ancien certificat révoqué (remplacé)"
    );
    let audit = std::fs::read_to_string(b.config.registre.join("audit.jsonl")).unwrap();
    assert!(audit.contains(&format!("reinstallation:{uuid}")));
    // L'ancienne installation n'est plus admise.
    ancienne.cycle();
    assert_eq!(
        ancienne.etat.mode,
        Mode::Refusee,
        "{}",
        ancienne.etat.message
    );
}

/// v2.6.0 : cache des PIN d'administration distribué à la borne (empreintes poivrées, jamais un
/// PIN), révocation propagée au battement suivant, événements d'administration nominatifs
/// inscrits au journal d'audit du serveur, rejeu sans doublon.
#[test]
fn pins_administrateurs_et_evenements() {
    use barbacane_passerelle::pins_admin::{EntreeExport, ExportPins, ecrire_export};
    use barbacane_passerelle::utilisateurs::Utilisateurs;
    use barbacane_protocole::administration::{
        EvenementAdministration, ResultatAction, decoder_entree, empreinte_pin,
    };
    let b = banc();
    let mut a = agent(&b);
    let uuid = enroler(&b, &mut a, maintenant());
    // Serveur sans liste publiée (migré, aucun PIN) : cache vide, version 0.
    a.cycle();
    let c0 = barbacane_agent::pins::enregistre(&a.config.etat).unwrap();
    assert!(c0.entrees.is_empty() && c0.version_cache == 0);
    let reg = b.dossier.path().join("registre");
    std::fs::create_dir_all(reg.join("administrateurs")).unwrap();
    let poivre = Utilisateurs::ouvrir(&b.admin.stockage)
        .unwrap()
        .poivre_pins_bornes()
        .unwrap();
    let sel = [7u8; 16];
    let entree = |id: &str| EntreeExport {
        identifiant: id.into(),
        sel: hex::encode(sel),
        empreinte: hex::encode(empreinte_pin(&poivre, &sel, "502817").unwrap()),
        defini_le: 1,
        certificat_expire_le: None,
    };
    ecrire_export(
        &reg,
        &ExportPins {
            version: 1,
            version_cache: 5,
            entrees: vec![entree("alice"), entree("bob")],
        },
    )
    .unwrap();
    a.cycle();
    let c1 = barbacane_agent::pins::enregistre(&a.config.etat).unwrap();
    assert_eq!(c1.version_cache, 5);
    let e = c1.entree("alice").unwrap();
    // La borne vérifie le PIN avec le poivre reçu, sans jamais connaître le PIN.
    let (s, h) = decoder_entree(e).unwrap();
    assert_eq!(
        empreinte_pin(&c1.poivre().unwrap(), &s, "502817").unwrap(),
        h
    );
    assert_ne!(
        empreinte_pin(&c1.poivre().unwrap(), &s, "502818").unwrap(),
        h
    );
    let brut = std::fs::read_to_string(a.config.etat.join(barbacane_agent::pins::FICHIER)).unwrap();
    assert!(!brut.contains("502817"));
    // Révocation de bob : propagée au cycle suivant.
    ecrire_export(
        &reg,
        &ExportPins {
            version: 1,
            version_cache: 6,
            entrees: vec![entree("alice")],
        },
    )
    .unwrap();
    a.cycle();
    let c2 = barbacane_agent::pins::enregistre(&a.config.etat).unwrap();
    assert!(c2.version_cache == 6 && c2.entree("bob").is_none());
    // Événement d'administration déposé (comme admind) : journal d'audit nominatif.
    const ID: &str = "3c6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11";
    let ev = EvenementAdministration {
        version: barbacane_protocole::VERSION,
        id: ID.into(),
        horodatage: maintenant(),
        administrateur: "alice".into(),
        action: "set_limits".into(),
        resultat: ResultatAction::Reussite,
    };
    let o = barbacane_protocole::encoder(&ev).unwrap();
    std::fs::write(a.config.etat.join(format!("admin-0001-{ID}.json")), &o).unwrap();
    std::fs::write(a.config.etat.join(format!("admin-0002-{ID}.json")), &o).unwrap();
    std::fs::write(a.config.etat.join("admin-0003-x.json"), b"{\"pin\":\"1\"}").unwrap();
    assert_eq!(a.transmettre_evenements().unwrap(), 2);
    assert!(a.config.etat.join("rejet-admin-0003-x.json").exists());
    let audit = String::from_utf8(b.admin.stockage.journal_audit().lire().unwrap()).unwrap();
    assert_eq!(
        audit.matches("\"administration_borne\"").count(),
        1,
        "rejeu sans doublon"
    );
    assert!(audit.contains(&format!(
        "\"borne\":\"{uuid}\",\"administrateur\":\"alice\",\"action\":\"set_limits\",\"resultat\":\"reussite\""
    )));
}

// ───────────────── v2.15.0 : reconnaissance d'une machine réinstallée ─────────────────────────

/// Puce TPM d'une machine : simulée par une clé, ou vrai TPM logiciel (swtpm) et vrai script
/// `barbacane-machine` si `BARBACANE_ESSAI_TCTI` est réglé (`tests/suite/machine-tpm.sh`).
enum Puce {
    Simulee(Box<ring::signature::EcdsaKeyPair>),
    Tpm(String),
}

/// Machine `n` (0 ou 1) : même numéro, même puce.
fn puce(n: usize) -> Puce {
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
    if let Ok(v) = std::env::var("BARBACANE_ESSAI_TCTI") {
        return Puce::Tpm(v.split(' ').nth(n).unwrap().to_owned());
    }
    let r = ring::rand::SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let doc = EcdsaKeyPair::generate_pkcs8(alg, &r).unwrap();
    Puce::Simulee(Box::new(
        EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &r).unwrap(),
    ))
}

impl Puce {
    /// Rôle du service root `barbacane-machine` : signe la demande de l'agent, s'il y en a une.
    fn repondre(&self, a: &Agent<CoffreFichier>) -> bool {
        let demande = a.config.etat.join("machine-demande");
        let Ok(empreinte) = std::fs::read_to_string(&demande) else {
            return false;
        };
        let sortie = a.machine.parent().unwrap();
        std::fs::create_dir_all(sortie).unwrap();
        match self {
            Puce::Simulee(cle) => {
                use ring::signature::KeyPair;
                let s = cle
                    .sign(
                        &ring::rand::SystemRandom::new(),
                        barbacane_protocole::machine::enonce(&empreinte).as_bytes(),
                    )
                    .unwrap();
                let spki = barbacane_protocole::secours::spki_p256(cle.public_key().as_ref());
                let j = serde_json::json!({"empreinte": empreinte, "cle": hex::encode(spki), "signature": hex::encode(s.as_ref())});
                std::fs::write(&a.machine, j.to_string()).unwrap();
                std::fs::remove_file(demande).unwrap();
            }
            Puce::Tpm(tcti) => {
                let script = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../systeme/machine/barbacane-machine");
                let s = Command::new(script)
                    .env("BARBACANE_DEMANDE", &demande)
                    .env("BARBACANE_SORTIE", sortie)
                    .env("BARBACANE_TCTI", tcti)
                    .status()
                    .unwrap();
                assert!(s.success() && !demande.exists());
            }
        }
        true
    }
}

/// Installation neuve (disque vide) nommée `nom`.
fn installation(b: &Banc, nom: &str) -> Agent<CoffreFichier> {
    let mut c = config_agent(b, &b.pki.join("ca-serveur/cert.pem"), b.config.port);
    c.etat = b.dossier.path().join(nom);
    let coffre = CoffreFichier::nouveau(&c.etat);
    let mut a = Agent::nouveau(c, coffre).unwrap();
    a.machine = b
        .dossier
        .path()
        .join(format!("{nom}-run"))
        .join("machine.json");
    a
}

/// Dépose une demande, avec la preuve de `puce` s'il y en a une. Renvoie (demande, empreinte).
fn demander(b: &Banc, a: &mut Agent<CoffreFichier>, puce: Option<&Puce>) -> (String, String) {
    deposer_jeton(b, a);
    let delai = a.cycle();
    assert!(delai <= Duration::from_secs(5), "première consultation");
    if let Some(p) = puce {
        assert!(p.repondre(a), "l'agent a demandé la preuve");
    }
    a.cycle();
    assert_eq!(a.etat.mode, Mode::AttenteValidation, "{}", a.etat.message);
    let e = a.etat.empreinte.clone().unwrap();
    let d = b.admin.demandes(maintenant()).unwrap();
    let d = d.iter().find(|d| d.empreinte == e).unwrap();
    assert_eq!(d.machine.is_some(), puce.is_some());
    (d.id.clone(), e)
}

fn memes(b: &Banc, id: &str) -> Vec<String> {
    let reg = b.admin.stockage.lire().unwrap();
    let d = reg.demandes.iter().find(|d| d.id == id).unwrap();
    reg.memes_machines(d)
        .iter()
        .map(|b| b.uuid.clone())
        .collect()
}

fn audit(b: &Banc) -> String {
    std::fs::read_to_string(b.config.registre.join("audit.jsonl")).unwrap()
}

fn a_confirmer<T: std::fmt::Debug>(r: anyhow::Result<T>, attendu: &str) {
    let e = r.unwrap_err();
    assert!(
        e.downcast_ref::<barbacane_passerelle::registre::MachineAConfirmer>()
            .is_some()
            && e.to_string().contains(attendu),
        "{e:#}"
    );
}

#[test]
fn machine_reinstallee_reconnue_et_mauvais_choix_refuses() {
    let b = banc();
    let t = maintenant();
    let (m1, m2) = (puce(0), puce(1));
    let mut a = installation(&b, "a");
    let (id, e) = demander(&b, &mut a, Some(&m1));
    assert!(memes(&b, &id).is_empty(), "machine encore inconnue");
    let uuid = b.admin.valider(&id, &e, Some("accueil"), t).unwrap();
    a.cycle();
    a.cycle();
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);

    // Disque effacé, même puce : reconnue ; l'enrôler comme une nouvelle borne est refusé.
    let mut a2 = installation(&b, "a2");
    let (id, e) = demander(&b, &mut a2, Some(&m1));
    assert_eq!(memes(&b, &id), [uuid.as_str()]);
    a_confirmer(b.admin.valider(&id, &e, None, t), "accueil (active");
    // La reconnaissance ne dispense jamais de l'empreinte.
    assert!(
        b.admin
            .valider_remplacement(&id, &"0".repeat(64), &uuid, t)
            .is_err()
    );
    b.admin.valider_remplacement(&id, &e, &uuid, t).unwrap();
    a2.cycle();
    a2.cycle();
    assert_eq!(a2.etat.mode, Mode::Connectee, "{}", a2.etat.message);

    // Autre machine qui se fait passer pour « accueil », avec ou sans preuve : refusé.
    let mut faux = installation(&b, "faux");
    let (id, e) = demander(&b, &mut faux, Some(&m2));
    assert!(memes(&b, &id).is_empty());
    a_confirmer(
        b.admin.valider_remplacement(&id, &e, &uuid, t),
        "n'est PAS celle",
    );
    let mut muet = installation(&b, "muet");
    let (id2, e2) = demander(&b, &mut muet, None);
    a_confirmer(
        b.admin.valider_remplacement(&id2, &e2, &uuid, t),
        "rien ne prouve",
    );
    let reg = b.admin.stockage.lire().unwrap();
    assert_eq!(reg.bornes.len(), 1, "aucun refus n'a rien changé");
    a2.cycle();
    assert_eq!(a2.etat.mode, Mode::Connectee, "l'ancienne reste admise");
    assert!(!audit(&b).contains("machine-verifiee-sur-place"));

    // Carte mère changée : possible après confirmation, tracée ; la nouvelle machine est notée.
    let mut admin = Admin::ouvrir(b.config.clone()).unwrap();
    admin.machine_verifiee = true;
    admin.valider_remplacement(&id, &e, &uuid, t).unwrap();
    assert!(audit(&b).contains(&format!("machine-verifiee-sur-place:{id}")));
    let mut suite = installation(&b, "suite");
    let (id, e) = demander(&b, &mut suite, Some(&m2));
    assert_eq!(memes(&b, &id), [uuid.as_str()]);

    // Machine d'une borne révoquée : jamais réadmise sans confirmation.
    b.admin.revoquer(&uuid, Motif::Volee, t).unwrap();
    a_confirmer(b.admin.valider(&id, &e, None, t), "RÉVOQUÉE");
    assert!(
        admin.valider_remplacement(&id, &e, &uuid, t).is_err(),
        "une borne révoquée ne se remplace pas, même confirmée"
    );
    admin
        .valider(&id, &e, Some("accueil-2"), t)
        .expect("confirmée : nouvelle borne");
}

/// Borne enrôlée avant la 2.15.0 : sa machine est notée au premier battement, puis ne change plus
/// toute seule. Le renouvellement du certificat et un redémarrage ne changent rien.
#[test]
fn machine_d_une_borne_deja_enrolee() {
    let b = banc();
    let (m1, m2) = (puce(0), puce(1));
    let mut a = installation(&b, "a");
    let (id, e) = demander(&b, &mut a, None);
    let uuid = b.admin.valider(&id, &e, None, maintenant()).unwrap();
    let machine = |b: &Banc| b.admin.stockage.lire().unwrap().bornes[0].machine.clone();
    a.cycle();
    a.cycle();
    assert_eq!(
        machine(&b),
        None,
        "aucune puce : la borne fonctionne quand même"
    );
    assert_eq!(a.etat.mode, Mode::Connectee, "{}", a.etat.message);
    assert!(m1.repondre(&a));
    a.cycle();
    let connue = machine(&b).expect("machine notée");
    a.cycle();
    assert!(!m1.repondre(&a), "une seule signature");

    // Identité copiée sur une autre machine : la machine connue reste, l'écart est audité.
    let mut copie = installation(&b, "a");
    copie.machine = b.dossier.path().join("copie-run/machine.json");
    copie.cycle();
    assert!(m2.repondre(&copie));
    copie.cycle();
    assert_eq!(machine(&b), Some(connue));
    assert!(audit(&b).contains(&format!("machine-differente:{uuid}")));

    // Réponse illisible : signalée au journal de l'agent, la liaison continue.
    let mut c = installation(&b, "a");
    c.machine = b.dossier.path().join("cassee.json");
    std::fs::write(&c.machine, "pas du json").unwrap();
    c.cycle();
    assert_eq!(c.etat.mode, Mode::Connectee, "{}", c.etat.message);
}

/// Preuve d'une autre borne recopiée, remplacée après coup, ou envoyée sans demande : refusée.
#[test]
fn preuve_de_machine_recopiee_refusee() {
    use barbacane_protocole::machine::PreuveMachine;
    let b = banc();
    let (m1, m2) = (puce(0), puce(1));
    let mut a = installation(&b, "a");
    let (id, _) = demander(&b, &mut a, Some(&m1));
    let mut c = installation(&b, "c");
    let (autre, _) = demander(&b, &mut c, None);
    let preuve = |a: &Agent<CoffreFichier>| {
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&a.machine).unwrap()).unwrap();
        PreuveMachine {
            version: 1,
            demande_id: None,
            cle: v["cle"].as_str().unwrap().into(),
            signature: v["signature"].as_str().unwrap().into(),
        }
    };
    let joindre = |id: &str, p: &PreuveMachine| {
        b.admin
            .stockage
            .transaction(|r| r.joindre_machine(id, p, maintenant()))
    };
    let p1 = preuve(&a);
    assert!(joindre(&autre, &p1).is_err(), "preuve recopiée");
    joindre(&id, &p1).expect("rejeu identique sans effet");
    // Même clé de borne, autre puce : la première preuve reste.
    let e = std::fs::read(&a.machine).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&e).unwrap();
    std::fs::write(
        a.config.etat.join("machine-demande"),
        v["empreinte"].as_str().unwrap(),
    )
    .unwrap();
    assert!(m2.repondre(&a));
    assert!(joindre(&id, &preuve(&a)).is_err(), "preuve remplacée");
    assert!(joindre(&"0".repeat(32), &p1).is_err());
    assert!(memes(&b, &autre).is_empty());
}
