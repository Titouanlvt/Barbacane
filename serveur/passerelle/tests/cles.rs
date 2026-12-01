//! v2.4.0 : passerelle SANS aucune clé privée, branchée sur le service des clés
//! (`barbacane-cles`, moteur d'essai « fichiers ») : TLS signé par le service, enrôlement validé
//! par la Console (socket « console ») et signé par la CA émettrice du service, refus de la
//! même émission par la socket de la passerelle, révocation publiée par le service, et refus
//! de la PKI de TEST en mode production.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use barbacane_cles::service::{Role, essai};
use barbacane_passerelle::admin::Admin;
use barbacane_passerelle::outils::maintenant;
use barbacane_passerelle::registre::Motif;
use barbacane_passerelle::{Config, Mode, Passerelle, fournisseur, servir, servir_enrolement};
use barbacane_protocole::{AccuseDemande, EtatDemande, VERSION, decoder, route};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const NOM_SERVEUR: &str = "passerelle.barbacane.invalid";

struct Banc {
    _d: tempfile::TempDir,
    pki: PathBuf,
    config: Config,
    console: Admin,
    service: SocketAddr,
    enrolement: SocketAddr,
}

fn banc() -> Banc {
    let d = tempfile::tempdir().unwrap();
    let pki = d.path().join("pki");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../pki/racine-test.sh");
    let s = Command::new(script).arg(&pki).output().unwrap();
    assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
    // Les clés passent dans le service ; la passerelle n'en lit aucune.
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
    let (service, enrolement) = (es.local_addr().unwrap(), ee.local_addr().unwrap());
    let crl = d.path().join("crl-bornes.pem");
    std::fs::copy(pki.join("ca-bornes/crl.pem"), &crl).unwrap();
    let config = Config {
        adresse: "127.0.0.1".parse().unwrap(),
        port: service.port(),
        port_enrolement: enrolement.port(),
        chaine_serveur: pki.join("serveur/chaine.pem"),
        cle_serveur: None,
        ca_bornes: pki.join("ca-bornes/cert.pem"),
        cle_ca_bornes: None,
        crl_bornes: crl,
        registre: d.path().join("etat"),
        cles: Some(svc.config.socket(Role::Passerelle)),
        mode: Mode::Test,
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
        _d: d,
        pki,
        config,
        service,
        enrolement,
    }
}

fn requete(
    b: &Banc,
    adresse: SocketAddr,
    cle: Option<(&[CertificateDer<'static>], &[u8])>,
    brut: &str,
) -> Result<(u16, Vec<u8>), String> {
    let mut ancres = RootCertStore::empty();
    ancres
        .add(CertificateDer::from_pem_file(b.pki.join("ca-serveur/cert.pem")).unwrap())
        .unwrap();
    let c = ClientConfig::builder_with_provider(Arc::new(fournisseur()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ancres);
    let c = match cle {
        Some((chaine, k)) => c
            .with_client_auth_cert(
                chaine.to_vec(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k.to_vec())),
            )
            .unwrap(),
        None => c.with_no_client_auth(),
    };
    let conn =
        ClientConnection::new(Arc::new(c), ServerName::try_from(NOM_SERVEUR).unwrap()).unwrap();
    let flux = TcpStream::connect(adresse).unwrap();
    flux.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut tls = StreamOwned::new(conn, flux);
    tls.write_all(brut.as_bytes()).map_err(|e| e.to_string())?;
    let mut r = Vec::new();
    tls.read_to_end(&mut r).map_err(|e| e.to_string())?;
    let t = String::from_utf8_lossy(&r);
    let (entete, _) = t.split_once("\r\n\r\n").ok_or("réponse sans en-têtes")?;
    let statut = entete
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("statut")?;
    Ok((statut, r[entete.len() + 4..].to_vec()))
}

fn post(b: &Banc, a: SocketAddr, chemin: &str, corps: &str) -> (u16, Vec<u8>) {
    requete(
        b,
        a,
        None,
        &format!(
            "POST {chemin} HTTP/1.1\r\nHost: p\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{corps}",
            corps.len()
        ),
    )
    .unwrap()
}

#[test]
fn enrolement_par_la_ca_separee_et_revocation() {
    let b = banc();
    // Borne : clé et demande.
    let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&k)
        .unwrap()
        .pem()
        .unwrap();
    let jeton = b.console.creer_jeton("site-1", maintenant()).unwrap();
    let corps = serde_json::json!({"version": VERSION, "jeton": jeton.secret, "csr_pem": csr, "version_logiciel": "2.4.0"}).to_string();
    let r = post(&b, b.enrolement, route::DEMANDE, &corps);
    assert_eq!(r.0, 202, "{}", String::from_utf8_lossy(&r.1));
    let accuse: AccuseDemande = decoder(&r.1).unwrap();
    // La passerelle (sa socket) ne peut PAS émettre : seule la Console le peut.
    let par_passerelle = Admin::ouvrir(b.config.clone())
        .unwrap()
        .valider(
            &accuse.demande_id,
            &accuse.empreinte,
            Some("b1"),
            maintenant(),
        )
        .unwrap_err();
    assert!(
        format!("{par_passerelle:#}").contains("non permise"),
        "{par_passerelle:#}"
    );
    let uuid = b
        .console
        .valider(
            &accuse.demande_id,
            &accuse.empreinte,
            Some("b1"),
            maintenant(),
        )
        .unwrap();
    let corps =
        serde_json::json!({"version": VERSION, "demande_id": accuse.demande_id}).to_string();
    let r = post(&b, b.enrolement, route::RETRAIT, &corps);
    let etat: EtatDemande = decoder(&r.1).unwrap();
    let chaine = CertificateDer::pem_slice_iter(etat.chaine_pem.unwrap().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    // mTLS : poignée de main signée par le service (clé « serveur »), borne reconnue.
    let sante = |b: &Banc| {
        requete(
            b,
            b.service,
            Some((&chaine, &k.serialize_der())),
            "GET /sante HTTP/1.1\r\nHost: p\r\n\r\n",
        )
    };
    let r = sante(&b).unwrap();
    assert_eq!(r.0, 200, "{}", String::from_utf8_lossy(&r.1));
    assert!(String::from_utf8_lossy(&r.1).contains("borne b1"));
    // Révocation par la Console : CRL produite par le service, borne refusée.
    b.console
        .revoquer(&uuid, Motif::CleSuspecte, maintenant())
        .unwrap();
    assert!(sante(&b).is_err(), "borne révoquée acceptée");
    // Aucune clé privée dans les fichiers de la passerelle.
    for f in [
        &b.config.chaine_serveur,
        &b.config.ca_bornes,
        &b.config.crl_bornes,
    ] {
        assert!(!std::fs::read_to_string(f).unwrap().contains("PRIVATE KEY"));
    }
}

#[test]
fn production_refuse_la_pki_de_test() {
    let b = banc();
    let mut c = b.config.clone();
    c.mode = Mode::Production;
    let e = format!("{:#}", Passerelle::nouvelle(c).err().unwrap());
    assert!(e.contains("PKI de TEST"), "{e}");
}
