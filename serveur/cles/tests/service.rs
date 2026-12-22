//! Preuves du service des clés (moteur « fichiers » d'essai, mode test ; le moteur TPM est
//! éprouvé par `tests/serveur/tpm.sh` avec swtpm) : rôles, garde-fous des CA émettrices, CRL
//! qui ne fait que grossir, refus de la PKI de TEST en production, secrets jamais rendus.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use barbacane_cles::ac::{EntreeCrl, refuser_test, verifier_par_racine};
use barbacane_cles::service::{Config, Role, Service, essai};
use barbacane_cles::{Client, QuelleCa};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};

struct Banc {
    _d: tempfile::TempDir,
    pki: PathBuf,
    service: Arc<Service>,
}

impl Banc {
    fn client(&self, r: Role) -> Client {
        Client::new(&self.service.config.socket(r))
    }
}

fn banc() -> Banc {
    let d = tempfile::tempdir().unwrap();
    let pki = d.path().join("pki");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../pki/racine-test.sh");
    let s = Command::new(script).arg(&pki).output().unwrap();
    assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
    let service = essai(
        &d.path().join("cles"),
        &[
            ("serveur", &pki.join("serveur/cle.pem")),
            ("ca-bornes", &pki.join("ca-bornes/cle.pem")),
            (
                "ca-administrateurs",
                &pki.join("ca-administrateurs/cle.pem"),
            ),
        ],
        Some(&pki.join("ca-bornes/cert.pem")),
        Some(&pki.join("ca-administrateurs/cert.pem")),
    )
    .unwrap();
    Banc {
        _d: d,
        pki,
        service,
    }
}

fn demande() -> String {
    let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    CertificateParams::default()
        .serialize_request(&k)
        .unwrap()
        .pem()
        .unwrap()
}

const UUID: &str = "0b6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11";

#[test]
fn roles_et_operations() {
    let b = banc();
    let p = b.client(Role::Passerelle);
    let c = b.client(Role::Console);
    // La passerelle n'émet pas de borne, n'ouvre pas d'enveloppe, ne touche pas à la CA des
    // administrateurs ni aux clés d'audit et de sauvegarde.
    let e = p
        .emettre_borne(&demande(), "b1", "site-1", UUID)
        .unwrap_err()
        .to_string();
    assert!(e.contains("non permise"), "{e}");
    assert!(p.desenvelopper(b"a", &[0u8; 60]).is_err());
    assert!(p.crl(QuelleCa::Administrateurs, &[], 0).is_err());
    assert!(p.signer("audit", b"m").is_err());
    assert!(
        p.signer("ca-bornes", b"m").is_err(),
        "jamais de signature brute par une CA"
    );
    assert!(c.signer("ca-administrateurs", b"m").is_err());
    assert!(b.client(Role::Racine).signer("serveur", b"m").is_err());
    assert!(b.client(Role::Syslog).signer("serveur", b"m").is_err());
    // Ce qui est permis.
    let cert = c.emettre_borne(&demande(), "b1", "site-1", UUID).unwrap();
    assert!(cert.pem.contains("BEGIN CERTIFICATE"));
    let sig = p.signer("serveur", b"poignee de main").unwrap();
    assert!(sig.len() > 60 && sig[0] == 0x30, "ECDSA DER");
    // Secrets : opérations faites par le service, jamais le secret lui-même.
    let ps = p.pseudonyme("j.dupont").unwrap();
    assert!(ps.starts_with("u-") && ps.len() == 18);
    assert_eq!(c.pseudonyme("j.dupont").unwrap(), ps);
    let h = p.hacher_pin("13572468").unwrap();
    assert!(c.verifier_pin(Some(&h), "13572468").unwrap());
    assert!(!c.verifier_pin(Some(&h), "13572469").unwrap());
    // Poivre des bornes (v2.6.0) : dérivé, identique pour la Console et la passerelle,
    // refusé aux autres rôles.
    let pb = p.poivre_pins_bornes().unwrap();
    assert_eq!(*pb, *c.poivre_pins_bornes().unwrap());
    assert!(b.client(Role::Syslog).poivre_pins_bornes().is_err());
    assert!(b.client(Role::Racine).poivre_pins_bornes().is_err());
    let env = p.envelopper(b"aad", &[9u8; 32]).unwrap();
    assert_eq!(c.desenvelopper(b"aad", &env).unwrap(), vec![9u8; 32]);
    assert!(
        p.envelopper(b"aad", &[1u8; 16]).is_err(),
        "32 octets seulement"
    );
    // Profil fixé par le service : nom, site et identifiant contrôlés.
    for (n, s, u) in [
        ("B1", "site-1", UUID),
        ("b1", "-x", UUID),
        ("b1", "s", "pas-un-uuid"),
    ] {
        assert!(c.emettre_borne(&demande(), n, s, u).is_err(), "{n} {s} {u}");
    }
    // Demande P-384 refusée (bornes : P-256).
    let k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&k)
        .unwrap()
        .pem()
        .unwrap();
    assert!(c.emettre_borne(&csr, "b1", "site-1", UUID).is_err());
}

#[test]
fn renouvellement_et_crl() {
    let b = banc();
    let c = b.client(Role::Console);
    let p = b.client(Role::Passerelle);
    let actuel = c.emettre_borne(&demande(), "b1", "site-1", UUID).unwrap();
    // Avant la mi-vie : refus.
    let e = p
        .renouveler_borne(&actuel.pem, &demande())
        .unwrap_err()
        .to_string();
    assert!(e.contains("prématuré"), "{e}");
    // Certificat d'une AUTRE CA (CA des administrateurs) présenté comme borne : refus.
    let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let admin = c
        .emettre_administrateur(
            &rcgen::PublicKeyData::subject_public_key_info(&k),
            "alice",
            30,
        )
        .unwrap();
    assert!(p.renouveler_borne(&admin.pem, &demande()).is_err());
    // CRL : la révocation est tenue par le service ; un appelant ne peut pas l'effacer.
    let r = EntreeCrl {
        serie: actuel.serie.clone(),
        le: 1_795_000_000,
        motif: 1,
    };
    let pem1 = p.crl(QuelleCa::Bornes, &[r], 0).unwrap();
    let pem2 = p.crl(QuelleCa::Bornes, &[], 0).unwrap();
    let series = |pem: &str| {
        let der = rustls::pki_types::CertificateRevocationListDer::from(
            data_encoding::BASE64
                .decode(
                    pem.lines()
                        .filter(|l| !l.starts_with("-----"))
                        .collect::<String>()
                        .as_bytes(),
                )
                .unwrap(),
        );
        let (_, crl) = <x509_parser::revocation_list::CertificateRevocationList as x509_parser::prelude::FromDer<_>>::from_der(der.as_ref()).unwrap();
        (
            crl.crl_number().unwrap().to_string(),
            crl.iter_revoked_certificates()
                .map(|r| hex::encode(r.raw_serial()))
                .collect::<Vec<_>>(),
        )
    };
    let (n1, s1) = series(&pem1);
    let (n2, s2) = series(&pem2);
    assert_eq!(s1, s2, "la révocation reste dans la CRL suivante");
    assert!(s2.iter().any(|s| s.trim_start_matches('0') == actuel.serie));
    assert!(n2.parse::<u64>().unwrap() > n1.parse::<u64>().unwrap());
    // Un certificat révoqué ne se renouvelle pas (même à mi-vie : contrôle direct de l'AC).
    let etat = b.service.lire_etat_crl(QuelleCa::Bornes).unwrap();
    assert!(etat.revoque(&actuel.serie));
    // Validité d'un certificat d'administrateur bornée.
    assert!(
        c.emettre_administrateur(
            &rcgen::PublicKeyData::subject_public_key_info(&k),
            "alice",
            4000
        )
        .is_err()
    );
    assert!(
        c.emettre_administrateur(
            &rcgen::PublicKeyData::subject_public_key_info(&k),
            "Alice!",
            30
        )
        .is_err()
    );
}

#[test]
fn production_refuse_la_pki_de_test_et_les_fichiers() {
    let b = banc();
    // Les certificats de racine-test.sh portent la marque TEST.
    for f in [
        "ca-bornes/cert.pem",
        "ca-administrateurs/cert.pem",
        "serveur/chaine.pem",
    ] {
        let e = refuser_test(&std::fs::read(b.pki.join(f)).unwrap(), f)
            .unwrap_err()
            .to_string();
        assert!(e.contains("PKI de TEST"), "{e}");
    }
    verifier_par_racine(
        &std::fs::read(b.pki.join("ca-bornes/cert.pem")).unwrap(),
        &std::fs::read(b.pki.join("racine/cert.pem")).unwrap(),
    )
    .unwrap();
    assert!(
        verifier_par_racine(
            &std::fs::read(b.pki.join("ca-bornes/cert.pem")).unwrap(),
            &std::fs::read(b.pki.join("ca-serveur/cert.pem")).unwrap(),
        )
        .is_err()
    );
    // Moteur « fichiers » (clés en clair) : refusé en production, accepté en test seulement.
    let conf = "magasin = /m\netat = /e\ntravail = /t\nsockets = /s\nuid_services = 1000\nmoteur = fichiers\n";
    let e = Config::analyser(conf).unwrap_err().to_string();
    assert!(e.contains("refusé en production"), "{e}");
    assert!(Config::analyser(&format!("{conf}mode = test\n")).is_ok());
    // Refus au démarrage d'un service de production avec la CA de TEST : tests/serveur/tpm.sh
    // (moteur TPM, swtpm).
}

#[test]
fn cle_de_secours_des_bornes() {
    use barbacane_protocole::secours;
    let b = banc();
    let p = b.client(Role::Passerelle);
    let c = b.client(Role::Console);
    // Clé publique d'échange P-256, lisible par la passerelle (remise aux bornes).
    let spki = p.publique("secours").unwrap();
    assert!(secours::point_p256(&spki).is_some());
    assert_eq!(c.publique("secours").unwrap(), spki);
    let cle = "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv";
    let luks = "0b4a3d6e-1f2a-4c5d-8e9f-a0b1c2d3e4f5";
    let ch = secours::sceller(&spki, luks, cle.as_bytes()).unwrap();
    // Ouverture : Console seulement ; jamais la passerelle (exposée aux bornes) ni les autres.
    for r in [Role::Passerelle, Role::Syslog, Role::Racine] {
        let e = b
            .client(r)
            .ouvrir_secours(luks, &ch)
            .unwrap_err()
            .to_string();
        assert!(e.contains("non permise"), "{r:?} : {e}");
    }
    assert_eq!(c.ouvrir_secours(luks, &ch).unwrap().as_str(), cle);
    // Autre disque (données associées) : refus.
    assert!(
        c.ouvrir_secours("0b4a3d6e-1f2a-4c5d-8e9f-a0b1c2d3e4f6", &ch)
            .is_err()
    );
    // Aucune signature par la clé d'échange, et elle n'est jamais exportée.
    assert!(c.signer("secours", b"m").is_err());
}
