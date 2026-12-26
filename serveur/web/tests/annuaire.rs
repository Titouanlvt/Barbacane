//! Annuaire (`docs/suite/annuaire.md`) contre un **faux annuaire local** : TLS avec une AC de TEST
//! générée ici (rcgen), réponses LDAP encodées à la main (liaison, recherche paginée). L'essai contre
//! un vrai contrôleur de domaine est `tests/serveur/annuaire-samba.sh`.
//!
//! Prouve : l'AC épinglée est la seule ancre (une autre → refus, rien d'envoyé) ; le mot de passe du
//! compte de service n'est jamais en clair sur le disque, et ne part que vers le serveur pour lequel il a
//! été saisi ; comptes désactivés écartés, renommés suivis ; annuaire coupé : comptes gardés, une seule
//! ligne au journal ; départs en nombre à confirmer.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};

use barbacane_passerelle::fournisseur;
use barbacane_passerelle::registre::Stockage;
use barbacane_passerelle::utilisateurs::Utilisateurs;
use barbacane_web::annuaire::{self, ConfigAnnuaire, Genre, Saisie};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const COMPTE: &str = "CN=svc-barbacane,OU=Services,DC=exemple,DC=invalid";
const MDP: &str = "mot de passe de TEST du compte de service";
const T: u64 = 1_800_000_000;

/// (identifiant, dernier octet du GUID, userAccountControl)
type Personne = (String, u8, u32);

fn gens() -> Vec<Personne> {
    [
        ("J.Dupont", 1, 512),
        ("a.martin", 2, 66048),
        ("x y", 3, 512),
        ("b.durand", 4, 512),
        ("ancien", 5, 514),
    ]
    .map(|(n, g, c)| (n.to_owned(), g, c))
    .to_vec()
}

/// Encodage BER : étiquette, longueur (forme courte ou longue), contenu.
fn tlv(etiquette: u8, contenu: &[u8]) -> Vec<u8> {
    let mut o = vec![etiquette];
    let n = contenu.len();
    if n < 128 {
        o.push(n as u8);
    } else {
        let octets: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        o.push(0x80 | octets.len() as u8);
        o.extend(octets);
    }
    o.extend_from_slice(contenu);
    o
}

fn chaine(s: &str) -> Vec<u8> {
    tlv(0x04, s.as_bytes())
}

fn message(id: &[u8], op: Vec<u8>, controles: Option<Vec<u8>>) -> Vec<u8> {
    let mut c = tlv(0x02, id);
    c.extend(op);
    if let Some(k) = controles {
        c.extend(tlv(0xa0, &k));
    }
    tlv(0x30, &c)
}

fn resultat(app: u8, code: u8) -> Vec<u8> {
    let mut c = tlv(0x0a, &[code]);
    c.extend(chaine(""));
    c.extend(chaine(""));
    tlv(app, &c)
}

/// Lit un TLV complet : (étiquette, contenu).
fn lire_tlv(f: &mut impl Read) -> Option<(u8, Vec<u8>)> {
    let mut e = [0u8; 2];
    f.read_exact(&mut e).ok()?;
    let n = if e[1] < 128 {
        e[1] as usize
    } else {
        let mut l = vec![0u8; (e[1] & 0x7f) as usize];
        f.read_exact(&mut l).ok()?;
        l.iter().fold(0usize, |a, b| (a << 8) | *b as usize)
    };
    let mut c = vec![0u8; n];
    f.read_exact(&mut c).ok()?;
    Some((e[0], c))
}

/// Découpe le contenu d'une séquence en TLV.
fn elements(mut c: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    while !c.is_empty() {
        let Some(x) = lire_tlv(&mut c) else { break };
        v.push(x);
    }
    v
}

/// Ce que le faux annuaire a reçu.
#[derive(Default)]
struct Recu {
    liaisons: Vec<(String, String)>,
    attributs: Vec<String>,
    paginee: bool,
    gens: Vec<Personne>,
}

/// Faux annuaire : une connexion TLS, liaison simple, une recherche, déconnexion.
fn faux_annuaire(cert: CertificateDer<'static>, cle: Vec<u8>) -> (u16, Arc<Mutex<Recu>>) {
    faux_annuaire_avec(cert, cle, fournisseur(), &rustls::version::TLS13)
}

/// Faux annuaire limité à une version de TLS et aux suites du fournisseur donné.
fn faux_annuaire_avec(
    cert: CertificateDer<'static>,
    cle: Vec<u8>,
    f: rustls::crypto::CryptoProvider,
    version: &'static rustls::SupportedProtocolVersion,
) -> (u16, Arc<Mutex<Recu>>) {
    let tls = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(f))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cle)),
            )
            .unwrap(),
    );
    let ecoute = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ecoute.local_addr().unwrap().port();
    let recu = Arc::new(Mutex::new(Recu {
        gens: gens(),
        ..Recu::default()
    }));
    let r2 = recu.clone();
    std::thread::spawn(move || {
        for flux in ecoute.incoming() {
            let Ok(flux) = flux else { continue };
            let mut s = StreamOwned::new(ServerConnection::new(tls.clone()).unwrap(), flux);
            while let Some((0x30, c)) = lire_tlv(&mut s) {
                let el = elements(&c);
                let id = el[0].1.clone();
                match el[1].0 {
                    0x60 => {
                        let b = elements(&el[1].1);
                        let dn = String::from_utf8_lossy(&b[1].1).into_owned();
                        let mdp = String::from_utf8_lossy(&b[2].1).into_owned();
                        let ok = dn == COMPTE && mdp == MDP;
                        r2.lock().unwrap().liaisons.push((dn, mdp));
                        let rep = message(&id, resultat(0x61, if ok { 0 } else { 49 }), None);
                        if s.write_all(&rep).is_err() {
                            break;
                        }
                    }
                    0x63 => {
                        let req = elements(&el[1].1);
                        let attrs: Vec<String> = elements(&req.last().unwrap().1)
                            .into_iter()
                            .map(|(_, v)| String::from_utf8_lossy(&v).into_owned())
                            .collect();
                        let paginee = el.len() > 2;
                        {
                            let mut r = r2.lock().unwrap();
                            r.attributs = attrs;
                            r.paginee = paginee;
                        }
                        let gens = r2.lock().unwrap().gens.clone();
                        for (i, (ident, guid, controle)) in gens.iter().enumerate() {
                            // L'annuaire renvoie aussi un attribut non demandé : ignoré.
                            // GUID 1 : octets ASCII, donc rangé par la bibliothèque avec les textes.
                            let mut g = [if *guid == 1 { b'a' } else { 0xf0 }; 16];
                            g[15] = *guid;
                            let mut a = Vec::new();
                            for (nom, valeur) in [
                                ("sAMAccountName", chaine(ident)),
                                ("objectGUID", tlv(0x04, &g)),
                                ("userAccountControl", chaine(&controle.to_string())),
                                ("mail", chaine("fuite@exemple.invalid")),
                            ] {
                                a.extend(tlv(0x30, &[chaine(nom), tlv(0x31, &valeur)].concat()));
                            }
                            let entree = tlv(
                                0x64,
                                &[
                                    chaine(&format!("CN=u{i},DC=exemple,DC=invalid")),
                                    tlv(0x30, &a),
                                ]
                                .concat(),
                            );
                            s.write_all(&message(&id, entree, None)).unwrap();
                        }
                        // Fin de recherche avec le contrôle de pagination (cookie vide).
                        let valeur = tlv(0x30, &[tlv(0x02, &[0]), chaine("")].concat());
                        let controle = tlv(
                            0x30,
                            &[chaine("1.2.840.113556.1.4.319"), tlv(0x04, &valeur)].concat(),
                        );
                        s.write_all(&message(&id, resultat(0x65, 0), Some(controle)))
                            .unwrap();
                    }
                    _ => break, // déconnexion (0x42) ou autre
                }
                let _ = s.flush();
            }
        }
    });
    (port, recu)
}

/// CA de TEST et certificat « localhost » signé par elle.
fn pki() -> (String, CertificateDer<'static>, Vec<u8>) {
    pki_des(1975)
}

/// Même chose, certificat du serveur valable à partir de cette année.
fn pki_des(annee: i32) -> (String, CertificateDer<'static>, Vec<u8>) {
    let ca_cle = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(
        DnType::CommonName,
        "Barbacane TEST CA annuaire — NE PAS UTILISER",
    );
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca = p.self_signed(&ca_cle).unwrap();
    let pem = ca.pem();
    let issuer = Issuer::from_ca_cert_der(ca.der(), ca_cle).unwrap();
    let cle = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::new(vec!["localhost".into()]).unwrap();
    p.not_before = rcgen::date_time_ymd(annee, 1, 1);
    let cert = p.signed_by(&cle, &issuer).unwrap();
    (pem, cert.der().clone(), cle.serialize_der())
}

fn saisie(ac: &str, mdp: &str) -> Saisie {
    Saisie {
        genre: Genre::ActiveDirectory,
        nom: "localhost".into(),
        adresse: Ipv4Addr::new(10, 0, 0, 5),
        port: 636,
        ac: ac.into(),
        compte: COMPTE.into(),
        mot_de_passe: mdp.into(),
        base: "DC=exemple,DC=invalid".into(),
        groupe: String::new(),
        filtre: String::new(),
        attribut: String::new(),
        tls12: false,
    }
}

/// Règle l'annuaire sur le port local (une adresse de bouclage est refusée à la saisie).
fn regler(s: &Stockage, port: u16, ac: &str, mdp: &str, tls12: bool) -> ConfigAnnuaire {
    let mut c = annuaire::preparer(
        s,
        Saisie {
            tls12,
            ..saisie(ac, mdp)
        },
    )
    .unwrap();
    (c.adresse, c.port) = (Ipv4Addr::LOCALHOST, port);
    annuaire::appliquer(s, Some(c.clone()), "web:alice", "alice", T).unwrap();
    c
}

fn banc() -> (tempfile::TempDir, Stockage) {
    let d = tempfile::tempdir().unwrap();
    let s = Stockage::ouvrir(&d.path().join("etat")).unwrap();
    (d, s)
}

fn journal(s: &Stockage) -> String {
    String::from_utf8(s.journal_audit().lire().unwrap()).unwrap()
}

/// Tous les fichiers sous `d`, bout à bout.
fn octets(d: &Path) -> Vec<u8> {
    let mut o = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        o.extend(if p.is_dir() {
            octets(&p)
        } else {
            std::fs::read(&p).unwrap()
        });
    }
    o
}

#[test]
fn lecture_import_et_secret() {
    let (d, s) = banc();
    let (ac, cert, cle) = pki();
    let (port, recu) = faux_annuaire(cert, cle);
    let c = regler(&s, port, &ac, MDP, false);
    assert_eq!(
        std::fs::read_to_string(d.path().join("etat/annuaire/pare-feu")).unwrap(),
        format!("tcp 127.0.0.1 {port}\n")
    );

    // Essai : rien n'est écrit dans la base.
    let (b, desactives) = annuaire::essayer(&s, T).unwrap();
    assert_eq!((b.ajoutes, b.ignores, desactives), (3, 1, 1));
    let u = Utilisateurs::ouvrir(&s).unwrap();
    assert!(u.lire().unwrap().utilisateurs.is_empty());
    {
        let r = recu.lock().unwrap();
        assert_eq!(r.liaisons, vec![(COMPTE.to_owned(), MDP.to_owned())]);
        assert_eq!(
            r.attributs,
            [
                "sAMAccountName",
                "objectGUID",
                "userAccountControl",
                "accountExpires"
            ]
        );
        assert!(r.paginee, "contrôle de pagination envoyé");
    }

    let (b, _) = annuaire::synchroniser(&s, false, false, "web:alice", T).unwrap();
    assert_eq!((b.actifs, b.ajoutes), (3, 3));
    let tout = octets(d.path());
    let contient = |x: &str| tout.windows(x.len()).any(|f| f == x.as_bytes());
    assert!(contient("j.dupont") && !contient("ancien") && !contient("fuite@"));
    assert!(!contient(MDP), "mot de passe en clair sur le disque");
    assert!(!journal(&s).contains("dupont"));
    let base = u.lire().unwrap();
    let dupont = base.utilisateur("j.dupont").unwrap();
    assert_eq!(
        dupont.origine.id_annuaire.as_deref(),
        Some("61616161616161616161616161616101")
    );
    let pseudonyme = dupont.pseudonyme.clone();

    // Renommé, désactivé.
    {
        let mut r = recu.lock().unwrap();
        r.gens[0].0 = "j.martin".into();
        r.gens[1].2 |= 2;
    }
    let (b, d2) = annuaire::synchroniser(&s, false, true, "annuaire-automatique", T + 1).unwrap();
    assert_eq!((b.renommes, b.retires, b.actifs, d2), (1, 1, 2, 2));
    let base = u.lire().unwrap();
    assert_eq!(base.utilisateur("j.martin").unwrap().pseudonyme, pseudonyme);
    assert!(!base.utilisateur("a.martin").unwrap().actif);

    // Mot de passe gardé seulement si la connexion ne change pas.
    let garder = |f: fn(&mut Saisie)| {
        let mut x = saisie("", "");
        x.adresse = Ipv4Addr::new(10, 0, 0, 5);
        f(&mut x);
        annuaire::preparer(&s, x)
    };
    let memes = ConfigAnnuaire {
        adresse: Ipv4Addr::new(10, 0, 0, 5),
        port: 636,
        ..c.clone()
    };
    annuaire::appliquer(&s, Some(memes), "web:alice", "alice", T).unwrap();
    assert_eq!(
        garder(|x| x.groupe = "CN=g,DC=x".into()).unwrap().secret,
        c.secret
    );
    let autres: [fn(&mut Saisie); 4] = [
        |x| x.adresse = Ipv4Addr::new(10, 0, 0, 6),
        |x| x.nom = "autre.invalid".into(),
        |x| x.port = 3269,
        |x| x.compte = "CN=autre,DC=x".into(),
    ];
    for f in autres {
        assert!(format!("{:#}", garder(f).unwrap_err()).contains("à saisir"));
    }
    assert!(garder(|x| x.ac = pki().0).is_err(), "autre AC");
    assert!(
        annuaire::preparer(
            &s,
            Saisie {
                adresse: Ipv4Addr::LOCALHOST,
                ..saisie(&ac, MDP)
            }
        )
        .is_err()
    );

    // Arrêt : pare-feu fermé, mot de passe effacé, comptes gardés.
    annuaire::appliquer(&s, None, "web:alice", "alice", T).unwrap();
    let dossier = d.path().join("etat/annuaire");
    assert_eq!(
        std::fs::read_to_string(dossier.join("pare-feu")).unwrap(),
        "aucun\n"
    );
    assert!(std::fs::read_dir(&dossier).unwrap().all(|f| {
        !f.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("secret-")
    }));
    assert!(u.lire().unwrap().utilisateur("j.martin").unwrap().actif);
}

#[test]
fn pannes_et_refus() {
    let (_d, s) = banc();
    let (ac, cert, cle) = pki();
    let (port, recu) = faux_annuaire(cert, cle);
    let u = Utilisateurs::ouvrir(&s).unwrap();
    regler(&s, port, &ac, MDP, false);
    annuaire::synchroniser(&s, false, false, "web:alice", T).unwrap();
    assert!(annuaire::alertes(&s, T + 60).is_empty());

    let erreur = |port, ac: &str, mdp: &str| {
        regler(&s, port, ac, mdp, false);
        format!("{:#}", annuaire::essayer(&s, T).unwrap_err())
    };
    assert!(erreur(port, &ac, "faux").contains("mot de passe refusé"));
    // Autre AC : rien n'est envoyé.
    let n = recu.lock().unwrap().liaisons.len();
    let e = erreur(port, &pki().0, MDP);
    assert!(e.contains("n'est pas signé par l'AC"), "{e}");
    assert_eq!(recu.lock().unwrap().liaisons.len(), n);
    // Horloge du serveur en retard sur le certificat : toujours refusé, rien n'est envoyé.
    let (ac3, cert3, cle3) = pki_des(3000);
    let (port3, recu3) = faux_annuaire(cert3, cle3);
    let e = erreur(port3, &ac3, MDP);
    assert!(e.contains("vérifier la date et l'heure du serveur"), "{e}");
    assert!(recu3.lock().unwrap().liaisons.is_empty());
    // Bon certificat, autre nom.
    let mut c = regler(&s, port, &ac, MDP, false);
    c.nom = "dc2.exemple.invalid".into();
    let e = format!("{:#}", annuaire::lire_annuaire(&s, &c, T).unwrap_err());
    assert!(e.contains("ne porte pas ce nom"), "{e}");

    // Annuaire coupé : comptes gardés, une seule ligne au journal par panne, alerte, puis retour.
    let ferme = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    regler(&s, ferme, &ac, MDP, false);
    let avant = journal(&s)
        .matches("synchronisation-annuaire-refusee")
        .count();
    for i in 0..3 {
        let e = annuaire::synchroniser(&s, false, true, "annuaire-automatique", T + i).unwrap_err();
        assert!(format!("{e:#}").contains("injoignable"));
    }
    assert_eq!(
        journal(&s)
            .matches("synchronisation-annuaire-refusee")
            .count(),
        avant + 1
    );
    assert_eq!(
        u.lire()
            .unwrap()
            .utilisateurs
            .iter()
            .filter(|x| x.actif)
            .count(),
        3
    );
    assert!(annuaire::alertes(&s, T + 60)[0].contains("injoignable"));
    assert!(
        annuaire::alertes(&s, T + 2 * annuaire::RETARD_S)[0].contains("non synchronisé depuis")
    );

    // Départs en nombre : à confirmer.
    recu.lock().unwrap().gens = (0..40).map(|i| (format!("p{i}"), i + 10, 512)).collect();
    regler(&s, port, &ac, MDP, false);
    annuaire::synchroniser(&s, false, true, "annuaire-automatique", T).unwrap();
    recu.lock().unwrap().gens.truncate(5);
    let e = annuaire::synchroniser(&s, false, true, "annuaire-automatique", T).unwrap_err();
    assert!(format!("{e:#}").contains("confirmer les départs"), "{e:#}");
    let (b, _) = annuaire::synchroniser(&s, true, false, "web:alice", T).unwrap();
    assert_eq!((b.retires, b.actifs), (35, 5));
    assert!(journal(&s).contains("annuaire-retabli"));
}

/// TLS 1.2 refusé par défaut, accepté avec l'option (ECDHE-AES-GCM seulement) ; son activation est
/// inscrite au journal.
#[test]
fn tls12_optionnel() {
    use rustls::crypto::ring::cipher_suite as c;
    let (_d, s) = banc();
    let ancien = |suite| {
        let (ac, cert, cle) = pki();
        let mut f = fournisseur();
        f.cipher_suites = vec![suite];
        let (port, _) = faux_annuaire_avec(cert, cle, f, &rustls::version::TLS12);
        (port, ac)
    };
    let (port, ac) = ancien(c::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    regler(&s, port, &ac, MDP, false);
    let e = format!("{:#}", annuaire::essayer(&s, T).unwrap_err());
    assert!(e.contains("TLS 1.3"), "{e}");
    assert!(!journal(&s).contains(annuaire::AUDIT_TLS12));
    regler(&s, port, &ac, MDP, true);
    annuaire::essayer(&s, T).unwrap();
    assert!(journal(&s).contains(annuaire::AUDIT_TLS12));
    // Suite hors AES-GCM : refus.
    let (port, ac) = ancien(c::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
    regler(&s, port, &ac, MDP, true);
    assert!(annuaire::essayer(&s, T).is_err());
}
