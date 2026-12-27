//! Preuves des comptes de la Console et de la double validation (v2.2.0,
//! `docs/suite/comptes-administrateurs.md`) : vraie écoute TLS, PKI de TEST de
//! `serveur/pki/racine-test.sh` (CA « administrateurs » dont la CLÉ est donnée à la Console),
//! `.p12` relu par le vrai `openssl pkcs12`, fichier des comptes au format v2.1.0 migré.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use barbacane_audit::{CleAudit, ClePublique, Enregistrement, Evenement, verifier};
use barbacane_passerelle::admin::Admin;
use barbacane_passerelle::fournisseur;
use barbacane_passerelle::outils::maintenant;
use barbacane_passerelle::registre::{Borne, StatutBorne};
use barbacane_web::comptes::{Comptes, Role, ligne_compte};
use barbacane_web::{Config, Web, servir};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const MDP_ADMIN: &str = "phrase de passe de TEST du premier compte";

struct Ident {
    chaine: Vec<CertificateDer<'static>>,
    cle: PrivateKeyDer<'static>,
}

struct Banc {
    dossier: tempfile::TempDir,
    pki: PathBuf,
    web: SocketAddr,
    passerelle: barbacane_passerelle::Config,
    cle_audit_pub: PathBuf,
    admin01: Ident,
}

fn racine() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn executer(c: &mut Command) -> Vec<u8> {
    let s = c.output().unwrap();
    assert!(
        s.status.success(),
        "{c:?} : {}{}",
        String::from_utf8_lossy(&s.stdout),
        String::from_utf8_lossy(&s.stderr)
    );
    s.stdout
}

fn ident_pem(cert: &Path, cle: &Path) -> Ident {
    Ident {
        chaine: vec![CertificateDer::from_pem_file(cert).unwrap()],
        cle: PrivateKeyDer::from_pem_file(cle).unwrap(),
    }
}

/// Démarre une Console sur le dossier `d` (déjà préparé) ; renvoie son adresse.
fn demarrer(d: &Path, pki: &Path) -> SocketAddr {
    let ecoute = TcpListener::bind("127.0.0.1:0").unwrap();
    let web = ecoute.local_addr().unwrap();
    let texte = format!(
        "mode = test\nadresse = 127.0.0.1\nport = {}\nchaine_serveur = {p}/serveur/chaine.pem\ncle_serveur = {p}/serveur/cle.pem\nca_administrateurs = {p}/ca-administrateurs/cert.pem\ncrl_administrateurs = {p}/ca-administrateurs/crl.pem\ncle_ca_administrateurs = {p}/ca-administrateurs/cle.pem\ncomptes = {d}/comptes\npasserelle = {d}/passerelle.conf\ncle_audit_publique = {d}/audit.pub\n",
        web.port(),
        p = pki.display(),
        d = d.display(),
    );
    std::fs::write(d.join("web.conf"), &texte).unwrap();
    let w = Web::nouveau(Config::analyser(&texte).unwrap()).unwrap();
    std::thread::spawn(move || servir(ecoute, w));
    web
}

fn banc() -> Banc {
    let dossier = tempfile::tempdir().unwrap();
    let d = dossier.path().to_path_buf();
    let pki = d.join("pki");
    executer(
        Command::new(racine().join("serveur/pki/racine-test.sh"))
            .arg("--cas-de-test")
            .arg(&pki),
    );
    let admin01 = ident_pem(
        &pki.join("administrateurs/admin-01.cert.pem"),
        &pki.join("administrateurs/admin-01.cle.pem"),
    );
    // Fichier des comptes au format v2.1.0 (produit par « barbacane-web compte »).
    let l = ligne_compte(
        "admin-01",
        Role::Administrateur,
        &admin01.chaine[0],
        MDP_ADMIN,
    )
    .unwrap();
    std::fs::write(d.join("comptes"), format!("{l}\n")).unwrap();
    std::fs::set_permissions(d.join("comptes"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let cle_audit_pub = d.join("audit.pub");
    std::fs::write(
        &cle_audit_pub,
        CleAudit::depuis_pem(&CleAudit::generer().unwrap())
            .unwrap()
            .publique()
            .pem(),
    )
    .unwrap();
    let conf_passerelle = format!(
        "mode = test\nadresse = 127.0.0.1\nport = 41001\nport_enrolement = 41002\nchaine_serveur = {p}/serveur/chaine.pem\ncle_serveur = {p}/serveur/cle.pem\nca_bornes = {p}/ca-bornes/cert.pem\ncle_ca_bornes = {p}/ca-bornes/cle.pem\ncrl_bornes = {p}/ca-bornes/crl.pem\nregistre = {}\n",
        d.join("etat").display(),
        p = pki.display()
    );
    std::fs::write(d.join("passerelle.conf"), &conf_passerelle).unwrap();
    let passerelle = barbacane_passerelle::Config::analyser(&conf_passerelle).unwrap();
    std::fs::set_permissions(
        pki.join("ca-administrateurs/cle.pem"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    let web = demarrer(&d, &pki);
    Banc {
        dossier,
        pki,
        web,
        passerelle,
        cle_audit_pub,
        admin01,
    }
}

struct Rep {
    statut: u16,
    entetes: String,
    corps: Vec<u8>,
}

impl Rep {
    fn texte(&self) -> String {
        String::from_utf8_lossy(&self.corps).into_owned()
    }
    fn cookie(&self) -> Option<String> {
        let i = self.entetes.find("__Host-barbacane=")? + 17;
        let id = self.entetes[i..].split(';').next()?;
        (!id.is_empty()).then(|| id.to_owned())
    }
    fn champ(&self, nom: &str) -> String {
        let t = self.texte();
        let m = format!("name=\"{nom}\" value=\"");
        let i = t.find(&m).unwrap_or_else(|| panic!("{nom} absent : {t}")) + m.len();
        t[i..].split('"').next().unwrap().to_owned()
    }
    /// Identifiant de la demande dont le libellé est `libelle`.
    fn demande(&self, libelle: &str) -> String {
        let t = self.texte();
        let i = t
            .find(libelle)
            .unwrap_or_else(|| panic!("« {libelle} » absent : {t}"));
        let m = "name=\"demande\" value=\"";
        let j = t[i..].find(m).unwrap() + i + m.len();
        t[j..].split('"').next().unwrap().to_owned()
    }
    /// Valeur du champ caché `nom` qui suit `avant`.
    fn champ_apres(&self, avant: &str, nom: &str) -> String {
        let t = self.texte();
        let i = t
            .find(avant)
            .unwrap_or_else(|| panic!("« {avant} » absent : {t}"));
        let m = format!("name=\"{nom}\" value=\"");
        let j = t[i..].find(&m).unwrap() + i + m.len();
        t[j..].split('"').next().unwrap().to_owned()
    }
    /// Texte en gras qui suit `avant` (secrets affichés une fois).
    fn gras_apres(&self, avant: &str) -> String {
        let t = self.texte();
        let i = t
            .find(avant)
            .unwrap_or_else(|| panic!("« {avant} » absent : {t}"));
        let j = t[i..].find("<b class=\"b-mono\">").unwrap() + i + 18;
        t[j..].split('<').next().unwrap().to_owned()
    }
}

fn envoyer(b: &Banc, id: &Ident, brut: &[u8]) -> Result<Rep, String> {
    let mut ancres = RootCertStore::empty();
    ancres
        .add(CertificateDer::from_pem_file(b.pki.join("ca-serveur/cert.pem")).unwrap())
        .unwrap();
    let c = ClientConfig::builder_with_provider(Arc::new(fournisseur()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ancres)
        .with_client_auth_cert(id.chaine.clone(), id.cle.clone_key())
        .unwrap();
    let conn = ClientConnection::new(
        Arc::new(c),
        ServerName::try_from("passerelle.barbacane.invalid").unwrap(),
    )
    .unwrap();
    let flux = TcpStream::connect(b.web).unwrap();
    flux.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut tls = StreamOwned::new(conn, flux);
    tls.write_all(brut).map_err(|e| e.to_string())?;
    let mut o = Vec::new();
    tls.read_to_end(&mut o).map_err(|e| e.to_string())?;
    let fin = o
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("réponse sans en-têtes")?;
    let entetes = String::from_utf8_lossy(&o[..fin]).into_owned();
    let statut = entetes.split(' ').nth(1).unwrap().parse().unwrap();
    Ok(Rep {
        statut,
        entetes,
        corps: o[fin + 4..].to_vec(),
    })
}

fn get(b: &Banc, id: &Ident, chemin: &str, cookie: Option<&str>) -> Rep {
    let c = cookie
        .map(|c| format!("Cookie: __Host-barbacane={c}\r\n"))
        .unwrap_or_default();
    envoyer(
        b,
        id,
        format!("GET {chemin} HTTP/1.1\r\nHost: admin\r\n{c}\r\n").as_bytes(),
    )
    .unwrap()
}

fn post(b: &Banc, id: &Ident, chemin: &str, cookie: &str, champs: &[(&str, &str)]) -> Rep {
    let mut s = form_urlencoded::Serializer::new(String::new());
    for (k, v) in champs {
        s.append_pair(k, v);
    }
    let corps = s.finish();
    envoyer(
        b,
        id,
        format!(
            "POST {chemin} HTTP/1.1\r\nHost: admin\r\nCookie: __Host-barbacane={cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{corps}",
            corps.len()
        )
        .as_bytes(),
    )
    .unwrap()
}

/// Connexion : (réponse du POST, cookie).
fn tenter(b: &Banc, id: &Ident, ident: &str, mdp: &str) -> (Rep, Option<String>) {
    let page = get(b, id, "/connexion", None);
    let pre = page.cookie().unwrap();
    let r = post(
        b,
        id,
        "/connexion",
        &pre,
        &[
            ("csrf", &page.champ("csrf")),
            ("identifiant", ident),
            ("mot_de_passe", mdp),
        ],
    );
    let c = r.cookie();
    (r, c)
}

/// Session : (cookie, jeton CSRF), page d'arrivée `arrivee` (tableau ou mot de passe).
fn connecter(b: &Banc, id: &Ident, ident: &str, mdp: &str, arrivee: &str) -> (String, String) {
    let (r, c) = tenter(b, id, ident, mdp);
    assert_eq!(r.statut, 303, "{}", r.texte());
    let c = c.unwrap();
    let t = get(b, id, arrivee, Some(&c));
    assert_eq!(t.statut, 200, "{arrivee} : {}", t.texte());
    let csrf = t.champ("csrf");
    (c, csrf)
}

/// Relit un `.p12` avec `openssl pkcs12` (MAC et déchiffrement vérifiés) : identité TLS.
fn ouvrir_p12(d: &Path, nom: &str, octets: &[u8], mdp: &str) -> Ident {
    let f = d.join(format!("{nom}.p12"));
    std::fs::write(&f, octets).unwrap();
    let pass = format!("pass:{mdp}");
    let cert = executer(
        Command::new("openssl")
            .args(["pkcs12", "-in"])
            .arg(&f)
            .args(["-passin", &pass, "-clcerts", "-nokeys"]),
    );
    let cle = executer(
        Command::new("openssl")
            .args(["pkcs12", "-in"])
            .arg(&f)
            .args(["-passin", &pass, "-nocerts", "-nodes"]),
    );
    let info = executer(
        Command::new("openssl")
            .args(["pkcs12", "-in"])
            .arg(&f)
            .args(["-passin", &pass, "-info", "-noout"]),
    );
    let _ = info;
    // Mauvais mot de passe : refusé par openssl (MAC).
    let s = Command::new("openssl")
        .args(["pkcs12", "-in"])
        .arg(&f)
        .args(["-passin", "pass:mauvais-mot-de-passe", "-nokeys"])
        .output()
        .unwrap();
    assert!(!s.status.success(), "mauvais mot de passe accepté");
    Ident {
        chaine: vec![CertificateDer::from_pem_slice(&cert).unwrap()],
        cle: PrivateKeyDer::from_pem_slice(&cle).unwrap(),
    }
}

/// Secrets d'une remise : (mot de passe provisoire, identité TLS du .p12). `demandeur` : le
/// mot de passe provisoire lui est remis (séparation des remises), pas au validateur `par`.
fn remise(
    b: &Banc,
    par: &Ident,
    c: &str,
    csrf: &str,
    r: &Rep,
    nom: &str,
    demandeur: Option<(&Ident, &str, &str)>,
) -> (String, Ident) {
    let provisoire = match demandeur {
        None => r.gras_apres("Mot de passe provisoire"),
        Some((id, cd, sd)) => {
            assert!(
                !r.texte().contains("Mot de passe provisoire ("),
                "le validateur ne voit pas le mot de passe provisoire"
            );
            let l = get(b, id, "/comptes", Some(cd));
            let jeton = l.champ_apres("action=\"/comptes/remise\"", "jeton");
            let p = post(
                b,
                id,
                "/comptes/remise",
                cd,
                &[("csrf", sd), ("jeton", &jeton)],
            );
            assert_eq!(p.statut, 200, "{}", p.texte());
            let deux = post(
                b,
                id,
                "/comptes/remise",
                cd,
                &[("csrf", sd), ("jeton", &jeton)],
            );
            assert_eq!(deux.statut, 404, "remise unique");
            let autre = post(
                b,
                par,
                "/comptes/remise",
                c,
                &[("csrf", csrf), ("jeton", &jeton)],
            );
            assert_eq!(autre.statut, 404);
            p.gras_apres("Mot de passe provisoire")
        }
    };
    let mdp_p12 = r.gras_apres("Mot de passe du fichier .p12");
    let jeton = r.champ("jeton");
    let p = post(
        b,
        par,
        "/comptes/p12",
        c,
        &[("csrf", csrf), ("jeton", &jeton)],
    );
    assert_eq!(p.statut, 200, "{}", p.texte());
    assert!(p.entetes.contains("application/x-pkcs12"));
    assert!(p.entetes.contains(&format!("barbacane-{nom}.p12")));
    let deux = post(
        b,
        par,
        "/comptes/p12",
        c,
        &[("csrf", csrf), ("jeton", &jeton)],
    );
    assert_eq!(deux.statut, 404, "téléchargement unique");
    let id = ouvrir_p12(b.dossier.path(), nom, &p.corps, &mdp_p12);
    (provisoire, id)
}

fn journal(b: &Banc) -> (Vec<u8>, Vec<String>) {
    let contenu = Admin::ouvrir(b.passerelle.clone())
        .unwrap()
        .stockage
        .journal_audit()
        .lire()
        .unwrap();
    verifier(&contenu, &ClePublique::lire(&b.cle_audit_pub).unwrap(), &[])
        .expect("journal d'audit intègre");
    let actions = contenu
        .split(|o| *o == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|l| match Enregistrement::analyser(l).ok()?.evenement {
            Evenement::Administration { action } => Some(action),
            _ => None,
        })
        .collect();
    (contenu, actions)
}

fn premier_mdp(b: &Banc, id: &Ident, ident: &str, provisoire: &str) -> (String, String) {
    let (c, csrf) = connecter(b, id, ident, provisoire, "/mot-de-passe");
    // Tout le reste est refusé tant que le mot de passe provisoire n'est pas changé.
    let t = get(b, id, "/tableau", Some(&c));
    assert_eq!(t.statut, 303);
    assert!(t.entetes.contains("Location: /mot-de-passe"));
    let r = post(
        b,
        id,
        "/enrolement/jeton",
        &c,
        &[("csrf", &csrf), ("site", "site-1")],
    );
    assert_eq!(r.statut, 403);
    let nouveau = "Nouvelle phrase de passe 2026, choisie";
    let faible = post(
        b,
        id,
        "/mot-de-passe",
        &c,
        &[
            ("csrf", &csrf),
            ("actuel", provisoire),
            ("nouveau", "abcdefgh"),
            ("confirmation", "abcdefgh"),
        ],
    );
    assert_eq!(faible.statut, 400);
    assert!(faible.texte().contains("trop court"));
    let r = post(
        b,
        id,
        "/mot-de-passe",
        &c,
        &[
            ("csrf", &csrf),
            ("actuel", provisoire),
            ("nouveau", nouveau),
            ("confirmation", nouveau),
        ],
    );
    assert_eq!(r.statut, 303, "{}", r.texte());
    let t = get(b, id, "/tableau", Some(&c));
    assert_eq!(t.statut, 200);
    (c, t.champ("csrf"))
}

#[test]
fn comptes_double_validation_roles_et_certificats() {
    let b = banc();
    let d = b.dossier.path();
    // Migration v2.1.0 : base créée, compte repris (même mot de passe, même certificat).
    let base = Comptes::ouvrir(&d.join("etat")).unwrap();
    assert!(base.existe());
    let (c1, s1) = connecter(&b, &b.admin01, "admin-01", MDP_ADMIN, "/tableau");
    let (_, a) = journal(&b);
    assert!(a.contains(&"migration-comptes-2.1.0:1".to_owned()), "{a:?}");
    let l = get(&b, &b.admin01, "/comptes", Some(&c1));
    assert_eq!(l.statut, 200);
    assert!(l.texte().contains("migration-2.1.0"));
    // CSRF absent ou faux : refusé.
    for jeton in ["", "0000"] {
        let r = post(
            &b,
            &b.admin01,
            "/comptes/creer",
            &c1,
            &[("csrf", jeton), ("identifiant", "x"), ("role", "lecture")],
        );
        assert_eq!(r.statut, 403);
    }
    // Dernier administrateur : ni désactivation, ni rétrogradation, ni révocation.
    for (route, champs) in [
        ("/comptes/desactiver", vec![]),
        ("/comptes/role", vec![("role", "lecture")]),
        ("/comptes/revoquer", vec![]),
        ("/comptes/supprimer", vec![]),
    ] {
        let mut f = vec![("csrf", s1.as_str()), ("identifiant", "admin-01")];
        f.extend(champs);
        let r = post(&b, &b.admin01, route, &c1, &f);
        assert_eq!(r.statut, 400, "{route}");
        assert!(
            r.texte().contains("dernier administrateur"),
            "{route} : {}",
            r.texte()
        );
    }
    // Seul administrateur : un opérateur ne peut pas être créé sans second administrateur…
    let r = post(
        &b,
        &b.admin01,
        "/comptes/creer",
        &c1,
        &[("csrf", &s1), ("identifiant", "ope"), ("role", "operateur")],
    );
    assert_eq!(r.statut, 200);
    let id_ope = r.demande("Créer le compte ope");
    let r = post(
        &b,
        &b.admin01,
        "/validations/valider",
        &c1,
        &[("csrf", &s1), ("demande", &id_ope)],
    );
    assert_eq!(r.statut, 400, "auto-validation");
    assert!(r.texte().contains("second administrateur"));
    // … mais il crée seul le SECOND administrateur (amorçage, journalisé).
    let r = post(
        &b,
        &b.admin01,
        "/comptes/creer",
        &c1,
        &[
            ("csrf", &s1),
            ("identifiant", "admin-02"),
            ("role", "administrateur"),
        ],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(r.texte().contains("sans second administrateur"));
    let (prov2, id2) = remise(&b, &b.admin01, &c1, &s1, &r, "admin-02", None);
    let (c2, s2) = premier_mdp(&b, &id2, "admin-02", &prov2);
    // Deux administrateurs : plus d'amorçage.
    let r = post(
        &b,
        &b.admin01,
        "/comptes/creer",
        &c1,
        &[
            ("csrf", &s1),
            ("identifiant", "admin-03"),
            ("role", "administrateur"),
        ],
    );
    assert!(
        r.texte().contains("SECOND administrateur doit la valider"),
        "{}",
        r.texte()
    );
    let r = post(
        &b,
        &b.admin01,
        "/validations/annuler",
        &c1,
        &[
            ("csrf", &s1),
            ("demande", &r.demande("Créer le compte admin-03")),
        ],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    // admin-02 valide la création de l'opérateur (demandée par admin-01).
    let r = post(
        &b,
        &id2,
        "/validations/valider",
        &c2,
        &[("csrf", &s2), ("demande", &id_ope)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    let (prov_ope, id_ope_tls) =
        remise(&b, &id2, &c2, &s2, &r, "ope", Some((&b.admin01, &c1, &s1)));
    let (co, so) = premier_mdp(&b, &id_ope_tls, "ope", &prov_ope);
    // Opérateur : exploitation oui, comptes / quarantaine / journal non.
    assert_eq!(get(&b, &id_ope_tls, "/comptes", Some(&co)).statut, 403);
    assert_eq!(get(&b, &id_ope_tls, "/quarantaine", Some(&co)).statut, 403);
    assert_eq!(get(&b, &id_ope_tls, "/audit", Some(&co)).statut, 403);
    assert_eq!(get(&b, &id_ope_tls, "/utilisateurs", Some(&co)).statut, 200);
    let r = post(
        &b,
        &id_ope_tls,
        "/comptes/creer",
        &co,
        &[
            ("csrf", &so),
            ("identifiant", "pirate"),
            ("role", "administrateur"),
        ],
    );
    assert_eq!(r.statut, 403, "opérateur : pas de gestion des comptes");
    let r = post(
        &b,
        &id_ope_tls,
        "/enrolement/jeton",
        &co,
        &[("csrf", &so), ("site", "site-1")],
    );
    assert_eq!(r.statut, 200, "opérateur : enrôlement permis");
    // Compte en lecture seule : créé par admin-02, validé par admin-01.
    let r = post(
        &b,
        &id2,
        "/comptes/creer",
        &c2,
        &[("csrf", &s2), ("identifiant", "lect"), ("role", "lecture")],
    );
    let dem = r.demande("Créer le compte lect");
    let r = post(
        &b,
        &b.admin01,
        "/validations/valider",
        &c1,
        &[("csrf", &s1), ("demande", &dem)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    let (prov_l, id_l) = remise(&b, &b.admin01, &c1, &s1, &r, "lect", Some((&id2, &c2, &s2)));
    let (cl, sl) = premier_mdp(&b, &id_l, "lect", &prov_l);
    for page in [
        "/utilisateurs",
        "/passages",
        "/audit",
        "/comptes",
        "/quarantaine",
        "/iso-bornes",
    ] {
        assert_eq!(
            get(&b, &id_l, page, Some(&cl)).statut,
            403,
            "lecture : {page}"
        );
    }
    for page in ["/tableau", "/enrolement", "/sites", "/maj"] {
        let r = get(&b, &id_l, page, Some(&cl));
        assert_eq!(r.statut, 200, "lecture : {page}");
        assert!(!r.texte().contains("href=\"/comptes\""), "lien masqué");
    }
    for (route, champs) in [
        ("/sites/mode", vec![("site", "site-1"), ("mode", "aucun")]),
        ("/enrolement/jeton", vec![("site", "site-1")]),
        ("/validations/valider", vec![("demande", "x")]),
    ] {
        let mut f = vec![("csrf", sl.as_str())];
        f.extend(champs);
        assert_eq!(
            post(&b, &id_l, route, &cl, &f).statut,
            403,
            "lecture : {route}"
        );
    }
    // Élévation de « lect » : double validation ; rétrogradation : immédiate.
    let r = post(
        &b,
        &b.admin01,
        "/comptes/role",
        &c1,
        &[
            ("csrf", &s1),
            ("identifiant", "lect"),
            ("role", "administrateur"),
        ],
    );
    let dem = r.demande("Passer lect administrateur");
    let r = post(
        &b,
        &b.admin01,
        "/validations/valider",
        &c1,
        &[("csrf", &s1), ("demande", &dem)],
    );
    assert_eq!(r.statut, 400, "auto-validation de l'élévation");
    let r = post(
        &b,
        &b.admin01,
        "/validations/annuler",
        &c1,
        &[("csrf", &s1), ("demande", &dem)],
    );
    assert_eq!(r.statut, 200);
    // Séparation des remises : admin-02 a reçu le .p12 de « ope » → il ne peut pas réinitialiser
    // son mot de passe ; admin-01 le peut, mais ne peut alors plus recevoir son certificat.
    let r = post(
        &b,
        &id2,
        "/comptes/reinitialiser",
        &c2,
        &[("csrf", &s2), ("identifiant", "ope")],
    );
    assert_eq!(r.statut, 400);
    assert!(
        r.texte().contains("séparation des remises"),
        "{}",
        r.texte()
    );
    let r = post(
        &b,
        &b.admin01,
        "/comptes/reinitialiser",
        &c1,
        &[("csrf", &s1), ("identifiant", "ope")],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(!r.gras_apres("Mot de passe provisoire").is_empty());
    let r = post(
        &b,
        &id2,
        "/comptes/emettre",
        &c2,
        &[("csrf", &s2), ("identifiant", "ope")],
    );
    let dem = r.demande("Émettre un nouveau certificat pour ope");
    let r = post(
        &b,
        &b.admin01,
        "/validations/valider",
        &c1,
        &[("csrf", &s1), ("demande", &dem)],
    );
    assert_eq!(r.statut, 400);
    assert!(
        r.texte().contains("séparation des remises"),
        "{}",
        r.texte()
    );
    assert_eq!(
        get(&b, &id_ope_tls, "/tableau", Some(&co)).statut,
        303,
        "mot de passe réinitialisé : changement imposé"
    );
    // Révocation du certificat de l'opérateur : validée par admin-02, CRL republiée,
    // connexion TLS refusée ensuite.
    let r = post(
        &b,
        &b.admin01,
        "/comptes/revoquer",
        &c1,
        &[("csrf", &s1), ("identifiant", "ope")],
    );
    let dem = r.demande("Révoquer le certificat de ope");
    let r = post(
        &b,
        &id2,
        "/validations/valider",
        &c2,
        &[("csrf", &s2), ("demande", &dem)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(r.texte().contains("CRL republiée"));
    assert!(
        envoyer(&b, &id_ope_tls, b"GET /connexion HTTP/1.1\r\n\r\n").is_err(),
        "certificat révoqué : refus à la poignée de main"
    );
    // Révocation massive d'un site : deux bornes actives, double validation.
    let adm = Admin::ouvrir(b.passerelle.clone()).unwrap();
    let t = maintenant();
    adm.stockage
        .transaction(|r| {
            for (i, uuid) in [
                "11111111-2222-4333-8444-555555555551",
                "11111111-2222-4333-8444-555555555552",
            ]
            .iter()
            .enumerate()
            {
                r.bornes.push(Borne {
                    uuid: (*uuid).into(),
                    nom: format!("borne-{i}"),
                    site: "site-r".into(),
                    statut: StatutBorne::Active,
                    certificat_pem: String::new(),
                    serie: format!("4{i}"),
                    serie_precedente: None,
                    emis_le: t,
                    expire_le: t + 90 * 86400,
                    derniere_vue: Some(t),
                    ecart_horloge_s: Some(0),
                    dernier_battement: None,
                    machine: None,
                });
            }
            Ok(())
        })
        .unwrap();
    let r = post(
        &b,
        &id2,
        "/bornes/revoquer-site",
        &c2,
        &[
            ("csrf", &s2),
            ("site", "site-r"),
            ("motif", "volee"),
            ("confirmation", "site-x"),
        ],
    );
    assert_eq!(r.statut, 400, "nom du site mal retapé");
    let r = post(
        &b,
        &id2,
        "/bornes/revoquer-site",
        &c2,
        &[
            ("csrf", &s2),
            ("site", "site-r"),
            ("motif", "volee"),
            ("confirmation", "site-r"),
        ],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    let dem = r.demande("Révoquer toutes les bornes du site site-r");
    assert!(
        adm.stockage
            .lire()
            .unwrap()
            .bornes
            .iter()
            .all(|b| b.statut == StatutBorne::Active)
    );
    let r = post(
        &b,
        &b.admin01,
        "/validations/valider",
        &c1,
        &[("csrf", &s1), ("demande", &dem)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(r.texte().contains("2 bornes révoquées"));
    assert!(
        adm.stockage
            .lire()
            .unwrap()
            .bornes
            .iter()
            .all(|b| b.statut != StatutBorne::Active)
    );
    // Suppression de admin-02 demandée par admin-01, validée par admin-02 lui-même (il reste
    // admin-01) ; ensuite admin-01 est de nouveau le dernier administrateur.
    let r = post(
        &b,
        &b.admin01,
        "/comptes/supprimer",
        &c1,
        &[("csrf", &s1), ("identifiant", "admin-02")],
    );
    let dem = r.demande("Supprimer le compte admin-02");
    let r = post(
        &b,
        &id2,
        "/validations/valider",
        &c2,
        &[("csrf", &s2), ("demande", &dem)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(
        envoyer(&b, &id2, b"GET /tableau HTTP/1.1\r\n\r\n").is_err(),
        "compte supprimé : son certificat est révoqué"
    );
    let r = post(
        &b,
        &b.admin01,
        "/comptes/desactiver",
        &c1,
        &[("csrf", &s1), ("identifiant", "admin-01")],
    );
    assert!(r.texte().contains("dernier administrateur"));
    // Amorçage unique : seul de nouveau, admin-01 ne peut PAS créer seul un administrateur
    // (sinon : rétrograder l'autre puis créer un complice) ; « reamorcer » (console locale) le rouvre.
    let r = post(
        &b,
        &b.admin01,
        "/comptes/creer",
        &c1,
        &[
            ("csrf", &s1),
            ("identifiant", "admin-04"),
            ("role", "administrateur"),
        ],
    );
    assert!(
        r.texte().contains("SECOND administrateur doit la valider"),
        "{}",
        r.texte()
    );
    let r = post(
        &b,
        &b.admin01,
        "/validations/annuler",
        &c1,
        &[
            ("csrf", &s1),
            ("demande", &r.demande("Créer le compte admin-04")),
        ],
    );
    assert_eq!(r.statut, 200);
    barbacane_web::reamorcer(&d.join("passerelle.conf")).unwrap();
    let r = post(
        &b,
        &b.admin01,
        "/comptes/creer",
        &c1,
        &[
            ("csrf", &s1),
            ("identifiant", "admin-04"),
            ("role", "administrateur"),
        ],
    );
    assert!(
        r.texte().contains("sans second administrateur"),
        "{}",
        r.texte()
    );
    // Journal : demandes, validations, refus ; aucun secret.
    let (brut, a) = journal(&b);
    let brut = String::from_utf8_lossy(&brut);
    for x in [
        "creation-sans-double-validation:admin-02:seul-administrateur",
        "validation-refusee:auto-validation",
        "compte-cree:ope:operateur",
        "p12-telecharge:ope",
        "mot-de-passe-change",
        "compte-supprime:admin-02",
        "annulation:elevation-compte",
        "refus:comptes-reinitialiser:ope",
        "mot-de-passe-remis:ope",
        "reamorcage-local",
    ] {
        assert!(a.iter().any(|y| y.starts_with(x)), "{x} : {a:?}");
    }
    assert!(
        a.iter()
            .any(|y| y.starts_with("demande:creation-compte:ope:"))
    );
    assert!(
        a.iter()
            .any(|y| y.starts_with("validation:creation-compte:ope:"))
    );
    assert!(
        a.iter()
            .any(|y| y.starts_with("validation:revocation-site:site-r:"))
    );
    for secret in [
        prov2.as_str(),
        prov_ope.as_str(),
        prov_l.as_str(),
        MDP_ADMIN,
    ] {
        assert!(!brut.contains(secret), "secret dans le journal");
    }
    let base =
        std::fs::read_to_string(Comptes::ouvrir(&d.join("etat")).unwrap().fichier()).unwrap();
    assert!(!base.contains(&prov_l), "seul le hachage est conservé");
}

#[test]
fn migration_conservee_au_redemarrage_et_certificats_de_la_ceremonie() {
    let b = banc();
    let d = b.dossier.path();
    let (c1, s1) = connecter(&b, &b.admin01, "admin-01", MDP_ADMIN, "/tableau");
    // Le certificat révoqué par la cérémonie (CRL de racine-test.sh) reste refusé : la CRL
    // publiée par la Console reprend ses révocations.
    let revoque = ident_pem(
        &b.pki.join("administrateurs/admin-revoque.cert.pem"),
        &b.pki.join("administrateurs/admin-revoque.cle.pem"),
    );
    assert!(envoyer(&b, &revoque, b"GET /connexion HTTP/1.1\r\n\r\n").is_err());
    let r = post(
        &b,
        &b.admin01,
        "/comptes/role",
        &c1,
        &[
            ("csrf", &s1),
            ("identifiant", "admin-01"),
            ("role", "lecture"),
        ],
    );
    assert_eq!(r.statut, 400);
    // Le fichier v2.1.0 n'est plus lu : le modifier ne change rien ; un second démarrage garde
    // la base (pas de nouvelle importation).
    std::fs::write(d.join("comptes"), "").unwrap();
    let web2 = demarrer(d, &b.pki);
    let b2 = Banc {
        dossier: tempfile::tempdir().unwrap(),
        pki: b.pki.clone(),
        web: web2,
        passerelle: b.passerelle.clone(),
        cle_audit_pub: b.cle_audit_pub.clone(),
        admin01: ident_pem(
            &b.pki.join("administrateurs/admin-01.cert.pem"),
            &b.pki.join("administrateurs/admin-01.cle.pem"),
        ),
    };
    connecter(&b2, &b2.admin01, "admin-01", MDP_ADMIN, "/tableau");
    let (_, a) = journal(&b);
    assert_eq!(
        a.iter()
            .filter(|x| x.starts_with("migration-comptes"))
            .count(),
        1
    );
    // Clé de la CA des administrateurs lisible par d'autres comptes : démarrage refusé.
    let cle = b.pki.join("ca-administrateurs/cle.pem");
    std::fs::set_permissions(&cle, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Web::nouveau(Config::lire(&d.join("web.conf")).unwrap()).is_err());
    std::fs::set_permissions(&cle, std::fs::Permissions::from_mode(0o400)).unwrap();
    let k = Comptes::ouvrir(&d.join("etat")).unwrap().lire().unwrap();
    let k = k.compte("admin-01").unwrap();
    assert!(k.dernier_acces.is_some());
    assert!(
        k.serie_certificat.is_some(),
        "numéro de série relevé à la connexion"
    );
}

/// v2.6.0 : PIN de borne défini dans la Console (mot de passe exigé, politique, jamais en clair),
/// liste publiée pour les bornes (version croissante), retrait par un administrateur, journal.
#[test]
fn pin_de_borne_defini_publie_et_retire() {
    use barbacane_passerelle::pins_admin;
    use barbacane_protocole::administration::empreinte_pin;
    const PIN: &str = "502817";
    let b = banc();
    let d = b.dossier.path();
    let reg = d.join("etat");
    let (c, s) = connecter(&b, &b.admin01, "admin-01", MDP_ADMIN, "/tableau");
    // Liste publiée au démarrage : vide (serveur migré, aucun PIN).
    let e0 = pins_admin::lire_export(&reg).unwrap().unwrap();
    assert!(e0.entrees.is_empty());
    let p = get(&b, &b.admin01, "/pin-borne", Some(&c));
    assert_eq!(p.statut, 200);
    assert!(p.texte().contains("Aucun PIN de borne"), "{}", p.texte());
    let essai = |actuel: &str, nouveau: &str, conf: &str| {
        post(
            &b,
            &b.admin01,
            "/pin-borne",
            &c,
            &[
                ("csrf", &s),
                ("actuel", actuel),
                ("nouveau", nouveau),
                ("confirmation", conf),
            ],
        )
    };
    for (m, n, k, attendu) in [
        ("mauvais mot de passe", PIN, PIN, "actuel incorrect"),
        (MDP_ADMIN, "123456", "123456", "trop simple"),
        (MDP_ADMIN, "12345", "12345", "6 chiffres"),
        (MDP_ADMIN, PIN, "502818", "confirmation"),
    ] {
        let r = essai(m, n, k);
        assert_eq!(r.statut, 400, "{n}");
        assert!(r.texte().contains(attendu), "{attendu} : {}", r.texte());
    }
    let r = essai(MDP_ADMIN, PIN, PIN);
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(r.texte().contains("PIN de borne enregistré"));
    let e1 = pins_admin::lire_export(&reg).unwrap().unwrap();
    assert!(e1.version_cache > e0.version_cache);
    assert_eq!(e1.entrees.len(), 1);
    let x = &e1.entrees[0];
    assert_eq!(x.identifiant, "admin-01");
    // L'empreinte publiée est celle du PIN, poivrée par le poivre des bornes du serveur.
    let stockage = Admin::ouvrir(b.passerelle.clone()).unwrap().stockage;
    let poivre = barbacane_passerelle::utilisateurs::Utilisateurs::ouvrir(&stockage)
        .unwrap()
        .poivre_pins_bornes()
        .unwrap();
    let sel: [u8; 16] = hex::decode(&x.sel).unwrap().try_into().unwrap();
    assert_eq!(
        hex::encode(empreinte_pin(&poivre, &sel, PIN).unwrap()),
        x.empreinte
    );
    let cache = pins_admin::cache_pour(Some(&e1), &poivre, maintenant());
    assert!(cache.entree("admin-01").is_some());
    // Même PIN : refusé.
    let r = essai(MDP_ADMIN, PIN, PIN);
    assert!(r.texte().contains("différent de l"), "{}", r.texte());
    // Jamais le PIN en clair dans le registre ni dans le journal.
    let mut fichiers = vec![reg.clone()];
    while let Some(f) = fichiers.pop() {
        if f.is_dir() {
            fichiers.extend(std::fs::read_dir(&f).unwrap().map(|e| e.unwrap().path()));
        } else {
            let o = std::fs::read(&f).unwrap();
            assert!(
                !o.windows(PIN.len()).any(|w| w == PIN.as_bytes()),
                "PIN en clair dans {}",
                f.display()
            );
        }
    }
    let p = get(&b, &b.admin01, "/pin-borne", Some(&c));
    assert!(p.texte().contains("PIN en place"));
    // Sauvegarde restaurée sur un serveur réinstallé : poivre neuf, vu au démarrage de la Console.
    std::fs::remove_file(reg.join("utilisateurs/poivre-pin")).unwrap();
    drop(Web::nouveau(Config::lire(&d.join("web.conf")).unwrap()).unwrap());
    let vide = pins_admin::lire_export(&reg).unwrap().unwrap();
    assert!(vide.entrees.is_empty() && vide.version_cache > e1.version_cache);
    for (page, attendu) in [
        ("/pin-borne", "PIN à refaire"),
        ("/comptes", "PIN de borne à refaire par son titulaire"),
        ("/tableau", "PIN de borne à refaire :</b> admin-01"),
    ] {
        let p = get(&b, &b.admin01, page, Some(&c));
        assert!(p.texte().contains(attendu), "{page} : {}", p.texte());
    }
    let r = essai(MDP_ADMIN, PIN, PIN);
    assert_eq!(r.statut, 200, "{}", r.texte());
    let p = get(&b, &b.admin01, "/tableau", Some(&c));
    assert!(!p.texte().contains("à refaire"), "{}", p.texte());
    // Retrait par un administrateur (page Comptes) : la liste change de version.
    let r = post(
        &b,
        &b.admin01,
        "/comptes/retirer-pin",
        &c,
        &[("csrf", &s), ("identifiant", "admin-01")],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    let e2 = pins_admin::lire_export(&reg).unwrap().unwrap();
    assert!(e2.version_cache > e1.version_cache && e2.entrees.is_empty());
    let (_, a) = journal(&b);
    for attendu in [
        "pin-borne-defini",
        "pin-borne-refuse",
        "pin-borne-retire:admin-01",
    ] {
        assert!(a.iter().any(|x| x == attendu), "{attendu} : {a:?}");
    }
}

/// v2.10.0 : page Serveur, préréglage, mode administrateur seul (mot de passe redemandé, verrou,
/// journal), sauvegarde, dépôt d'une mise à jour, état daté.
#[test]
fn administrateur_seul_prereglage_et_serveur() {
    let b = banc();
    let a = &b.admin01;
    let (c, s) = connecter(&b, a, "admin-01", MDP_ADMIN, "/tableau");
    let envoi = |route: &str, champs: &[(&str, &str)]| {
        let mut v = vec![("csrf", s.as_str())];
        v.extend_from_slice(champs);
        post(&b, a, route, &c, &v)
    };
    let registre = b.passerelle.registre.clone();

    // Double validation : la demande du seul administrateur reste en attente.
    let p = get(&b, a, "/serveur", Some(&c));
    assert_eq!(p.statut, 200, "{}", p.texte());
    assert!(!p.texte().contains("Administrateur seul</b>"));
    assert!(p.texte().contains("Aucune sauvegarde planifiée"));
    let r = envoi("/serveur/preregle", &[("profil", "dr")]);
    assert!(r.texte().contains("SECOND administrateur doit la valider"));
    let d = r.demande("Appliquer le préréglage");
    let r = envoi(
        "/validations/valider",
        &[("demande", &d), ("mot_de_passe", MDP_ADMIN)],
    );
    assert_eq!(r.statut, 400, "mot de passe sans le mode : refusé");
    assert!(!registre.join("profil").exists());

    // Passage en administrateur seul : mot de passe exigé.
    let r = envoi("/serveur/administrateur-seul", &[("mot_de_passe", "faux")]);
    assert_eq!(r.statut, 400);
    assert!(r.texte().contains("mot de passe incorrect"));
    let r = envoi(
        "/serveur/administrateur-seul",
        &[("mot_de_passe", MDP_ADMIN)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(r.texte().contains("Administrateur seul</b>"), "bandeau");
    assert!(
        get(&b, a, "/tableau", Some(&c))
            .texte()
            .contains("Administrateur seul</b>"),
        "bandeau sur chaque page"
    );

    // Confirmation : sans mot de passe ou avec un faux, rien ne change.
    for m in ["", "faux"] {
        let r = envoi(
            "/validations/valider",
            &[("demande", &d), ("mot_de_passe", m), ("retour", "reglages")],
        );
        assert_eq!(r.statut, 400);
    }
    assert!(!registre.join("profil").exists());
    let r = envoi(
        "/validations/valider",
        &[
            ("demande", &d),
            ("mot_de_passe", MDP_ADMIN),
            ("retour", "reglages"),
        ],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(r.texte().contains("Diffusion Restreinte (II 901) appliqué"));
    assert_eq!(
        std::fs::read_to_string(registre.join("profil"))
            .unwrap()
            .trim(),
        "dr"
    );
    assert!(registre.join("serveur/plan").exists());

    // État daté : l'écart « administrateur seul » y figure ; aucun profil inventé.
    let e = get(&b, a, "/serveur/reglages/etat?profil=dr", Some(&c));
    assert_eq!(e.statut, 200);
    assert!(e.entetes.contains("reglages-barbacane-dr-"));
    assert!(e.texte().contains("mode administrateur seul"));
    assert!(e.texte().contains("IGI 1300 : non couverte"));
    assert_eq!(
        get(&b, a, "/serveur/reglages?profil=igi1300", Some(&c)).statut,
        404
    );

    // Compte créé seul : certificat et mot de passe provisoire remis au même administrateur.
    let r = envoi(
        "/comptes/creer",
        &[("identifiant", "op-01"), ("role", "operateur")],
    );
    assert!(r.texte().contains("confirmez-la avec votre mot de passe"));
    let d = r.demande("Créer le compte op-01");
    let r = envoi(
        "/validations/valider",
        &[("demande", &d), ("mot_de_passe", MDP_ADMIN)],
    );
    let (provisoire, op) = remise(&b, a, &c, &s, &r, "op-01", None);
    let (co, so) = premier_mdp(&b, &op, "op-01", &provisoire);
    // L'opérateur ne voit ni ne change rien de la page Serveur.
    assert_eq!(get(&b, &op, "/serveur", Some(&co)).statut, 403);
    for route in [
        "/serveur/administrateur-seul",
        "/serveur/double-validation",
        "/serveur/sauvegarder",
        "/serveur/maj",
        "/serveur/maj/depot",
    ] {
        let r = post(&b, &op, route, &co, &[("csrf", &so)]);
        assert_eq!(r.statut, 403, "{route}");
    }
    // Mot de passe d'un compte dont on a reçu le certificat : le mot de passe est redemandé.
    let r = envoi("/comptes/reinitialiser", &[("identifiant", "op-01")]);
    assert_eq!(r.statut, 400);
    let r = envoi(
        "/comptes/reinitialiser",
        &[("identifiant", "op-01"), ("mot_de_passe", MDP_ADMIN)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());

    // Sauvegarde demandée : une par heure.
    assert_eq!(envoi("/serveur/sauvegarder", &[]).statut, 200);
    assert_eq!(envoi("/serveur/sauvegarder", &[]).statut, 400);
    let r = envoi(
        "/serveur/sauvegarde",
        &[
            ("frequence", "quotidien"),
            ("heure", "25:00"),
            ("garder", "7"),
        ],
    );
    assert_eq!(r.statut, 400);

    // Mise à jour : dépôt en flux, jamais appliquée sans l'état écrit par root.
    let depot = |jeton: &str| {
        let corps = format!(
            "--x\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{jeton}\r\n--x\r\nContent-Disposition: form-data; name=\"fichier\"; filename=\"a.bms\"\r\n\r\npaquet\r\n--x\r\nContent-Disposition: form-data; name=\"signature\"; filename=\"a.minisig\"\r\n\r\nsignature\r\n--x--\r\n"
        );
        envoyer(
            &b,
            a,
            format!(
                "POST /serveur/maj/depot HTTP/1.1\r\nHost: admin\r\nCookie: __Host-barbacane={c}\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: {}\r\n\r\n{corps}",
                corps.len()
            )
            .as_bytes(),
        )
        .unwrap()
    };
    assert_eq!(depot("faux").statut, 403);
    assert!(!registre.join("serveur/maj-depot").exists());
    let r = depot(&s);
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert_eq!(
        std::fs::read(registre.join("serveur/depot/paquet.bms")).unwrap(),
        b"paquet"
    );
    assert!(registre.join("serveur/maj-depot").exists());
    let h = "a".repeat(64);
    assert_eq!(envoi("/serveur/maj", &[("sha256", &h)]).statut, 400);
    barbacane_passerelle::sauvegarde::ecrire_etat(
        &Admin::ouvrir(b.passerelle.clone()).unwrap().stockage,
        format!(
            "{{\"le\":{},\"version\":\"2.10.0\",\"maj\":{{\"paquet\":{{\"sha256\":\"{h}\",\"logiciel\":\"2.11.0\",\"version\":21100,\"date\":\"2027-01-01\",\"octets\":6}},\"refus\":null,\"en_cours\":false,\"resultat\":null}}}}",
            maintenant()
        )
        .as_bytes(),
    )
    .unwrap();
    let r = envoi("/serveur/maj", &[("sha256", &h)]);
    assert_eq!(r.statut, 200, "{}", r.texte());
    let d = r.demande("Mettre à jour le serveur en 2.11.0");
    assert!(!registre.join("serveur/maj-demande").exists());
    let r = envoi(
        "/validations/valider",
        &[
            ("demande", &d),
            ("mot_de_passe", MDP_ADMIN),
            ("retour", "serveur"),
        ],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert_eq!(
        std::fs::read_to_string(registre.join("serveur/maj-demande"))
            .unwrap()
            .trim(),
        h
    );

    // Retour immédiat à la double validation.
    let r = envoi("/serveur/double-validation", &[]);
    assert_eq!(r.statut, 200);
    assert!(!r.texte().contains("Administrateur seul</b>"));
    let r = envoi("/serveur/preregle", &[("profil", "nis2")]);
    let d = r.demande("Appliquer le préréglage");
    let r = envoi(
        "/validations/valider",
        &[("demande", &d), ("mot_de_passe", MDP_ADMIN)],
    );
    assert_eq!(r.statut, 400);

    let (_, actions) = journal(&b);
    for x in [
        "confirmation-refusee",
        "double-validation-desactivee",
        "validation-seul:preregle:dr:",
        "validation-seul:maj-serveur:",
        "reglages-exportes:dr",
        "sauvegarde-demandee",
        "maj-serveur-deposee",
        "double-validation-retablie",
    ] {
        assert!(
            actions.iter().any(|a| a.starts_with(x)),
            "{x} : {actions:?}"
        );
    }
}

/// Un second administrateur a existé : se retrouver seul en désactivant l'autre ne suffit pas
/// pour lever la double validation ; à plusieurs, l'accord d'un autre est exigé.
#[test]
fn administrateur_seul_jamais_par_eviction() {
    let b = banc();
    let a = &b.admin01;
    let (c, s) = connecter(&b, a, "admin-01", MDP_ADMIN, "/tableau");
    let r = post(
        &b,
        a,
        "/comptes/creer",
        &c,
        &[
            ("csrf", &s),
            ("identifiant", "admin-02"),
            ("role", "administrateur"),
        ],
    );
    let (provisoire, id2) = remise(&b, a, &c, &s, &r, "admin-02", None);
    let (c2, s2) = premier_mdp(&b, &id2, "admin-02", &provisoire);
    let seul = b
        .passerelle
        .registre
        .join("administrateurs/administrateur-seul");
    let demander = || {
        post(
            &b,
            a,
            "/serveur/administrateur-seul",
            &c,
            &[("csrf", &s), ("mot_de_passe", MDP_ADMIN)],
        )
    };
    let r = demander();
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(!seul.exists(), "accord d'un autre exigé");
    let d = r.demande("Désactiver la double validation");
    let r = post(
        &b,
        a,
        "/validations/valider",
        &c,
        &[("csrf", &s), ("demande", &d), ("mot_de_passe", MDP_ADMIN)],
    );
    assert_eq!(r.statut, 400);
    assert!(!seul.exists());
    post(
        &b,
        a,
        "/validations/annuler",
        &c,
        &[("csrf", &s), ("demande", &d)],
    );
    // Éviction : admin-01 désactive admin-02, puis demande seul.
    post(
        &b,
        a,
        "/comptes/desactiver",
        &c,
        &[("csrf", &s), ("identifiant", "admin-02")],
    );
    let r = demander();
    assert_eq!(r.statut, 400);
    assert!(r.texte().contains("à la console du serveur"));
    assert!(!seul.exists());
    // Console locale, puis nouvelle demande : acceptée.
    barbacane_web::reamorcer(&b.dossier.path().join("passerelle.conf")).unwrap();
    assert_eq!(demander().statut, 200);
    assert!(seul.exists());
    let _ = (c2, s2);
}

#[test]
fn module_retire_puis_remis_a_deux_etapes() {
    let b = banc();
    let a = &b.admin01;
    let (c, s) = connecter(&b, a, "admin-01", MDP_ADMIN, "/tableau");
    let envoi = |route: &str, champs: &[(&str, &str)]| {
        let mut v = vec![("csrf", s.as_str())];
        v.extend_from_slice(champs);
        post(&b, a, route, &c, &v)
    };
    let menu = "href=\"/quarantaine\"";
    let r = envoi(
        "/serveur/administrateur-seul",
        &[("mot_de_passe", MDP_ADMIN)],
    );
    assert!(r.texte().contains(menu), "présent par défaut");
    assert_eq!(
        envoi(
            "/serveur/module",
            &[("module", "console"), ("action", "retirer")]
        )
        .statut,
        400,
        "le socle ne se retire pas"
    );
    let changer = |verbe: &str, action: &str| {
        let r = envoi(
            "/serveur/module",
            &[("module", "quarantaine"), ("action", action)],
        );
        let d = r.demande(&format!("{verbe} le module Quarantaine"));
        // Rien ne change avant la confirmation.
        assert_eq!(r.texte().contains(menu), action == "retirer");
        envoi(
            "/validations/valider",
            &[
                ("demande", &d),
                ("mot_de_passe", MDP_ADMIN),
                ("retour", "serveur"),
            ],
        )
    };
    let r = changer("Retirer", "retirer");
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(!r.texte().contains(menu), "rubrique retirée");
    for (statut, r) in [
        (404, get(&b, a, "/quarantaine", Some(&c))),
        (404, envoi("/quarantaine/activer", &[])),
        (200, get(&b, a, "/iso-bornes", Some(&c))),
    ] {
        assert_eq!(r.statut, statut, "{}", r.texte());
    }
    let r = changer("Ajouter", "ajouter");
    assert!(r.statut == 200 && r.texte().contains(menu));
    assert_eq!(get(&b, a, "/quarantaine", Some(&c)).statut, 200);
}

#[test]
fn reseau_des_bornes() {
    let b = banc();
    let a = &b.admin01;
    let (c, s) = connecter(&b, a, "admin-01", MDP_ADMIN, "/tableau");
    let envoi = |route: &str, champs: &[(&str, &str)]| {
        let mut v = vec![("csrf", s.as_str())];
        v.extend_from_slice(champs);
        post(&b, a, route, &c, &v)
    };
    envoi(
        "/serveur/administrateur-seul",
        &[("mot_de_passe", MDP_ADMIN)],
    );
    let r = get(&b, a, "/serveur/reseau", Some(&c));
    assert!(r.statut == 200 && r.texte().contains("Données par le SI"));
    assert_eq!(
        post(
            &b,
            a,
            "/serveur/reseau/liste",
            &c,
            &[("liste", "0c:9d:92:00:00:01")]
        )
        .statut,
        403,
        "jeton anti-CSRF exigé"
    );
    // Saisie à l'avance ; une faute garde le texte tapé et n'écrit rien.
    let r = envoi(
        "/serveur/reseau/liste",
        &[("liste", "0c:9d:92:00:00:01 <b>Hall</b>\nfaux")],
    );
    assert_eq!(r.statut, 400);
    assert!(r.texte().contains("ligne 2") && r.texte().contains("&lt;b&gt;Hall&lt;/b&gt;\nfaux"));
    assert!(r.texte().contains("Aucun équipement déclaré"));
    let r = envoi(
        "/serveur/reseau/liste",
        &[("liste", "0C-9D-92-00-00-01 Hall\r\n0c:9d:92:00:00:02\r\n")],
    );
    assert!(
        r.texte().contains("2 équipements déclarés"),
        "{}",
        r.texte()
    );

    // Adresse du serveur inconnue de la Console : pas de demande possible.
    let plage: &[(&str, &str)] = &[("premiere", "10.20.0.100"), ("nombre", "5")];
    assert_eq!(envoi("/serveur/reseau/regler", plage).statut, 400);
    let stock = barbacane_passerelle::registre::Stockage::ouvrir(&b.passerelle.registre).unwrap();
    let transmettre = |le: u64| {
        let e = format!(
            r#"{{"le":{le},"serveur":"10.20.0.5/24","actif":true,"inconnues":[{{"mac":"d8:5e:d3:00:00:01","vue_le":{le}}}]}}"#
        );
        barbacane_passerelle::reseau::ecrire_etat(&stock, e.as_bytes()).unwrap();
    };
    transmettre(1);
    assert_eq!(
        envoi(
            "/serveur/reseau/regler",
            &[("premiere", "10.20.0.1"), ("nombre", "10")]
        )
        .statut,
        400,
        "plage sur l'adresse du serveur"
    );
    let d = envoi("/serveur/reseau/regler", plage)
        .demande("Donner les adresses des bornes depuis ce serveur");
    assert!(!barbacane_passerelle::reseau::lire(&stock).unwrap().gere);
    let r = envoi(
        "/validations/valider",
        &[
            ("demande", &d),
            ("mot_de_passe", MDP_ADMIN),
            ("retour", "reseau"),
        ],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(
        r.texte().contains("en cours d&#39;application")
            || r.texte().contains("en cours d'application")
    );
    transmettre(barbacane_passerelle::outils::maintenant() + 1);

    // Alerte sur le tableau de bord, puis « Autoriser ».
    let alerte = "Nouvel équipement sur le réseau des bornes : d8:5e:d3:00:00:01";
    assert!(get(&b, a, "/tableau", Some(&c)).texte().contains(alerte));
    // La même alerte pour Checkmk, sans l'adresse MAC ; plus rien une fois l'équipement autorisé.
    let checkmk = || {
        let x = barbacane_web::checkmk::Echeances {
            certificats: vec![],
            crls: vec![],
        };
        let t = barbacane_passerelle::outils::maintenant();
        let v = barbacane_web::checkmk::services(&stock, None, &x, t);
        let s = v.iter().find(|s| s.nom == "Barbacane Enrôlements").unwrap();
        (s.etat, s.texte.clone())
    };
    assert_eq!(
        checkmk(),
        (
            1,
            "nouvel équipement : 1 machine inconnue sur le réseau des bornes, page Serveur".into()
        )
    );
    let r = envoi(
        "/serveur/reseau/autoriser",
        &[("mac", "d8:5e:d3:00:00:01"), ("nom", "Accueil")],
    );
    assert!(r.statut == 200 && r.texte().contains("10.20.0.102"));
    assert!(!r.texte().contains(alerte));
    assert_eq!(checkmk(), (0, "aucune demande".into()));
    let r = envoi("/serveur/reseau/retirer", &[("mac", "0c:9d:92:00:00:01")]);
    assert!(r.statut == 200 && !r.texte().contains("0c:9d:92:00:00:01"));
    let d = envoi("/serveur/reseau/si", &[]).demande("Rendre les adresses des bornes au SI");
    let confirmer = |mdp: &str| {
        envoi(
            "/validations/valider",
            &[("demande", &d), ("mot_de_passe", mdp), ("retour", "reseau")],
        )
    };
    for faux in ["", "faux"] {
        assert_eq!(confirmer(faux).statut, 400);
    }
    assert!(barbacane_passerelle::reseau::lire(&stock).unwrap().gere);
    let r = confirmer(MDP_ADMIN);
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(!barbacane_passerelle::reseau::lire(&stock).unwrap().gere);
    sans_second_administrateur(&r.texte());
}

/// v2.16.0 : installation par le réseau, décochée par défaut, risque à accepter, fenêtre validée.
#[test]
fn installation_par_le_reseau() {
    use barbacane_passerelle::installation as inst;
    let b = banc();
    let a = &b.admin01;
    let (c, s) = connecter(&b, a, "admin-01", MDP_ADMIN, "/tableau");
    let envoi = |route: &str, champs: &[(&str, &str)]| {
        let mut v = vec![("csrf", s.as_str())];
        v.extend_from_slice(champs);
        post(&b, a, route, &c, &v)
    };
    envoi(
        "/serveur/administrateur-seul",
        &[("mot_de_passe", MDP_ADMIN)],
    );
    let stock = barbacane_passerelle::registre::Stockage::ouvrir(&b.passerelle.registre).unwrap();
    let lire = || inst::lire(&stock).unwrap();
    let valider = |d: &str, mdp: &str| {
        envoi(
            "/validations/valider",
            &[
                ("demande", d),
                ("mot_de_passe", mdp),
                ("retour", "installation"),
            ],
        )
    };
    let page = "/serveur/installation";
    let r = get(&b, a, page, Some(&c));
    assert!(r.statut == 200 && r.texte().contains("Clé USB seulement"));
    assert!(r.texte().contains("Un serveur piraté, ou sa clé copiée"));
    assert!(!r.texte().contains("Fenêtre d'installation"));
    assert_eq!(
        get(&b, a, "/serveur/installation/certificat", Some(&c)).statut,
        404
    );
    let poste = [("macs", "0C-9D-92-00-00-01 Hall"), ("heures", "2")];
    assert_eq!(envoi("/serveur/installation/ouvrir", &poste).statut, 400);

    // Case décochée : rien ; jeton anti-CSRF exigé ; risque répété dans la demande.
    assert_eq!(envoi("/serveur/installation/activer", &[]).statut, 400);
    let sans_jeton = [("risque", "lu")];
    assert_eq!(
        post(&b, a, "/serveur/installation/activer", &c, &sans_jeton).statut,
        403
    );
    let r = envoi("/serveur/installation/activer", &sans_jeton);
    assert!(r.texte().contains("Risque à accepter"));
    let d = r.demande("installation des bornes par le réseau (HTTPS Boot)");
    assert_eq!(valider(&d, "faux").statut, 400);
    assert!(!lire().active);
    assert_eq!(valider(&d, MDP_ADMIN).statut, 200);
    assert!(lire().active && lire().fenetre.is_none());

    // Une faute garde la saisie et n'écrit rien ; durée bornée.
    let r = envoi(
        "/serveur/installation/ouvrir",
        &[("macs", "<b>faux</b>"), ("heures", "2")],
    );
    assert!(r.statut == 400 && r.texte().contains("&lt;b&gt;faux"));
    for h in ["0", "9", "x", ""] {
        let r = envoi(
            "/serveur/installation/ouvrir",
            &[("macs", "0c:9d:92:00:00:01"), ("heures", h)],
        );
        assert_eq!(r.statut, 400, "durée {h}");
    }
    let d = envoi("/serveur/installation/ouvrir", &poste)
        .demande("installation pendant 2 h à 0c:9d:92:00:00:01");
    assert!(lire().fenetre.is_none());
    let r = valider(&d, MDP_ADMIN);
    assert_eq!(r.statut, 200, "{}", r.texte());
    sans_second_administrateur(&r.texte());
    assert_eq!(lire().fenetre.unwrap().macs, ["0c:9d:92:00:00:01"]);
    let le = barbacane_passerelle::outils::maintenant() + 1;
    inst::ecrire_etat(
        &stock,
        format!(r#"{{"le":{le},"ouverte":true}}"#).as_bytes(),
    )
    .unwrap();
    assert!(
        get(&b, a, "/tableau", Some(&c))
            .texte()
            .contains("Installation par le réseau ouverte")
    );

    // Refermer et désactiver : tout de suite, sans validation.
    let r = envoi("/serveur/installation/fermer", &[]);
    assert!(r.statut == 200 && lire().fenetre.is_none() && lire().active);
    let r = envoi("/serveur/installation/desactiver", &[]);
    assert!(r.statut == 200 && !lire().active);
}

/// Administrateur seul : aucun texte ne renvoie à une seconde personne.
fn sans_second_administrateur(page: &str) {
    let p = page.to_lowercase();
    for x in ["second administrateur", "autre administrateur"] {
        assert!(!p.contains(x), "{x} : {page}");
    }
}

/// v2.15.0 : Checkmk ouvert puis fermé par un administrateur seul, mot de passe redemandé.
#[test]
fn checkmk_administrateur_seul() {
    let b = banc();
    let a = &b.admin01;
    let (c, s) = connecter(&b, a, "admin-01", MDP_ADMIN, "/tableau");
    let envoi = |route: &str, champs: &[(&str, &str)]| {
        let mut v = vec![("csrf", s.as_str())];
        v.extend_from_slice(champs);
        post(&b, a, route, &c, &v)
    };
    envoi(
        "/serveur/administrateur-seul",
        &[("mot_de_passe", MDP_ADMIN)],
    );
    let actif = b.passerelle.registre.join("checkmk/actif.json");
    let p256 = ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"];
    let csr = demande_de(b.dossier.path(), "cmk", &p256).1;
    let confirmer = |d: &str, mdp: &str| {
        envoi(
            "/validations/valider",
            &[("demande", d), ("mot_de_passe", mdp), ("retour", "checkmk")],
        )
    };
    let r = envoi(
        "/checkmk/regler",
        &[("adresse", "10.0.0.5"), ("demande", &csr)],
    );
    sans_second_administrateur(&r.texte());
    let d = r.demande("Autoriser Checkmk");
    for faux in ["", "faux"] {
        assert_eq!(confirmer(&d, faux).statut, 400);
    }
    assert!(!actif.exists());
    let r = confirmer(&d, MDP_ADMIN);
    assert!(
        r.statut == 200 && r.texte().contains("Checkmk autorisé"),
        "{}",
        r.texte()
    );
    sans_second_administrateur(&r.texte());
    assert!(actif.exists());
    let d = envoi("/checkmk/arreter", &[]).demande("Fermer la lecture");
    assert_eq!(confirmer(&d, "faux").statut, 400);
    assert!(actif.exists());
    assert_eq!(confirmer(&d, MDP_ADMIN).statut, 200);
    assert!(!actif.exists());
}

/// Clé et demande de certificat fabriquées hors de la Console (comme sur une carte à puce).
fn demande_de(d: &Path, nom: &str, algo: &[&str]) -> (PathBuf, String) {
    let cle = d.join(format!("{nom}.cle.pem"));
    let csr = executer(
        Command::new("openssl")
            .args(["req", "-new", "-nodes", "-subj", "/CN=admin-01", "-newkey"])
            .args(algo)
            .arg("-keyout")
            .arg(&cle),
    );
    (cle, String::from_utf8(csr).unwrap())
}

#[test]
fn certificat_sur_support_materiel() {
    let b = banc();
    let d = b.dossier.path();
    let (c1, s1) = connecter(&b, &b.admin01, "admin-01", MDP_ADMIN, "/tableau");
    let creer = |id: &str, role: &str, csr: &str| {
        post(
            &b,
            &b.admin01,
            "/comptes/creer",
            &c1,
            &[
                ("csrf", &s1),
                ("identifiant", id),
                ("role", role),
                ("demande_certificat", csr),
            ],
        )
    };
    let r = creer("admin-02", "administrateur", "");
    let (prov2, id2) = remise(&b, &b.admin01, &c1, &s1, &r, "admin-02", None);
    let (c2, s2) = premier_mdp(&b, &id2, "admin-02", &prov2);

    let p256 = ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"];
    let (cle, csr) = demande_de(d, "ope", &p256);
    // Refusées dès la demande : RSA, demande altérée, texte quelconque.
    let mut altere = csr.clone();
    let i = altere.len() / 2;
    let autre = if &altere[i..=i] == "A" { "B" } else { "A" };
    altere.replace_range(i..=i, autre);
    for mauvaise in [&demande_de(d, "rsa", &["rsa:2048"]).1, &altere, "bonjour"] {
        let r = creer("ope", "operateur", mauvaise);
        assert_eq!(r.statut, 400);
        assert!(r.texte().contains("demande de certificat refusée"));
    }

    let r = creer("ope", "operateur", &csr);
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(r.texte().contains("clé née sur son support"));
    let dem = r.demande("Créer le compte ope");
    let r = post(
        &b,
        &id2,
        "/validations/valider",
        &c2,
        &[("csrf", &s2), ("demande", &dem)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    // Le demandeur a pu garder la clé : le mot de passe provisoire va au validateur seulement.
    let prov = r.gras_apres("Mot de passe provisoire");
    assert!(!r.texte().contains("Mot de passe du fichier .p12"));
    let l = get(&b, &b.admin01, "/comptes", Some(&c1));
    assert!(!l.texte().contains("action=\"/comptes/remise\""));
    let p = post(
        &b,
        &id2,
        "/comptes/p12",
        &c2,
        &[("csrf", &s2), ("jeton", &r.champ("jeton"))],
    );
    assert_eq!(p.statut, 200);
    assert!(p.entetes.contains("barbacane-ope.pem"));
    assert!(!p.texte().contains("PRIVATE KEY"));
    let cert = d.join("ope.cert.pem");
    std::fs::write(&cert, &p.corps).unwrap();
    // Le nom vient du compte, jamais de la demande (qui prétendait être admin-01).
    let sujet = executer(
        Command::new("openssl")
            .args(["x509", "-noout", "-subject", "-in"])
            .arg(&cert),
    );
    let sujet = String::from_utf8(sujet).unwrap();
    assert!(
        sujet.contains("ope") && !sujet.contains("admin-01"),
        "{sujet}"
    );
    premier_mdp(&b, &ident_pem(&cert, &cle), "ope", &prov);
    // Et le demandeur ne peut pas obtenir ensuite un mot de passe provisoire de ce compte.
    let r = post(
        &b,
        &b.admin01,
        "/comptes/reinitialiser",
        &c1,
        &[("csrf", &s1), ("identifiant", "ope")],
    );
    assert_eq!(r.statut, 400, "{}", r.texte());

    // Compte existant : nouveau certificat sur support ; l'ancien ne passe plus.
    let (cle2, csr2) = demande_de(d, "admin-02", &p256);
    let r = post(
        &b,
        &b.admin01,
        "/comptes/emettre",
        &c1,
        &[
            ("csrf", &s1),
            ("identifiant", "ope"),
            ("demande_certificat", &csr2),
        ],
    );
    let dem = r.demande("Émettre un nouveau certificat pour ope");
    let r = post(
        &b,
        &id2,
        "/validations/valider",
        &c2,
        &[("csrf", &s2), ("demande", &dem)],
    );
    assert_eq!(r.statut, 200, "{}", r.texte());
    let p = post(
        &b,
        &id2,
        "/comptes/p12",
        &c2,
        &[("csrf", &s2), ("jeton", &r.champ("jeton"))],
    );
    let cert2 = d.join("ope2.cert.pem");
    std::fs::write(&cert2, &p.corps).unwrap();
    let mdp = "Nouvelle phrase de passe 2026, choisie";
    connecter(&b, &ident_pem(&cert2, &cle2), "ope", mdp, "/tableau");
    let (_, a) = journal(&b);
    assert_eq!(
        a.iter()
            .filter(|x| x.starts_with("certificat-emis-sur-demande:ope"))
            .count(),
        2,
        "{a:?}"
    );
}

/// Checkmk (v2.15.0) : double validation, puis un certificat qui n'ouvre que la lecture, depuis une
/// seule adresse ; changement et arrêt révoquent le certificat précédent.
#[test]
fn checkmk_lecture_seule_a_une_adresse() {
    let b = banc();
    let d = b.dossier.path();
    let (c1, s1) = connecter(&b, &b.admin01, "admin-01", MDP_ADMIN, "/tableau");
    let envoi = |route: &str, champs: &[(&str, &str)]| {
        let mut v = vec![("csrf", s1.as_str())];
        v.extend_from_slice(champs);
        post(&b, &b.admin01, route, &c1, &v)
    };
    let r = envoi(
        "/comptes/creer",
        &[
            ("identifiant", "admin-02"),
            ("role", "administrateur"),
            ("demande_certificat", ""),
        ],
    );
    let (prov2, id2) = remise(&b, &b.admin01, &c1, &s1, &r, "admin-02", None);
    let (c2, s2) = premier_mdp(&b, &id2, "admin-02", &prov2);
    let valider = |libelle: &str| {
        let p = get(&b, &id2, "/checkmk", Some(&c2));
        let dem = p.demande(libelle);
        post(
            &b,
            &id2,
            "/validations/valider",
            &c2,
            &[("csrf", &s2), ("demande", &dem), ("retour", "checkmk")],
        )
    };
    let actif = b.passerelle.registre.join("checkmk/actif.json");

    // Rien d'ouvert par défaut ; la route n'est, pour un administrateur, qu'une page inconnue.
    assert!(
        get(&b, &b.admin01, "/checkmk", Some(&c1))
            .texte()
            .contains("Checkmk ne peut rien lire")
    );
    assert_eq!(
        get(&b, &b.admin01, "/checkmk/lecture", Some(&c1)).statut,
        404
    );
    let p256 = ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"];
    let (cle, csr) = demande_de(d, "cmk", &p256);
    let rsa = demande_de(d, "cmk-rsa", &["rsa:2048"]).1;
    for (adresse, demande) in [
        ("127.0.0.1", csr.as_str()),
        ("10.0.0.0/8", &csr),
        ("<b>x", &csr),
        ("10.0.0.5", "bonjour"),
        ("10.0.0.5", &rsa),
    ] {
        let r = envoi(
            "/checkmk/regler",
            &[("adresse", adresse), ("demande", demande)],
        );
        assert_eq!(r.statut, 400, "{adresse}");
        assert!(r.texte().contains("Refusé") && !r.texte().contains("<b>x"));
    }
    let regler = |csr: &str| {
        envoi(
            "/checkmk/regler",
            &[("adresse", "10.0.0.5"), ("demande", csr)],
        )
    };
    let r = regler(&csr);
    assert_eq!(r.statut, 200, "{}", r.texte());
    assert!(!actif.exists(), "rien avant la validation");
    let r = valider("Autoriser Checkmk");
    assert!(
        r.statut == 200 && r.texte().contains("Checkmk autorisé"),
        "{}",
        r.texte()
    );
    let certificat = |x: &str| {
        let i = x.find("id=\"certificat\"").unwrap();
        let i = i + x[i..].find("-----BEGIN").unwrap();
        let f = d.join("cmk.cert.pem");
        std::fs::write(&f, x[i..].split("</textarea>").next().unwrap()).unwrap();
        ident_pem(&f, &cle)
    };
    let cmk = certificat(&r.texte());

    // Certificat volé, présenté d'ailleurs que de l'adresse autorisée.
    let r = get(&b, &cmk, "/checkmk/lecture", None);
    assert_eq!((r.statut, r.texte().as_str()), (403, "Refusé.\n"));
    // L'essai vient de 127.0.0.1, que la Console n'accepte pas comme réglage.
    let autoriser = || {
        let t = std::fs::read_to_string(&actif).unwrap();
        std::fs::write(&actif, t.replace("10.0.0.5", "127.0.0.1")).unwrap();
    };
    autoriser();
    let r = get(&b, &cmk, "/checkmk/lecture", None);
    assert_eq!(r.statut, 200);
    let t = r.texte();
    assert!(r.entetes.contains("text/plain") && !r.entetes.contains("Set-Cookie"));
    assert!(t.starts_with("<<<check_mk>>>\nVersion: Barbacane-"), "{t}");
    assert_eq!(
        t.lines().filter(|l| l.contains(" \"Barbacane ")).count(),
        11,
        "{t}"
    );
    for nom in ["admin-0", "site", "10.0.0.5", d.to_str().unwrap()] {
        assert!(!t.contains(nom), "{nom} : {t}");
    }
    // Rien d'autre ne lui répond, pas même la page de connexion ; avec ou sans session volée.
    for (methode, chemin) in [
        ("GET", "/connexion"),
        ("GET", "/tableau"),
        ("GET", "/checkmk"),
        ("GET", "/statique/barbacane.css"),
        ("POST", "/checkmk/lecture"),
        ("POST", "/checkmk/arreter"),
        ("POST", "/iso-bornes/telecharger"),
        ("HEAD", "/checkmk/lecture"),
    ] {
        let q = format!(
            "{methode} {chemin} HTTP/1.1\r\nHost: admin\r\nCookie: __Host-barbacane={c1}\r\nContent-Length: 0\r\n\r\n"
        );
        let r = envoyer(&b, &cmk, q.as_bytes()).unwrap();
        assert!(
            [400, 403, 405].contains(&r.statut),
            "{methode} {chemin} : {}",
            r.statut
        );
        assert!(!r.texte().contains("mot_de_passe"));
    }

    // Changement : l'ancien certificat est révoqué, le nouveau lit.
    assert_eq!(regler(&csr).statut, 200);
    let r = valider("Autoriser Checkmk");
    let neuf = certificat(&r.texte());
    autoriser();
    assert!(
        envoyer(
            &b,
            &cmk,
            b"GET /checkmk/lecture HTTP/1.1\r\nHost: a\r\n\r\n"
        )
        .is_err(),
        "ancien certificat"
    );
    assert_eq!(get(&b, &neuf, "/checkmk/lecture", None).statut, 200);

    // Arrêt : à valider aussi, puis plus rien.
    assert_eq!(envoi("/checkmk/arreter", &[]).statut, 200);
    assert_eq!(get(&b, &neuf, "/checkmk/lecture", None).statut, 200);
    assert_eq!(valider("Fermer la lecture").statut, 200);
    assert!(!actif.exists());
    assert!(
        envoyer(
            &b,
            &neuf,
            b"GET /checkmk/lecture HTTP/1.1\r\nHost: a\r\n\r\n"
        )
        .is_err()
    );
    let (_, a) = journal(&b);
    for (debut, n) in [
        ("checkmk-regle:10.0.0.5:", 2),
        ("checkmk-refuse:127.0.0.1", 1),
        ("checkmk-arrete", 1),
        ("demande:checkmk:", 3),
    ] {
        assert_eq!(
            a.iter().filter(|x| x.starts_with(debut)).count(),
            n,
            "{debut} : {a:?}"
        );
    }
}
