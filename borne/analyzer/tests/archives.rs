//! Tests d'intégration de l'analyseur : jeu d'archives de
//! `tests/fixtures/make.sh`, vrai clamd (base de test EICAR),
//! vrai 7-Zip dans bubblewrap.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

fn which(names: &[&str]) -> PathBuf {
    for n in names {
        for d in ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/bin"] {
            let p = Path::new(d).join(n);
            if p.exists() {
                return p;
            }
        }
    }
    panic!("outil introuvable : {names:?}");
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "attente de {what} trop longue"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn start_clamd(dir: &Path) -> (Kill, PathBuf) {
    let sock = dir.join("clamd.sock");
    let conf = dir.join("clamd.conf");
    std::fs::write(
        &conf,
        format!(
            "Foreground true\nLocalSocket {}\nDatabaseDirectory {}\nTemporaryDirectory {}\nStreamMaxLength 100M\nUser root\n",
            sock.display(),
            fixtures().join("clamdb").display(),
            dir.display()
        ),
    )
    .unwrap();
    let child = Command::new(which(&["clamd"]))
        .arg("--config-file")
        .arg(&conf)
        .spawn()
        .expect("clamd");
    wait_for("clamd", || {
        std::os::unix::net::UnixStream::connect(&sock).is_ok()
    });
    (Kill(child), sock)
}

struct Analyzer {
    _clamd: Kill,
    _proc: Kill,
    url: String,
    stage: PathBuf,
    http: reqwest::blocking::Client,
}

fn start_analyzer(dir: &Path, port: u16) -> Analyzer {
    start_analyzer_avec(dir, port, "")
}

/// `extra` : lignes de configuration ajoutées avant `[limits]`.
fn start_analyzer_avec(dir: &Path, port: u16, extra: &str) -> Analyzer {
    let (clamd, sock) = start_clamd(dir);
    let stage = dir.join("sortie");
    let conf = dir.join("analyzer.toml");
    std::fs::write(
        &conf,
        format!(
            r#"listen = "127.0.0.1:{port}"
work_dir = "{w}"
clamd_socket = "{s}"
yara_rules_dir = "{y}"
seven_zip = "{z}"
bwrap = "{b}"
stage_dir = "{st}"
reports_dir = "{r}"
import_dir = "{i}"
{extra}
[limits]
max_files = 50
max_total_size = 20000000
password_timeout = 2
"#,
            w = dir.join("work").display(),
            s = sock.display(),
            y = fixtures().join("yara").display(),
            z = which(&["7zz", "7z"]).display(),
            b = which(&["bwrap"]).display(),
            st = stage.display(),
            r = dir.join("rapports").display(),
            i = dir.join("import").display(),
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_barbacane-analyzer"))
        .args(["-c", conf.to_str().unwrap()])
        .spawn()
        .unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let http = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(300))
        .build()
        .unwrap();
    wait_for("analyseur", || http.get(&url).send().is_ok());
    Analyzer {
        _clamd: clamd,
        _proc: Kill(child),
        url,
        stage,
        http,
    }
}

fn make_tar(src: &Path, dst: &Path) {
    let mut b = tar::Builder::new(std::fs::File::create(dst).unwrap());
    let mut names: Vec<_> = std::fs::read_dir(src)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    for n in names {
        b.append_path_with_name(src.join(&n), Path::new("data").join(&n))
            .unwrap();
    }
    // Fichier de métadonnées ajouté par usbsas, jamais analysé
    let mut h = tar::Header::new_gnu();
    h.set_size(2);
    h.set_cksum();
    b.append_data(&mut h, "config.json", &b"{}"[..]).unwrap();
    b.finish().unwrap();
}

/// Lance une analyse en répondant aux demandes de mot de passe selon `answers`.
fn scan(a: &Analyzer, tar: &Path, answers: &HashMap<&str, Value>) -> String {
    let rep: Value = a
        .http
        .post(format!("{}/api/scanbundle/borne1", a.url))
        .body(std::fs::read(tar).unwrap())
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(rep["status"], "uploaded");
    let id = rep["id"].as_str().unwrap().to_string();
    let mut asked: Vec<String> = Vec::new();
    wait_for("fin d'analyse", || {
        let p: Value = a
            .http
            .get(format!("{}/barbacane/v1/users/borne1/current", a.url))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(p["id"], id.as_str());
        if let Some(req) = p["password_request"].as_object() {
            let archive = req["archive"].as_str().unwrap().to_string();
            let key = format!("{archive}#{}", req["attempt"]);
            if !asked.contains(&key) {
                asked.push(key);
                if let Some(ans) = answers.get(archive.as_str()) {
                    let r = a
                        .http
                        .post(format!("{}/barbacane/v1/scans/{id}/password", a.url))
                        .json(ans)
                        .send()
                        .unwrap();
                    assert!(r.status().is_success());
                }
            }
        }
        // Côté usbsas, rien ne change : « processing » jusqu'à la fin.
        let u: Value = a
            .http
            .get(format!("{}/api/scanbundle/borne1/{id}", a.url))
            .send()
            .unwrap()
            .json()
            .unwrap();
        u["status"] != "processing"
    });
    id
}

#[test]
fn archives() {
    let tmp = tempfile::tempdir().unwrap();
    let cle = tmp.path().join("cle");
    let st = Command::new(fixtures().join("make.sh"))
        .arg(&cle)
        .status()
        .unwrap();
    assert!(st.success());
    let tar = tmp.path().join("bundle.tar");
    make_tar(&cle, &tar);

    let a = start_analyzer(tmp.path(), 18042);
    let answers: HashMap<&str, Value> = HashMap::from([
        ("chiffre-bon.zip", json!({"password": "secret"})),
        ("chiffre-entetes.7z", json!({"password": "secret"})),
        ("chiffre-faux.zip", json!({"password": "mauvais"})),
        ("chiffre-abandon.zip", json!({"abandon": true})),
    ]);
    let id = scan(&a, &tar, &answers);

    // Rapport au format usbsas
    let u: Value = a
        .http
        .get(format!("{}/api/scanbundle/borne1/{id}", a.url))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(u["status"], "scanned");
    assert_eq!(u["version"], 2);
    assert!(
        u["antivirus"]["ClamAV"]["version"]
            .as_str()
            .unwrap()
            .starts_with("ClamAV")
    );
    let st = |f: &str| {
        u["files"][f]["status"]
            .as_str()
            .unwrap_or_else(|| panic!("{f} absent du rapport"))
            .to_string()
    };
    for f in [
        "sain.txt",
        "vide.txt",
        "propre.zip",
        "chiffre-bon.zip",
        "chiffre-entetes.7z",
        "liens.tar",
        "liens.zip",
        "liens.7z",
    ] {
        assert_eq!(st(f), "CLEAN", "{f}");
    }
    for f in [
        "eicar.com",
        "yara.txt",
        "mixte.zip",
        "zip_dans_7z.7z",
        "eicar.iso",
        "mixte.tar.gz",
        "disque.vmdk",
        "mixte.cab",
        "paquet.msi",
        "chiffre-faux.zip",
        "chiffre-abandon.zip",
        "chiffre-sans.zip",
        "bombe-ratio.zip",
        "bombe-recursive.zip",
        "trop-de-fichiers.zip",
        "trop-gros.zip",
        "noms-pieges.zip",
        "illisible.zip",
        "illisible-nom.zip",
        "fichier-via-lien.tar",
        "lien-yara.zip",
        "lien-nul.zip",
        "lien-remonte.zip",
        "dossier-donnees.zip",
    ] {
        assert_eq!(st(f), "DIRTY", "{f}");
    }
    assert_eq!(u["files"]["sain.txt"]["sha256"].as_str().unwrap().len(), 64);

    // Rapport détaillé
    let d: Value = a
        .http
        .get(format!("{}/barbacane/v1/scans/{id}/report", a.url))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let files = d["files"].as_array().unwrap();
    let entry = |p: &str| {
        files
            .iter()
            .find(|e| e["path"] == p)
            .unwrap_or_else(|| panic!("{p} absent du rapport détaillé"))
    };
    let reason = |p: &str| entry(p)["reason"].as_str().unwrap().to_string();
    assert!(reason("eicar.com").contains("ClamAV"));
    assert_eq!(entry("yara.txt")["engine"], "YARA");
    assert_eq!(
        entry("mixte.zip/sain.txt")["output"],
        "mixte.zip.extrait/sain.txt"
    );
    assert!(entry("mixte.zip/eicar.com")["output"].is_null());
    assert_eq!(
        entry("zip_dans_7z.7z/inner.zip/sain.txt")["output"],
        "zip_dans_7z.7z.extrait/inner.zip.extrait/sain.txt"
    );
    assert_eq!(
        entry("zip_dans_7z.7z/autre.txt")["output"],
        "zip_dans_7z.7z.extrait/autre.txt"
    );
    assert!(entry("eicar.iso/eicar.com")["verdict"] == "DIRTY");
    assert_eq!(entry("eicar.iso/sain.txt")["verdict"], "CLEAN");
    assert_eq!(entry("disque.vmdk/sain.txt")["verdict"], "CLEAN");
    assert_eq!(entry("mixte.cab/sain.txt")["verdict"], "CLEAN");
    assert_eq!(entry("chiffre-bon.zip")["output"], "chiffre-bon.zip");
    assert!(
        reason("chiffre-faux.zip").contains("incorrect"),
        "{}",
        reason("chiffre-faux.zip")
    );
    assert!(reason("chiffre-abandon.zip").contains("abandonnée"));
    assert!(reason("chiffre-sans.zip").contains("aucun mot de passe"));
    assert_eq!(entry("lien-yara.zip/x.bat")["engine"], "YARA");
    assert!(reason("lien-nul.zip/x.bat").contains("données"));
    assert_eq!(
        entry("lien-nul.zip/sain.txt")["output"],
        "lien-nul.zip.extrait/sain.txt"
    );
    assert!(reason("bombe-ratio.zip").contains("compression"));
    assert!(
        reason("bombe-recursive.zip").contains("imbriquée"),
        "{}",
        reason("bombe-recursive.zip")
    );
    assert!(reason("trop-de-fichiers.zip").contains("trop de fichiers"));
    assert!(reason("trop-gros.zip").contains("taille"));
    // Conteneurs refusés en bloc : rien n'en est extrait.
    for c in [
        "bombe-ratio.zip",
        "trop-de-fichiers.zip",
        "trop-gros.zip",
        "chiffre-faux.zip",
    ] {
        assert!(
            !files.iter().any(|e| e["container"] == c),
            "{c} ne doit rien extraire"
        );
    }
    // Noms piégés : aucune sortie ne remonte d'un niveau.
    for e in files {
        if let Some(o) = e["output"].as_str() {
            assert!(
                !o.split('/').any(|c| c == ".." || c.is_empty()),
                "sortie dangereuse : {o}"
            );
        }
    }

    // Dossier de préparation
    let r: Value = a
        .http
        .post(format!("{}/barbacane/v1/scans/{id}/stage", a.url))
        .json(&json!({"device": "Test 1234"}))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert!(r["files"].as_u64().unwrap() > 10, "{r}");
    let s = &a.stage;
    assert!(s.join("sain.txt").is_file());
    assert!(s.join("mixte.zip.extrait/sain.txt").is_file());
    assert!(!s.join("eicar.com").exists());
    assert!(!s.join("mixte.zip").exists());
    assert!(
        s.join("noms-pieges.zip.extrait/dossier/Casse.txt")
            .is_file()
    );
    assert!(
        s.join("noms-pieges.zip.extrait/dossier/casse (2).txt")
            .is_file()
    );
    let txt: Vec<_> = std::fs::read_dir(s)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("rapport-barbacane-"))
        .collect();
    assert_eq!(txt.len(), 2, "{txt:?}");
    let rapport =
        std::fs::read_to_string(s.join(txt.iter().find(|n| n.ends_with(".txt")).unwrap())).unwrap();
    assert!(rapport.contains("[REFUSÉ] eicar.com"));
    assert!(
        !rapport.contains("[REFUSÉ] mixte.zip\n"),
        "une archive dont le contenu sain est récupéré n'est pas un refus"
    );
    // Le fichier d'EICAR n'a jamais été écrit hors du répertoire de travail.
    assert!(walk(s).iter().all(|p| std::fs::read(p).unwrap()
        != b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"));
}

#[test]
fn clamd_absent_refuse_tout() {
    let tmp = tempfile::tempdir().unwrap();
    let cle = tmp.path().join("cle");
    std::fs::create_dir(&cle).unwrap();
    std::fs::write(cle.join("a.txt"), "x").unwrap();
    let tar = tmp.path().join("b.tar");
    make_tar(&cle, &tar);
    let mut a = start_analyzer(tmp.path(), 18043);
    drop(std::mem::replace(
        &mut a._clamd,
        Kill(Command::new("true").spawn().unwrap()),
    ));
    let id = scan(&a, &tar, &HashMap::new());
    let u: Value = a
        .http
        .get(format!("{}/api/scanbundle/borne1/{id}", a.url))
        .send()
        .unwrap()
        .json()
        .unwrap();
    // usbsas avorte le transfert sur tout statut autre que « scanned ».
    assert_eq!(u["status"], "error");
}

#[test]
fn import_cle_admin() {
    let tmp = tempfile::tempdir().unwrap();
    let cle = tmp.path().join("cle");
    std::fs::create_dir(&cle).unwrap();
    std::fs::write(cle.join("barbacane-maj-000002.bcu"), b"(\xb5/\xfd paquet").unwrap();
    std::fs::write(cle.join("barbacane-maj-000002.bcu.minisig"), "sig").unwrap();
    std::fs::write(cle.join("autre.txt"), "x").unwrap();
    let tar = tmp.path().join("b.tar");
    make_tar(&cle, &tar);
    let a = start_analyzer(tmp.path(), 18044);
    // Sans armement : rien n'est déposé.
    scan(&a, &tar, &HashMap::new());
    assert!(!tmp.path().join("import").exists());
    let r = a
        .http
        .post(format!("{}/barbacane/v1/import/arm", a.url))
        .send()
        .unwrap();
    assert!(r.status().is_success());
    let id = scan(&a, &tar, &HashMap::new());
    let imp = tmp.path().join("import");
    assert!(
        imp.join("barbacane-maj-000002.bcu").is_file()
            && imp.join("barbacane-maj-000002.bcu.minisig").is_file()
    );
    assert!(!imp.join("autre.txt").exists());
    let u: Value = a
        .http
        .get(format!("{}/api/scanbundle/borne1/{id}", a.url))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(
        u["files"]["barbacane-maj-000002.bcu"]["status"], "DIRTY",
        "jamais copié vers une clé de sortie"
    );
    assert_eq!(u["files"]["autre.txt"]["status"], "CLEAN");
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            v.extend(walk(&p));
        } else {
            v.push(p);
        }
    }
    v
}

/// Image officielle (liste de l'administrateur) : reconnue par son empreinte sans être ouverte,
/// même si son contenu dépasse les limites d'extraction ; une image inconnue de même forme est
/// refusée.
#[test]
fn image_officielle_reconnue() {
    let tmp = tempfile::tempdir().unwrap();
    let cle = tmp.path().join("cle");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&cle).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    // 60 fichiers : au-delà de max_files = 50, une image inconnue est refusée
    for i in 0..60 {
        std::fs::write(src.join(format!("f{i}.txt")), format!("fichier {i}\n")).unwrap();
    }
    let zip = |nom: &str, extra: &str| {
        std::fs::write(src.join("version.txt"), extra).unwrap();
        let st = Command::new("zip")
            .current_dir(&src)
            .args(["-q", "-r", cle.join(nom).to_str().unwrap(), "."])
            .status()
            .unwrap();
        assert!(st.success());
    };
    zip("officielle.zip", "officielle");
    zip("inconnue.zip", "modifiee");
    let sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(
            std::fs::read(cle.join("officielle.zip")).unwrap(),
        ))
    };
    let liste = tmp.path().join("images-officielles.sha256");
    std::fs::write(&liste, format!("# test\n{sha}  Image officielle de test\n")).unwrap();
    let tar = tmp.path().join("b.tar");
    make_tar(&cle, &tar);
    let a = start_analyzer_avec(
        tmp.path(),
        18045,
        &format!("images_officielles = \"{}\"", liste.display()),
    );
    let id = scan(&a, &tar, &HashMap::new());
    let u: Value = a
        .http
        .get(format!("{}/api/scanbundle/borne1/{id}", a.url))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(u["files"]["officielle.zip"]["status"], "CLEAN", "{u}");
    assert_eq!(u["files"]["inconnue.zip"]["status"], "DIRTY", "{u}");
    let rep = std::fs::read_dir(tmp.path().join("rapports"))
        .unwrap()
        .flatten()
        .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
        .collect::<String>();
    assert!(rep.contains("image officielle reconnue"), "rapport : {rep}");
}

/// Deuxième antivirus (faux moteur, dans le vrai bac à sable) et fichiers autorisés.
#[test]
fn second_antivirus_et_fichiers_autorises() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    // Le bac à sable masque /tmp : le moteur doit être ailleurs, comme un vrai moteur installé.
    let bin = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let moteur = bin.path().join("moteur.sh");
    // Écrire dans le dossier reçu doit échouer (lecture seule) ; sinon tout serait « sain ».
    std::fs::write(
        &moteur,
        "#!/bin/sh\n[ \"$1\" = --version ] && { echo '7.1 (essai)'; exit 0; }\n\
         touch \"$1/x\" 2>/dev/null && exit 0\ngrep -rqE 'EICAR|SECOND' \"$1\" && exit 1\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&moteur, std::fs::Permissions::from_mode(0o755)).unwrap();
    let second = tmp.path().join("second-moteur.toml");
    std::fs::write(
        &second,
        format!(
            "nom = \"Moteur <b>\"\ncommande = [\"{m}\"]\nversion = [\"{m}\", \"--version\"]\n\
             codes_sains = [0]\ncodes_menace = [1]\n",
            m = moteur.display()
        ),
    )
    .unwrap();

    let cle = tmp.path().join("cle");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&cle).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(cle.join("sain.txt"), "rien").unwrap();
    std::fs::write(cle.join("vu.txt"), "SECOND").unwrap();
    std::fs::write(cle.join("autorise.txt"), "SECOND autorisé").unwrap();
    std::fs::write(src.join("bon.txt"), "bon").unwrap();
    std::fs::write(src.join("mauvais.txt"), "SECOND dans une archive").unwrap();
    let st = Command::new("zip")
        .current_dir(&src)
        .args([
            "-q",
            cle.join("a.zip").to_str().unwrap(),
            "bon.txt",
            "mauvais.txt",
        ])
        .status()
        .unwrap();
    assert!(st.success());
    let sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest("SECOND autorisé"))
    };
    let liste = tmp.path().join("fichiers-autorises.sha256");
    std::fs::write(&liste, format!("{sha}  outil interne\n")).unwrap();
    let tar = tmp.path().join("b.tar");
    make_tar(&cle, &tar);
    let a = start_analyzer_avec(
        tmp.path(),
        18046,
        &format!(
            "second_moteur = \"{}\"\nfichiers_autorises = \"{}\"",
            second.display(),
            liste.display()
        ),
    );
    let id = scan(&a, &tar, &HashMap::new());
    let get = |chemin: &str| -> Value {
        let r = a.http.get(format!("{}{chemin}", a.url)).send().unwrap();
        r.json().unwrap()
    };
    let u = get(&format!("/api/scanbundle/borne1/{id}"));
    for (f, attendu) in [
        ("sain.txt", "CLEAN"),
        ("vu.txt", "DIRTY"),
        ("autorise.txt", "CLEAN"),
        ("a.zip", "DIRTY"),
    ] {
        assert_eq!(u["files"][f]["status"], attendu, "{f} : {u}");
    }
    // Relu par le type d'usbsas : un champ manquant lui fait refuser toute l'analyse.
    let relu: usbsas_proto::common::AnalyzeReport = serde_json::from_value(u.clone()).unwrap();
    assert_eq!(relu.antivirus["Moteur <b>"].version, "7.1 (essai)");
    let r = get(&format!("/barbacane/v1/scans/{id}/report"));
    let ligne = |p: &str| {
        let l = r["files"].as_array().unwrap().iter();
        l.clone().find(|e| e["path"] == p).unwrap().clone()
    };
    assert_eq!(ligne("vu.txt")["reason"], "menace détectée par Moteur <b>");
    assert_eq!(ligne("a.zip/mauvais.txt")["engine"], "Moteur <b>");
    assert_eq!(ligne("a.zip/bon.txt")["output"], "a.zip.extrait/bon.txt");
    assert_eq!(ligne("a.zip")["output"], Value::Null);
    assert_eq!(ligne("autorise.txt")["engine"], "liste blanche");
    let p = get(&format!("/barbacane/v1/scans/{id}"));
    assert_eq!(p["second"]["done"], p["second"]["total"], "{p}");

    let st = a
        .http
        .post(format!("{}/barbacane/v1/scans/{id}/stage", a.url))
        .json(&json!({"device": "Clé"}))
        .send()
        .unwrap();
    assert!(st.status().is_success());
    let lire = |ext: &str| {
        std::fs::read_dir(&a.stage)
            .unwrap()
            .flatten()
            .find(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("rapport-barbacane-") && n.ends_with(ext)
            })
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .unwrap()
    };
    let (txt, html) = (lire(".txt"), lire(".html"));
    assert!(txt.contains(" + Moteur <b> 7.1 (essai)"), "{txt}");
    assert!(txt.contains("[LISTE]  autorise.txt\n"), "{txt}");
    assert!(html.contains("Moteur &lt;b&gt;"), "{html}");
    assert!(html.contains("<li>autorise.txt</li>"), "{html}");
    assert!(!a.stage.join("vu.txt").exists());
}
