use super::*;
use sha2::{Digest, Sha256};
use std::process::Command;

fn ctx(dir: &Path) -> Ctx {
    let conf = Config {
        socket: dir.join("admin.sock"),
        state_dir: dir.join("etat"),
        analyzer_config: dir.join("analyzer.toml"),
        analyzer_url: "http://127.0.0.1:9".into(),
        import_dir: dir.join("import"),
        export_dir: dir.join("export"),
        reports_dir: dir.join("rapports"),
        clamav_dir: dir.join("clamav"),
        yara_dir: dir.join("yara"),
        listes_dir: dir.join("listes"),
        update_pubkey: dir.join("maj.pub"),
        journal_dir: dir.join("journal"),
        journald_conf: dir.join("journald.conf"),
        usbsas_config: dir.join("usbsas.toml"),
        sysfs_usb: dir.join("sysfs"),
        badge_socket: dir.join("badge.sock"),
        badge_programme: dir.join("barbacane-badge"),
        dry_run: true,
        // Absente : borne hors ligne (profil v1), sauf dans les tests « serveur ».
        agent_config: dir.join("agent.toml"),
        ..Config::default()
    };
    for d in [
        &conf.state_dir,
        &conf.import_dir,
        &conf.reports_dir,
        &conf.clamav_dir,
        &conf.yara_dir,
        &conf.listes_dir,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(
        &conf.analyzer_config,
        "listen = \"127.0.0.1:8042\"\n[limits]\nmax_depth = 5\n",
    )
    .unwrap();
    Ctx {
        conf,
        session: Mutex::new(None),
        utilisateur: Mutex::new(None),
        badge_attente: Mutex::new(None),
        op: Mutex::new(()),
    }
}

fn req(c: &Ctx, v: Value) -> Result<Value> {
    c.handle(v)
}

#[test]
fn premier_pin() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    assert_eq!(req(&c, json!({"op": "status"})).unwrap()["pin_set"], false);
    assert!(
        req(&c, json!({"op": "login", "pin": "12"})).is_err(),
        "PIN trop court"
    );
    assert!(req(&c, json!({"op": "login", "pin": "246813"})).unwrap()["token"].is_string());
    assert_eq!(req(&c, json!({"op": "status"})).unwrap()["pin_set"], true);
    assert!(
        req(&c, json!({"op": "login", "pin": "111111"})).is_err(),
        "PIN fixé"
    );
}

#[test]
fn pin_et_verrouillage() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    assert!(c.set_pin("123").is_err(), "PIN trop court");
    c.set_pin("246813").unwrap();
    assert!(
        !std::fs::read_to_string(c.path("pin"))
            .unwrap()
            .contains("246813"),
        "PIN stocké en clair"
    );
    assert!(
        req(&c, json!({"op": "set_pin", "pin": "111111"})).is_err(),
        "opération sans jeton"
    );
    let tok = req(&c, json!({"op": "login", "pin": "246813"})).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    req(&c, json!({"op": "set_pin", "pin": "135790", "token": tok})).unwrap();
    assert!(
        req(
            &c,
            json!({"op": "set_pin", "pin": "135790", "token": "faux"})
        )
        .is_err()
    );
    for i in 1..MAX_FAILURES {
        let e = req(&c, json!({"op": "login", "pin": "000000"}))
            .unwrap_err()
            .to_string();
        assert!(e.contains(&format!("{} essai", MAX_FAILURES - i)), "{e}");
    }
    let e = req(&c, json!({"op": "login", "pin": "000000"}))
        .unwrap_err()
        .to_string();
    assert!(e.contains("verrouillé 15 min"), "{e}");
    // Même le bon PIN est refusé pendant le verrouillage.
    let e = req(&c, json!({"op": "login", "pin": "135790"}))
        .unwrap_err()
        .to_string();
    assert!(e.contains("verrouillé"), "{e}");
}

fn login(c: &Ctx) -> String {
    c.set_pin("246813").unwrap();
    req(c, json!({"op": "login", "pin": "246813"})).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn enrolement_et_limites() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    assert!(
        req(
            &c,
            json!({"op": "set_enrolled_mode", "enabled": true, "token": tok})
        )
        .is_err(),
        "aucune clé enrôlée"
    );
    let key = json!({"op": "enroll_add", "vendorid": 4660, "productid": 22136, "serial": "ABC123", "description": "Clé A", "token": tok});
    req(&c, key.clone()).unwrap();
    req(&c, key).unwrap();
    req(
        &c,
        json!({"op": "set_enrolled_mode", "enabled": true, "token": tok}),
    )
    .unwrap();
    let st = c.status();
    assert_eq!(st["enrolled_mode"], true);
    assert_eq!(
        st["enrolled"].as_array().unwrap().len(),
        1,
        "pas de doublon"
    );
    assert!(
        req(
            &c,
            json!({"op": "enroll_add", "vendorid": 1, "productid": 1, "serial": "", "token": tok})
        )
        .is_err()
    );
    req(&c, json!({"op": "enroll_remove", "key": {"vendorid": 4660, "productid": 22136, "serial": "ABC123"}, "token": tok})).unwrap();
    assert_eq!(c.status()["enrolled"].as_array().unwrap().len(), 0);

    // Préférences d'affichage : défaut Pierre, Nuit enregistrée, thème inconnu refusé.
    assert_eq!(c.status()["preferences"]["theme"], "pierre");
    req(&c, json!({"op": "set_preferences", "theme": "nuit", "animations_reduites": true, "token": tok})).unwrap();
    assert_eq!(c.status()["preferences"]["theme"], "nuit");
    assert_eq!(c.status()["preferences"]["animations_reduites"], true);
    assert!(
        req(
            &c,
            json!({"op": "set_preferences", "theme": "rose", "token": tok})
        )
        .is_err()
    );
    assert!(
        req(&c, json!({"op": "set_preferences", "theme": "pierre"})).is_err(),
        "sans jeton"
    );
    assert_eq!(c.status()["preferences"]["theme"], "nuit");
    assert!(req(&c, json!({"op": "set_limits", "limits": {"max_depth": 0, "max_files": 10, "max_total_size": 1}, "token": tok})).is_err());
    req(&c, json!({"op": "set_limits", "limits": {"max_depth": 7, "max_files": 20000, "max_total_size": 8589934592u64}, "token": tok})).unwrap();
    let l = c.limits();
    assert_eq!(
        (l["max_depth"].as_i64(), l["max_files"].as_i64()),
        (Some(7), Some(20000))
    );
    // Le reste de la configuration de l'analyseur est conservé.
    assert!(
        std::fs::read_to_string(&c.conf.analyzer_config)
            .unwrap()
            .contains("listen")
    );
}

#[test]
fn export() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    std::fs::write(c.conf.reports_dir.join("r1.json"), "{}").unwrap();
    let tok = login(&c);
    req(&c, json!({"op": "prepare_export", "token": tok})).unwrap();
    let d: Vec<_> = std::fs::read_dir(&c.conf.export_dir).unwrap().collect();
    assert_eq!(d.len(), 1);
    let root = d.into_iter().next().unwrap().unwrap().path();
    assert!(
        root.join("rapports/r1.json").is_file()
            && root.join("journal.txt").is_file()
            && root.join("etat.json").is_file()
    );
}

/// Manifeste signé, vérifié par minisign-verify et `sha256sum -c` ; numéro et chaînage n'avancent
/// qu'à la confirmation.
#[test]
fn exports_signes_et_chaines() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    std::fs::write(c.conf.reports_dir.join("r1.json"), "{}").unwrap();
    std::fs::write(c.conf.reports_dir.join("r2\n0  x.json"), "{}").unwrap();
    let tok = login(&c);
    let op = |op: &str| req(&c, json!({"op": op, "token": tok}));
    let lire = || {
        let d = std::fs::read_dir(&c.conf.export_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let l = |n: &str| std::fs::read_to_string(d.join(n)).unwrap();
        let (m, s) = (l("manifeste.sha256"), l("manifeste.sha256.minisig"));
        let p = minisign_verify::PublicKey::decode(&l("borne.pub")).unwrap();
        let s = minisign_verify::Signature::decode(&s).unwrap();
        p.verify(m.as_bytes(), &s, false).unwrap();
        assert!(
            p.verify(m.replace("numero", "numera").as_bytes(), &s, false)
                .is_err()
        );
        let r = std::process::Command::new("sha256sum")
            .args(["--check", "--strict", "--quiet", "manifeste.sha256"])
            .current_dir(&d)
            .status()
            .unwrap();
        assert!(r.success());
        m
    };
    let champ = |m: &str, n: &str| {
        let p = format!("# {n} ");
        m.lines()
            .find_map(|l| l.strip_prefix(&p))
            .unwrap()
            .to_owned()
    };
    op("prepare_export").unwrap();
    let m = lire();
    assert_eq!(
        (champ(&m, "numero"), champ(&m, "precedent")),
        ("1".into(), "aucun".into())
    );
    assert!(m.contains("  rapports/r1.json\n") && m.contains("  journal.txt\n"));
    assert!(m.contains("  etat.json\n") && !m.contains("x.json"));
    let empreinte = champ(&m, "borne");
    // Non confirmé : même numéro.
    op("prepare_export").unwrap();
    let premier = lire();
    assert_eq!(champ(&premier, "numero"), "1");
    op("confirmer_export").unwrap();
    op("prepare_export").unwrap();
    let m = lire();
    assert_eq!(champ(&m, "numero"), "2");
    assert_eq!(
        champ(&m, "precedent"),
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&premier))
    );
    let e = req(&c, json!({"op": "status"})).unwrap();
    assert_eq!(e["signature_export"], empreinte.as_str());
    assert_eq!(e["journaux"]["dernier_numero"], 1);
    use std::os::unix::fs::PermissionsExt;
    let cle = std::fs::metadata(c.path("signature-export.cle")).unwrap();
    assert_eq!(cle.permissions().mode() & 0o777, 0o600);
}

/// Export suivi : le suivant n'emporte que le nouveau ; rien n'est supprimé sans export confirmé.
#[test]
fn exports_suivis_et_purge() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let op = |op: &str| req(&c, json!({"op": op, "token": tok}));
    let exportes = || -> Vec<String> {
        let d = std::fs::read_dir(&c.conf.export_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut v: Vec<String> = std::fs::read_dir(d.join("rapports"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let r = |n: &str| c.conf.reports_dir.join(n);
    let vieillir = |n: &str, jours: u64| {
        std::fs::File::options()
            .write(true)
            .open(r(n))
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(jours * 86400))
            .unwrap()
    };
    for n in ["ancien.json", "recent.json"] {
        std::fs::write(r(n), "{}").unwrap();
    }
    vieillir("ancien.json", 400);
    // Lien posé dans le dossier de l'analyseur : jamais suivi ni exporté.
    std::os::unix::fs::symlink(c.path("pin"), r("lien.json")).unwrap();
    assert!(op("confirmer_export").is_err(), "aucun export préparé");

    op("prepare_export").unwrap();
    assert_eq!(exportes(), ["ancien.json", "recent.json"]);
    // Clé débranchée : export non confirmé, tout repart au suivant, rien n'est supprimé.
    op("prepare_export").unwrap();
    assert_eq!(exportes().len(), 2);
    assert!(r("ancien.json").exists());
    op("confirmer_export").unwrap();
    assert!(!r("ancien.json").exists(), "plus d'un an et exporté");
    assert!(r("recent.json").exists());
    assert_eq!(std::fs::read_dir(&c.conf.export_dir).unwrap().count(), 0);

    // Un rapport complété depuis repart ; un vieux rapport jamais exporté reste.
    op("prepare_export").unwrap();
    assert!(exportes().is_empty());
    std::fs::write(r("jamais.json"), "{}").unwrap();
    op("confirmer_export").unwrap();
    vieillir("jamais.json", 800);
    vieillir("recent.json", 1);
    let j = req(&c, json!({"op": "status"})).unwrap()["journaux"].clone();
    assert_eq!(j["rapports_a_exporter"], 2);
    assert!(j["dernier_export"].is_i64());
    assert!(r("jamais.json").exists());
    op("prepare_export").unwrap();
    assert_eq!(exportes(), ["jamais.json", "recent.json"]);
    op("confirmer_export").unwrap();
    req(
        &c,
        json!({"op": "prepare_export", "complet": true, "token": tok}),
    )
    .unwrap();
    assert_eq!(exportes(), ["recent.json"], "export complet");
}

#[test]
fn conservation_et_profils() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let duree = |n: u64| {
        req(
            &c,
            json!({"op": "set_conservation", "annees": n, "token": tok}),
        )
    };
    let profil = |p: &str| req(&c, json!({"op": "set_profil", "profil": p, "token": tok}));
    let etat = || req(&c, json!({"op": "status"})).unwrap();
    let constat = |titre: &str| {
        etat()["profil"]["points"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["titre"] == titre)
            .unwrap_or_else(|| panic!("{titre}"))["constat"]
            .clone()
    };
    assert!(req(&c, json!({"op": "set_conservation", "annees": 3})).is_err());
    assert!(duree(2).is_err());
    assert!(profil("secret").is_err());
    duree(3).unwrap();
    let conf = std::fs::read_to_string(&c.conf.journald_conf).unwrap();
    assert!(conf.contains("SystemMaxUse=3G") && conf.contains("MaxRetentionSec=0"));

    // Sans clé enrôlée, aucun transfert : écart affiché.
    let m = profil("igi1300").unwrap()["message"].to_string();
    assert!(
        m.contains("« Clés et ports »") && m.contains("« Administrateurs »"),
        "{m}"
    );
    assert_eq!(constat("Compte administrateur individuel"), "ecart");
    assert!(duree(5).is_err(), "rien d'autre avant de créer son compte");
    creer(&c, &tok, "alice", "502817").unwrap();
    assert_eq!(etat()["journaux"]["annees"], 5);
    assert_eq!(constat("Borne dédiée à l'entrée"), "ecart");
    assert_eq!(constat("Compte administrateur individuel"), "respecte");
    assert_eq!(constat("Analyse de risques et homologation"), "organisme");
    assert!(duree(3).is_err(), "le profil fixe 5 ans au moins");
    assert_eq!(etat()["antivirus_neuf"], true);
    assert_eq!(
        constat("Antivirus remis à neuf entre deux passages"),
        "respecte"
    );
    let neuf = |b: bool| {
        req(
            &c,
            json!({"op": "set_antivirus_neuf", "enabled": b, "token": tok}),
        )
    };
    assert!(neuf(false).is_err(), "le profil l'impose");
    req(&c, json!({"op": "enroll_add", "token": tok, "vendorid": 1, "productid": 2, "serial": "S", "description": "d"})).unwrap();
    assert_eq!(constat("Clés de sortie enrôlées seulement"), "respecte");
    assert!(
        req(
            &c,
            json!({"op": "set_enrolled_mode", "enabled": false, "token": tok})
        )
        .is_err(),
        "le profil l'impose"
    );
    // Revenir en arrière ne raccourcit rien et ne désactive rien.
    profil("dr").unwrap();
    assert_eq!(etat()["journaux"]["annees"], 5);
    assert_eq!(etat()["enrolled_mode"], true);
    duree(1).unwrap();
    neuf(false).unwrap();

    profil("igi1300").unwrap();
    req(&c, json!({"op": "prepare_export", "token": tok})).unwrap();
    let d = std::fs::read_dir(&c.conf.export_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let md = std::fs::read_to_string(d.join("comparaison.md")).unwrap();
    assert!(md.contains(profil::AVERTISSEMENT) && md.contains("§6.8.2"));
    assert!(!md.to_lowercase().contains("| conforme"));
}

#[test]
fn entree_seule_imposee_par_le_profil() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    std::fs::write(&c.conf.usbsas_config, "lang = \"fr\"\n").unwrap();
    for (nom, dev) in [("1-1", "5"), ("1-2", "6")] {
        let d = c.conf.sysfs_usb.join(nom);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("busnum"), "1\n").unwrap();
        std::fs::write(d.join("devnum"), format!("{dev}\n")).unwrap();
    }
    let controleur = |bus: u8| {
        let _ = std::fs::remove_dir_all(t.path().join("pci"));
        let d = t.path().join(format!("pci/usb{bus}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("speed"), "480\n").unwrap();
        std::os::unix::fs::symlink(&d, c.conf.sysfs_usb.join(format!("usb{bus}"))).unwrap();
    };
    controleur(1);
    let tok = login(&c);
    let op = |mut v: Value| {
        v["token"] = json!(tok);
        req(&c, v)
    };
    let etat = || req(&c, json!({"op": "status"})).unwrap();
    let seule = |b: bool| op(json!({"op": "set_entree_seule", "enabled": b}));
    let port = |role: &str, dev: u64| {
        op(json!({"op": "set_port", "role": role, "busnum": 1, "devnum": dev}))
    };
    let cle = |sens: &str, serie: &str| {
        op(
            json!({"op": "enroll_add", "sens": sens, "vendorid": 1, "productid": 2, "serial": serie, "description": "d"}),
        )
    };
    assert!(req(&c, json!({"op": "set_entree_seule", "enabled": true})).is_err());
    seule(true).unwrap();
    seule(false).unwrap();
    assert_eq!(etat()["enrolled_mode"], false);

    op(json!({"op": "set_profil", "profil": "igi1300"})).unwrap();
    assert_eq!(
        etat()["usage"]["manque"],
        json!([
            "le port d'entrée",
            "le port de sortie",
            "une clé d'entrée",
            "une clé de sortie"
        ])
    );
    creer(&c, &tok, "alice", "502817").unwrap();
    assert!(seule(false).is_err(), "le profil l'impose");
    // Sans clé enrôlée, aucune n'est acceptée en sortie.
    assert_eq!(etat()["enrolled_mode"], true);

    port("entree", 5).unwrap();
    assert!(port("sortie", 5).is_err(), "un port n'a qu'un rôle");
    assert!(port("sortie", 9).is_err(), "clé retirée");
    port("sortie", 6).unwrap();
    let conf = std::fs::read_to_string(&c.conf.usbsas_config).unwrap();
    assert!(
        conf.contains("ports_src = [[1, 1]]\nports_dst = [[1, 2]]"),
        "{conf}"
    );
    cle("entree", "E").unwrap();
    cle("sortie", "S").unwrap();
    assert!(
        cle("entree", "S").is_err(),
        "une clé de sortie ne revient pas"
    );
    assert!(cle("autre", "X").is_err());
    assert_eq!(etat()["usage"]["manque"], json!([]));
    let e = etat();
    for titre in [
        "Borne dédiée à l'entrée",
        "Fonctions indispensables seulement",
    ] {
        let points = e["profil"]["points"].as_array().unwrap();
        let p = points.iter().find(|p| p["titre"] == titre).unwrap();
        assert_eq!(p["constat"], "respecte", "{titre}");
    }
    // Clé branchée ailleurs : signalée, sauf un lecteur optique.
    let ailleurs = || req(&c, json!({"op": "hors_port"})).unwrap()["hors_port"] == true;
    let interface = |dev: &str, sous_classe: &str| {
        let i = c.conf.sysfs_usb.join(dev).join("interface");
        std::fs::create_dir_all(&i).unwrap();
        std::fs::write(i.join("bInterfaceClass"), "08\n").unwrap();
        std::fs::write(i.join("bInterfaceSubClass"), sous_classe).unwrap();
    };
    interface("1-1", "06\n");
    assert!(!ailleurs());
    interface("1-3", "02\n");
    assert!(!ailleurs());
    interface("1-3", "06\n");
    assert!(ailleurs());

    // Redémarrage : même contrôleur, autre numéro de bus.
    controleur(7);
    // Droits qu'aucun masque ne donne : ceux de l'ancien fichier sont gardés, usbsas doit le lire.
    use std::os::unix::fs::PermissionsExt;
    let droits = std::fs::Permissions::from_mode;
    std::fs::set_permissions(&c.conf.usbsas_config, droits(0o604)).unwrap();
    c.appliquer_ports().unwrap();
    let m = std::fs::metadata(&c.conf.usbsas_config).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o604);
    let conf = || std::fs::read_to_string(&c.conf.usbsas_config).unwrap();
    assert!(conf().contains("ports_src = [[7, 1]]\nports_dst = [[7, 2]]"));
    assert_eq!(etat()["usage"]["manque"], json!([]));
    // Contrôleur absent, puis fichier perdu ou abîmé : aucun port accepté, et l'écran le dit.
    let ferme = || {
        c.appliquer_ports().unwrap();
        assert!(conf().contains("ports_src = []\nports_dst = []"));
        let u = etat()["usage"].clone();
        assert_eq!(u["ports_perdus"], true);
        assert!(u["manque"][0].as_str().unwrap().contains("introuvables"));
    };
    std::fs::rename(t.path().join("pci"), t.path().join("autre")).unwrap();
    ferme();
    controleur(2);
    c.appliquer_ports().unwrap();
    assert_eq!(etat()["usage"]["ports_perdus"], false);
    let ports = std::fs::read(c.path("ports.json")).unwrap();
    std::fs::write(
        c.path("ports.json"),
        "{\"entree\": [[9, 1]], \"sortie\": []}",
    )
    .unwrap();
    ferme();
    std::fs::remove_file(c.path("ports.json")).unwrap();
    ferme();
    std::fs::write(c.path("ports.json"), ports).unwrap();
    op(json!({"op": "liberer_ports"})).unwrap();
    assert!(!conf().contains("usb_port_accesses"));
    c.appliquer_ports().unwrap();
    assert!(!conf().contains("usb_port_accesses"));
    assert_eq!(etat()["usage"]["port_entree"], false);
    // Repasser à un autre profil ne lève rien tout seul.
    op(json!({"op": "set_profil", "profil": "standard"})).unwrap();
    assert_eq!(etat()["usage"]["entree_seule"], true);
    seule(false).unwrap();

    en_ligne(&c, t.path());
    assert!(
        seule(true).is_err() && port("entree", 5).is_err(),
        "borne en ligne"
    );
}

#[test]
fn heure_reglee_et_tracee() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let regler = |h: &str| req(&c, json!({"op": "regler_heure", "heure": h, "token": tok}));
    assert!(
        req(
            &c,
            json!({"op": "regler_heure", "heure": "2027-01-02T03:04"})
        )
        .is_err()
    );
    for h in [
        "",
        "2027-02-30T10:00",
        "2027-01-02T25:00",
        "1999-01-01T00:00",
    ] {
        assert!(regler(h).is_err(), "{h}");
    }
    std::fs::write(
        c.path("exports.json"),
        r#"{"curseur":"s=1","date":5,"rapports":{}}"#,
    )
    .unwrap();
    regler("2027-01-02T03:04").unwrap();
    let r = req(&c, json!({"op": "status"})).unwrap()["heure"]["dernier_reglage"].clone();
    assert!(
        r["nouvelle"]
            .as_str()
            .unwrap()
            .starts_with("02/01/2027 03:04")
    );
    assert!(r["ecart_secondes"].is_i64() && !r["ancienne"].as_str().unwrap().is_empty());
    // Le prochain export reprend tout le journal.
    let e: Value = c.read_json("exports.json");
    assert!(e["curseur"].is_null() && e["date"] == 5);
}

#[test]
fn trace_des_cles_dans_le_rapport() {
    let t = tempfile::tempdir().unwrap();
    let mut c = ctx(t.path());
    // Comme sous systemd, où StateDirectory fait de l'état d'admind un montage à part : aucun
    // renommage possible de l'état vers les rapports.
    let autre = tempfile::tempdir_in("/dev/shm").unwrap();
    c.conf.reports_dir = autre.path().into();
    let ailleurs = std::fs::rename(c.path("pin.absent"), autre.path().join("x"));
    assert_eq!(ailleurs.unwrap_err().raw_os_error(), Some(libc::EXDEV));
    let id = "0123abcd-0123-4123-8123-0123456789ab";
    let nom = format!("20261224-233000-{id}.json");
    let p = c.conf.reports_dir.join(&nom);
    let analyse =
        json!({"id": id, "files": [{"path": "é.txt", "sha256": "00"}], "summary": {"files": 1}});
    std::fs::write(&p, analyse.to_string()).unwrap();
    let cle = |s: &str| json!({"fabricant": "F\nfaux", "modele": "M", "serie": s, "vendorid": 0x1234, "productid": 5});
    req(&c, json!({"op": "trace_debut", "id": id, "operation": "analyse", "source": cle("SRC"), "reussite": true, "duree": 90})).unwrap();
    let r = req(
        &c,
        json!({"op": "trace_debut", "id": id, "operation": "copie", "source": cle("SRC"),
        "destination": cle("DST"), "detail": "exFAT"}),
    )
    .unwrap();
    let lire = || -> Value { serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap() };
    let date = |k: &str| -> jiff::ZonedDateTime {
        lire()["operations"][0][k]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    };
    let duree = date("fin").timestamp().as_second() - date("debut").timestamp().as_second();
    assert!((90..=91).contains(&duree), "durée de l'analyse : {duree} s");
    assert_eq!(lire()["operations"][1]["resultat"], "en cours");
    let fin = json!({"op": "trace_fin", "rapport": r["rapport"], "numero": r["numero"], "reussite": false, "erreur": "clé retirée"});
    req(&c, fin.clone()).unwrap();
    assert!(req(&c, fin).is_err(), "déjà terminée");
    let v = lire();
    assert_eq!(v["files"], analyse["files"], "contenu du rapport gardé");
    let o = &v["operations"][1];
    assert_eq!(
        (&o["source"]["serie"], &o["destination"]["serie"]),
        (&json!("SRC"), &json!("DST"))
    );
    assert_eq!(
        (&o["resultat"], &o["erreur"]),
        (&json!("échec"), &json!("clé retirée"))
    );
    assert!(!o["source"]["fabricant"].as_str().unwrap().contains('\n'));

    // Image officielle : aucun rapport d'analyse, un rapport réduit est créé.
    let r = req(&c, json!({"op": "trace_debut", "id": "", "operation": "image officielle", "source": cle("S2")})).unwrap();
    assert!(
        c.conf
            .reports_dir
            .join(r["rapport"].as_str().unwrap())
            .is_file()
    );
    // Coupure pendant l'écriture : le reste n'est pas exporté, puis disparaît au démarrage.
    let reste = c.conf.reports_dir.join(".rapport-abc");
    std::fs::write(&reste, "{").unwrap();
    assert_eq!(c.etat_journaux()["rapports_a_exporter"], 2);
    c.nettoyer_temporaires();
    assert!(!reste.exists() && p.is_file());
    // Refus : opération inconnue, chemin, lien posé à la place du rapport.
    assert!(req(&c, json!({"op": "trace_debut", "id": id, "operation": "x"})).is_err());
    assert!(
        req(
            &c,
            json!({"op": "trace_fin", "rapport": "../pin", "numero": 0, "reussite": true})
        )
        .is_err()
    );
    std::fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(c.path("cible"), &p).unwrap();
    std::fs::write(c.path("cible"), "{}").unwrap();
    assert!(
        req(
            &c,
            json!({"op": "trace_debut", "id": id, "operation": "copie"})
        )
        .is_err()
    );
    assert_eq!(std::fs::read_to_string(c.path("cible")).unwrap(), "{}");
}

/// Construit un paquet signé ; `tamper` modifie le contenu après signature.
fn paquet(
    dir: &Path,
    key: &Path,
    version: u64,
    extra: Option<(&str, &str)>,
    bad_hash: bool,
) -> PathBuf {
    paquet_x(dir, key, version, extra, bad_hash, None)
}

/// `cle` : nouvelle clé publique embarquée (rotation), listée dans le manifeste.
fn paquet_x(
    dir: &Path,
    key: &Path,
    version: u64,
    extra: Option<(&str, &str)>,
    bad_hash: bool,
    cle: Option<&Path>,
) -> PathBuf {
    let src = dir.join(format!(
        "src-{version}-{}",
        key.file_name().unwrap().to_string_lossy()
    ));
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(src.join("clamav")).unwrap();
    std::fs::create_dir_all(src.join("yara")).unwrap();
    std::fs::write(
        src.join("clamav/daily.cld"),
        format!("ClamAV-VDB:01 Jan 2026 00-00 +0000:{version}:"),
    )
    .unwrap();
    std::fs::write(src.join("yara/regles.yar"), "rule r { condition: false }").unwrap();
    std::fs::create_dir_all(src.join("listes")).unwrap();
    std::fs::write(
        src.join("listes/images-officielles.sha256"),
        format!("{}  Win11_26H2_French_x64.iso\n", "ab".repeat(32)),
    )
    .unwrap();
    // Le paquet 2 autorise un fichier ; les suivants livrent une liste vide, qui retire l'autorisation.
    let autorise = format!("{}  outil.exe\n", "cd".repeat(32));
    std::fs::write(
        src.join("listes/fichiers-autorises.sha256"),
        if version == 2 { &autorise } else { "# vide\n" },
    )
    .unwrap();
    let mut rels = vec![
        "clamav/daily.cld",
        "yara/regles.yar",
        "listes/images-officielles.sha256",
        "listes/fichiers-autorises.sha256",
    ];
    if let Some(c) = cle {
        std::fs::create_dir_all(src.join("cles")).unwrap();
        std::fs::copy(c, src.join("cles/maj.pub")).unwrap();
        rels.push("cles/maj.pub");
    }
    let mut files = serde_json::Map::new();
    for rel in rels {
        let mut h = Sha256::new();
        h.update(std::fs::read(src.join(rel)).unwrap());
        let mut hx = hex::encode(h.finalize());
        if bad_hash {
            hx = "0".repeat(64);
        }
        files.insert(rel.into(), json!(hx));
    }
    if let Some((rel, content)) = extra {
        std::fs::write(src.join(rel), content).unwrap();
    }
    std::fs::write(
        src.join("manifest.json"),
        serde_json::to_vec(
            &json!({"format": 1, "version": version, "date": "2026-10-26", "files": files}),
        )
        .unwrap(),
    )
    .unwrap();
    let pkg = dir.join(format!("barbacane-maj-{version:06}.bcu"));
    let f = std::fs::File::create(&pkg).unwrap();
    let mut b = tar::Builder::new(zstd::Encoder::new(f, 3).unwrap().auto_finish());
    b.append_dir_all(".", &src).unwrap();
    b.into_inner().unwrap();
    let st = Command::new("minisign")
        .args(["-S", "-s"])
        .arg(key)
        .arg("-m")
        .arg(&pkg)
        .args(["-t", "barbacane"])
        .status()
        .unwrap();
    assert!(st.success());
    pkg
}

fn deposer(c: &Ctx, pkg: &Path) {
    for e in std::fs::read_dir(&c.conf.import_dir).unwrap() {
        std::fs::remove_file(e.unwrap().path()).unwrap();
    }
    let name = pkg.file_name().unwrap().to_string_lossy().to_string();
    std::fs::copy(pkg, c.conf.import_dir.join(&name)).unwrap();
    std::fs::copy(
        format!("{}.minisig", pkg.display()),
        c.conf.import_dir.join(format!("{name}.minisig")),
    )
    .unwrap();
}

#[test]
fn mises_a_jour() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let k = t.path().join("k");
    std::fs::create_dir_all(&k).unwrap();
    let st = Command::new("minisign")
        .args(["-G", "-W", "-p"])
        .arg(&c.conf.update_pubkey)
        .arg("-s")
        .arg(k.join("maj.key"))
        .status()
        .unwrap();
    assert!(st.success());
    let st = Command::new("minisign")
        .args(["-G", "-W", "-p"])
        .arg(k.join("autre.pub"))
        .arg("-s")
        .arg(k.join("autre.key"))
        .status()
        .unwrap();
    assert!(st.success());
    let apply = |c: &Ctx| req(c, json!({"op": "apply_update", "token": tok}));
    std::fs::write(c.conf.clamav_dir.join("daily.cld"), "ancienne base").unwrap();

    // Valide
    let p2 = paquet(t.path(), &k.join("maj.key"), 2, None, false);
    deposer(&c, &p2);
    let r = apply(&c).unwrap();
    assert_eq!(r["version"], 2);
    assert!(
        std::fs::read_to_string(c.conf.clamav_dir.join("daily.cld"))
            .unwrap()
            .contains(":2:")
    );
    assert!(c.conf.yara_dir.join("regles.yar").is_file());
    assert!(
        std::fs::read_to_string(c.conf.listes_dir.join("images-officielles.sha256"))
            .unwrap()
            .contains("Win11")
    );
    let autorises = c.conf.listes_dir.join("fichiers-autorises.sha256");
    assert!(
        std::fs::read_to_string(&autorises)
            .unwrap()
            .contains("outil.exe")
    );
    assert!(
        r["report"]
            .as_str()
            .unwrap_or_default()
            .contains("fichiers autorisés sans analyse : 1 "),
        "{r}"
    );
    assert!(
        r["report"].as_str().unwrap_or_default().contains("1 image"),
        "{r}"
    );
    assert_eq!(c.update_version(), 2);
    assert!(c.status()["signatures_age_days"].as_u64().is_some());

    // Version plus ancienne ou identique : refusée
    let p1 = paquet(t.path(), &k.join("maj.key"), 1, None, false);
    deposer(&c, &p1);
    assert!(
        apply(&c)
            .unwrap_err()
            .to_string()
            .contains("retour arrière")
    );
    deposer(&c, &p2);
    assert!(
        apply(&c)
            .unwrap_err()
            .to_string()
            .contains("retour arrière")
    );

    // Signature d'une autre clé : refusée
    let pa = paquet(t.path(), &k.join("autre.key"), 3, None, false);
    deposer(&c, &pa);
    assert!(
        apply(&c)
            .unwrap_err()
            .to_string()
            .contains("signature invalide")
    );

    // Paquet modifié après signature : refusé
    let p3 = paquet(t.path(), &k.join("maj.key"), 3, None, false);
    deposer(&c, &p3);
    let target = c.conf.import_dir.join(p3.file_name().unwrap());
    let mut bytes = std::fs::read(&target).unwrap();
    let n = bytes.len();
    bytes[n / 2] ^= 0xff;
    std::fs::write(&target, bytes).unwrap();
    assert!(
        apply(&c)
            .unwrap_err()
            .to_string()
            .contains("signature invalide")
    );

    // Signé mais manifeste incohérent (empreinte ou fichier non listé) : refusé
    let p4 = paquet(t.path(), &k.join("maj.key"), 4, None, true);
    deposer(&c, &p4);
    assert!(
        apply(&c)
            .unwrap_err()
            .to_string()
            .contains("empreinte incorrecte")
    );
    let p5 = paquet(
        t.path(),
        &k.join("maj.key"),
        5,
        Some(("clamav/intrus.cvd", "x")),
        false,
    );
    deposer(&c, &p5);
    assert!(apply(&c).unwrap_err().to_string().contains("non listé"));

    // Signature absente
    deposer(&c, &p3);
    std::fs::remove_file(c.conf.import_dir.join(format!(
        "{}.minisig",
        p3.file_name().unwrap().to_string_lossy()
    )))
    .unwrap();
    assert!(apply(&c).unwrap_err().to_string().contains("signature"));

    // Rien n'a bougé depuis la version 2.
    assert_eq!(c.update_version(), 2);
    assert!(
        std::fs::read_to_string(c.conf.clamav_dir.join("daily.cld"))
            .unwrap()
            .contains(":2:")
    );
}

#[test]
fn retour_arriere_si_echec() {
    let t = tempfile::tempdir().unwrap();
    let mut c = ctx(t.path());
    let tok = login(&c);
    let k = t.path().join("k");
    std::fs::create_dir_all(&k).unwrap();
    Command::new("minisign")
        .args(["-G", "-W", "-p"])
        .arg(&c.conf.update_pubkey)
        .arg("-s")
        .arg(k.join("maj.key"))
        .status()
        .unwrap();
    std::fs::write(c.conf.clamav_dir.join("daily.cld"), "ancienne base").unwrap();
    let p = paquet(t.path(), &k.join("maj.key"), 2, None, false);
    deposer(&c, &p);
    // systemctl échoue (exécution réelle d'une commande absente)
    c.conf.dry_run = false;
    let e = req(&c, json!({"op": "apply_update", "token": tok}));
    // systemctl peut exister sur la machine de test : on n'exige le retour arrière que s'il a échoué.
    if let Err(e) = e {
        assert!(e.to_string().contains("restaurées"), "{e}");
        assert_eq!(
            std::fs::read_to_string(c.conf.clamav_dir.join("daily.cld")).unwrap(),
            "ancienne base"
        );
        assert_eq!(c.update_version(), 0);
    }
}

#[test]
fn rotation_de_cle() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let k = t.path().join("k");
    std::fs::create_dir_all(&k).unwrap();
    for n in ["maj", "nouvelle"] {
        let pubk = if n == "maj" {
            c.conf.update_pubkey.clone()
        } else {
            k.join("nouvelle.pub")
        };
        let st = Command::new("minisign")
            .args(["-G", "-W", "-p"])
            .arg(pubk)
            .arg("-s")
            .arg(k.join(format!("{n}.key")))
            .status()
            .unwrap();
        assert!(st.success());
    }
    let apply = |c: &Ctx| req(c, json!({"op": "apply_update", "token": tok}));
    // Paquet signé par l'ancienne clé, apportant la nouvelle clé publique.
    let p = paquet_x(
        t.path(),
        &k.join("maj.key"),
        2,
        None,
        false,
        Some(&k.join("nouvelle.pub")),
    );
    deposer(&c, &p);
    assert!(
        apply(&c).unwrap()["report"]
            .as_str()
            .unwrap()
            .contains("clé de signature")
    );
    assert_eq!(
        std::fs::read(&c.conf.update_pubkey).unwrap(),
        std::fs::read(k.join("nouvelle.pub")).unwrap()
    );
    // L'ancienne clé n'est plus acceptée, la nouvelle l'est.
    deposer(&c, &paquet(t.path(), &k.join("maj.key"), 3, None, false));
    assert!(
        apply(&c)
            .unwrap_err()
            .to_string()
            .contains("signature invalide")
    );
    deposer(
        &c,
        &paquet(t.path(), &k.join("nouvelle.key"), 3, None, false),
    );
    apply(&c).unwrap();
    assert_eq!(c.update_version(), 3);
}

#[test]
fn installation_des_paquets_sans_no_download() {
    let debs = vec![std::path::PathBuf::from(
        "/var/lib/barbacane/admin/maj-x/debs/a_1-2_amd64.deb",
    )];
    let argv = crate::update::apt_install_argv(&debs, false);
    // apt hors du confinement d'admind (initramfs sans modules sinon)
    assert_eq!(argv[..3], ["systemd-run", "--wait", "--pipe"]);
    let apt = argv.iter().position(|a| a == "apt-get").unwrap();
    assert_eq!(argv[apt..apt + 3], ["apt-get", "install", "-y"]);
    assert!(!argv.iter().any(|a| a == "--no-download"));
    assert!(argv.contains(&"Dir::Etc::SourceList=/dev/null".to_string()));
    assert!(argv.contains(&"Dir::Etc::SourceParts=/dev/null".to_string()));
    // conffiles modifiés sur la borne : version locale gardée, sans question
    assert!(argv.contains(&"Dpkg::Options::=--force-confold".to_string()));
    assert!(argv.contains(&"Dpkg::Options::=--force-confdef".to_string()));
    assert!(argv.last().unwrap().starts_with('/'));
    assert!(!argv.iter().any(|a| a == "--only-upgrade"));
    // format 2 : seulement ce que la borne a déjà, et les nouvelles dépendances
    let argv = crate::update::apt_install_argv(&debs, true);
    assert!(argv.contains(&"--only-upgrade".to_string()));
    assert!(argv.last().unwrap().starts_with('/'));
}

/// Liste fermée : barbacane-badge et ses dépendances, tous présents, rien d'autre.
#[test]
fn composants_du_badge() {
    let chemins = |noms: &[&str]| -> Vec<PathBuf> {
        noms.iter()
            .map(|n| PathBuf::from(format!("/x/{n}_1-1_amd64.deb")))
            .collect()
    };
    let mut noms = vec!["barbacane", "barbacane-agent", "openssh-server"];
    noms.extend(["pcscd", "libccid", "libpcsclite1", "polkitd"]);
    noms.extend(["libpolkit-agent-1-0", "libpolkit-gobject-1-0"]);
    noms.extend(["libduktape207", "runit-helper", "sgml-base", "xml-core"]);
    assert_eq!(crate::update::debs_badge(&chemins(&noms)), None);
    noms.push("barbacane-badge");
    let v = crate::update::debs_badge(&chemins(&noms)).unwrap();
    assert_eq!(v.len(), 11);
    for interdit in ["barbacane", "barbacane-agent", "openssh-server"] {
        assert!(!v.contains(&chemins(&[interdit])[0]), "{interdit}");
    }
}

// ───────────── Borne en ligne (agent) : inactif en profil hors ligne ─────────────

/// Profil en ligne simulé : configuration d'agent, dossiers d'état et d'exécution.
fn en_ligne(c: &Ctx, t: &Path) -> (PathBuf, PathBuf) {
    let etat = t.join("agent");
    let run = t.join("run");
    std::fs::create_dir_all(etat.join("maj")).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    std::fs::write(
        &c.conf.agent_config,
        format!(
            "adresse = \"10.0.2.2\"\nport_enrolement = 43118\nport_service = 43117\nca_serveur = \"/x\"\nempreinte_ca_serveur = \"{}\"\netat = \"{}\"\nexecution = \"{}\"\n",
            "0".repeat(64),
            etat.display(),
            run.display()
        ),
    )
    .unwrap();
    (etat, run)
}

/// Secret bien formé (26 caractères base32 décodant 16 octets).
fn secret() -> String {
    barbacane_protocole::Jeton::nouveau(1, &[7; 16]).secret
}

#[test]
fn hors_ligne_aucune_fonction_serveur() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let st = req(&c, json!({"op": "status"})).unwrap();
    assert!(st.get("serveur").is_none(), "état v1 inchangé : {st}");
    for op in ["serveur_jeton", "serveur_appliquer_maj"] {
        let e = req(
            &c,
            json!({"op": op, "token": tok, "jeton": format!("43118-{}", secret())}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("hors ligne"), "{op} : {e}");
    }
    // Identification des utilisateurs : refusée tant que l'option est décochée, aucun fichier créé.
    for op in ["utilisateur_verifier", "utilisateur_pin"] {
        let e = req(
            &c,
            json!({"op": op, "identifiant": "j.dupont", "pin": "48291637", "nouveau_pin": "73928164"}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("non activée"), "{op} : {e}");
    }
    let st2 = req(&c, json!({"op": "status"})).unwrap();
    assert!(st2.get("serveur").is_none() && st2.get("utilisateurs").is_none());
}

#[test]
fn jeton_valide_strictement_et_depose() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let (etat, run) = en_ligne(&c, t.path());
    assert!(
        req(
            &c,
            json!({"op": "serveur_jeton", "jeton": format!("43118-{}", secret())})
        )
        .is_err(),
        "sans session"
    );
    let tok = login(&c);
    let s = secret();
    for (mauvais, motif) in [
        ("n'importe quoi".to_string(), "mal formé"),
        (format!("43118-{}", &s[..25]), "mal formé"),
        (format!("43118-{s}\n../x"), "mal formé"),
        (format!("1234-{s}"), "port"),
        ("4".repeat(200), "trop long"),
    ] {
        let e = req(
            &c,
            json!({"op": "serveur_jeton", "token": tok, "jeton": mauvais}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains(motif), "{mauvais} : {e}");
        assert!(!etat.join("jeton").exists());
    }
    // Espaces et minuscules tolérés (saisie au clavier virtuel), normalisé.
    req(
        &c,
        json!({"op": "serveur_jeton", "token": tok, "jeton": format!(" 43118 - {}", s.to_lowercase())}),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(etat.join("jeton")).unwrap(),
        format!("43118-{s}\n")
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(etat.join("jeton"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // État de l'agent relayé (champs connus seulement).
    std::fs::write(
        run.join("etat.json"),
        r#"{"mode":"attente_validation","empreinte":"ab12","secret":"x","message":"m"}"#,
    )
    .unwrap();
    let st = req(&c, json!({"op": "status"})).unwrap();
    assert_eq!(st["serveur"]["agent"]["mode"], "attente_validation");
    assert_eq!(st["serveur"]["agent"]["empreinte"], "ab12");
    assert!(st["serveur"]["agent"].get("secret").is_none());
    assert_eq!(st["serveur"]["port_enrolement"], 43118);
}

/// Dépose dans le dossier de l'agent un paquet « téléchargé » et son annonce.
fn annoncer(etat: &Path, pkg: &Path, version: u64, sha: Option<String>) {
    let d = etat.join("maj");
    for e in std::fs::read_dir(&d).unwrap() {
        std::fs::remove_file(e.unwrap().path()).unwrap();
    }
    let nom = format!("barbacane-maj-{version}.bcu");
    std::fs::copy(pkg, d.join(&nom)).unwrap();
    std::fs::copy(
        format!("{}.minisig", pkg.display()),
        d.join(format!("{nom}.minisig")),
    )
    .unwrap();
    let octets = std::fs::read(pkg).unwrap();
    let sha = sha.unwrap_or_else(|| hex::encode(Sha256::digest(&octets)));
    std::fs::write(
        d.join("annonce.json"),
        json!({"version_maj": version, "sha256": sha, "taille": octets.len()}).to_string(),
    )
    .unwrap();
}

#[test]
fn maj_du_serveur_verifiee_par_la_borne() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let (etat, _) = en_ligne(&c, t.path());
    let tok = login(&c);
    let k = t.path().join("k");
    std::fs::create_dir_all(&k).unwrap();
    for (p, s) in [
        (c.conf.update_pubkey.clone(), k.join("maj.key")),
        (k.join("autre.pub"), k.join("autre.key")),
    ] {
        assert!(
            Command::new("minisign")
                .args(["-G", "-W", "-p"])
                .arg(p)
                .arg("-s")
                .arg(s)
                .status()
                .unwrap()
                .success()
        );
    }
    let appliquer = || req(&c, json!({"op": "serveur_appliquer_maj", "token": tok}));
    let resultat = || {
        serde_json::from_slice::<Value>(&std::fs::read(etat.join("maj/resultat.json")).unwrap())
            .unwrap()
    };
    assert!(
        appliquer()
            .unwrap_err()
            .to_string()
            .contains("aucune mise à jour")
    );

    // Signé par une autre clé que celle de la borne : refusé, échec rendu à l'agent.
    let p = paquet(t.path(), &k.join("autre.key"), 300, None, false);
    annoncer(&etat, &p, 300, None);
    assert!(
        appliquer()
            .unwrap_err()
            .to_string()
            .contains("signature invalide")
    );
    assert_eq!(resultat(), json!({"version_maj": 300, "resultat": "echec"}));
    assert_eq!(c.update_version(), 0);

    // Empreinte annoncée fausse : refusé avant toute vérification.
    let p = paquet(t.path(), &k.join("maj.key"), 301, None, false);
    annoncer(&etat, &p, 301, Some("0".repeat(64)));
    assert!(appliquer().unwrap_err().to_string().contains("empreinte"));
    // Version annoncée différente du manifeste signé : refusé.
    annoncer(&etat, &p, 302, None);
    assert!(appliquer().unwrap_err().to_string().contains("annonçait"));
    assert_eq!(resultat()["resultat"], "echec");

    // Valide : appliqué par la chaîne existante (signature, anti-retour, manifeste).
    annoncer(&etat, &p, 301, None);
    let r = appliquer().unwrap();
    assert_eq!(r["version"], 301);
    assert_eq!(c.update_version(), 301);
    assert_eq!(
        resultat(),
        json!({"version_maj": 301, "resultat": "appliquee"})
    );
    // Rejeu du même paquet : retour arrière refusé.
    annoncer(&etat, &p, 301, None);
    assert!(
        appliquer()
            .unwrap_err()
            .to_string()
            .contains("retour arrière")
    );

    // Lien symbolique posé à la place du paquet : refusé.
    annoncer(&etat, &p, 301, None);
    let bcu = etat.join("maj/barbacane-maj-301.bcu");
    std::fs::remove_file(&bcu).unwrap();
    std::os::unix::fs::symlink(&p, &bcu).unwrap();
    assert!(appliquer().is_err());
}

// ───────────── Rapports minimaux de passage (borne en ligne seulement) ─────────────

const ANALYSE: &str = "1c6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11";

/// Rapport détaillé de l'analyseur (forme de `report::detailed`), avec des noms sensibles.
fn rapport_analyseur(c: &Ctx, id: &str, n_sains: usize) {
    let mut files = vec![
        json!({"path": "Confidentiel/plan-secret.docx", "container": null, "size": 68,
               "sha256": "a".repeat(64), "file_type": "text/plain", "verdict": "DIRTY",
               "reason": "menace détectée par ClamAV : Eicar", "engine": "ClamAV",
               "signature": "Eicar-Signature", "output": null}),
        json!({"path": "Confidentiel/macro.xlsm", "container": null, "size": 10,
               "sha256": "b".repeat(64), "file_type": "x", "verdict": "DIRTY",
               "reason": "type refusé", "engine": null, "signature": null, "output": null}),
    ];
    for i in 0..n_sains {
        files.push(
            json!({"path": format!("Confidentiel/sain-{i}.txt"), "container": null,
            "size": i, "sha256": format!("{i:064x}"), "file_type": "text/plain",
            "verdict": "CLEAN", "reason": "", "engine": null, "signature": null,
            "output": format!("Confidentiel/sain-{i}.txt")}),
        );
    }
    std::fs::write(
        c.conf
            .reports_dir
            .join(format!("20261120-101010-{id}.json")),
        serde_json::to_vec(&json!({"id": id, "user_id": "u", "status": "scanned",
            "error": null, "started": "x", "finished": "y", "antivirus": {},
            "summary": {}, "files": files}))
        .unwrap(),
    )
    .unwrap();
}

fn elements(etat: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(etat)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("passage-")
        })
        .collect();
    v.sort();
    v
}

fn passage_op(id: &str) -> Value {
    json!({"op": "serveur_passage", "id": id, "vendorid": 0x0781, "productid": 0x5581, "serial": "4C530001"})
}

#[test]
fn passage_hors_ligne_refuse() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    rapport_analyseur(&c, ANALYSE, 1);
    let e = req(&c, passage_op(ANALYSE)).unwrap_err().to_string();
    assert!(e.contains("hors ligne"), "{e}");
    let st = req(&c, json!({"op": "status"})).unwrap();
    assert!(st.get("serveur").is_none());
}

#[test]
fn passage_extrait_sans_nom_de_fichier() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let (etat, _) = en_ligne(&c, t.path());
    // 7 001 fichiers : deux parties (5 000 par partie).
    rapport_analyseur(&c, ANALYSE, 6_999);
    let r = req(&c, passage_op(ANALYSE)).unwrap();
    assert_eq!(r["parties"], 2);
    let el = elements(&etat);
    assert_eq!(el.len(), 2);
    let mut total = 0;
    for (i, p) in el.iter().enumerate() {
        let o = std::fs::read(p).unwrap();
        let texte = String::from_utf8(o.clone()).unwrap();
        for interdit in ["Confidentiel", "secret", ".docx", ".txt", "path", "Eicar"] {
            assert!(!texte.contains(interdit), "{interdit} dans {}", p.display());
        }
        let m: barbacane_protocole::passage::RapportPassage =
            barbacane_protocole::decoder(&o).unwrap();
        assert_eq!(
            (m.id.as_str(), m.partie, m.parties),
            (ANALYSE, i as u32 + 1, 2)
        );
        assert_eq!(m.verdict, barbacane_protocole::passage::Verdict::Menace);
        assert_eq!(
            m.support,
            hex::encode(Sha256::digest(b"0781:5581:4C530001")),
            "SHA-256 de vid:pid:série"
        );
        total += m.fichiers.len();
        if i == 0 {
            use barbacane_protocole::passage::Verdict;
            assert_eq!(m.fichiers[0].verdict, Verdict::Menace);
            assert_eq!(m.fichiers[1].verdict, Verdict::Refuse);
            assert_eq!(m.fichiers[2].verdict, Verdict::Sain);
            assert_eq!(m.fichiers[0].taille, 68);
        }
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(total, 7_001);
    // Doublon (l'interface redemande) : rien de plus.
    assert_eq!(req(&c, passage_op(ANALYSE)).unwrap()["parties"], 0);
    assert_eq!(elements(&etat).len(), 2);
    // Entrées hostiles refusées.
    for mauvais in [
        json!({"op": "serveur_passage", "id": "../../etc/passwd", "vendorid": 1, "productid": 1, "serial": "x"}),
        json!({"op": "serveur_passage", "id": ANALYSE, "vendorid": 70000, "productid": 1, "serial": "x"}),
        json!({"op": "serveur_passage", "id": "2c6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11", "vendorid": 1, "productid": 1, "serial": "x"}),
    ] {
        assert!(req(&c, mauvais.clone()).is_err(), "{mauvais}");
    }
    let st = req(&c, json!({"op": "status"})).unwrap();
    assert_eq!(st["serveur"]["rapports_en_file"], 2);
    assert_eq!(st["serveur"]["file_pleine"], false);
}

#[test]
fn passage_file_pleine_hors_service() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let (etat, _) = en_ligne(&c, t.path());
    let mut conf = std::fs::read_to_string(&c.conf.agent_config).unwrap();
    conf.push_str("file_max = 1\n");
    std::fs::write(&c.conf.agent_config, conf).unwrap();
    rapport_analyseur(&c, ANALYSE, 1);
    req(&c, passage_op(ANALYSE)).unwrap();
    let st = req(&c, json!({"op": "status"})).unwrap();
    assert_eq!(st["serveur"]["file_pleine"], true);
    let autre = "2c6f4b0e-6a43-4c8e-9a51-2f7d0f3c9e11";
    rapport_analyseur(&c, autre, 1);
    let e = req(&c, passage_op(autre)).unwrap_err().to_string();
    assert!(e.contains("hors service"), "{e}");
    assert_eq!(elements(&etat).len(), 1, "rien d'écrasé");
}

/// Faux relais de l'agent : renvoie `reponse` et garde la requête reçue.
fn faux_relais(run: &Path, reponse: &'static str) -> std::thread::JoinHandle<String> {
    let l = std::os::unix::net::UnixListener::bind(run.join("relais.sock")).unwrap();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut ligne = String::new();
        std::io::BufReader::new(&s).read_line(&mut ligne).unwrap();
        (&s).write_all(reponse.as_bytes()).unwrap();
        ligne
    })
}

fn politique(etat: &Path, mode: &str) {
    std::fs::write(
        etat.join("politique.json"),
        format!(
            r#"{{"version":1,"site":"site-1","mode":"{mode}","version_politique":4,"entree_non_enrolees":"interdite","cles":[{{"fabricant":"0781","serie":"4C530001","entree":true,"sortie":true}}],"heure_serveur":1}}"#
        ),
    )
    .unwrap();
}

#[test]
fn utilisateurs_relayes_pin_jamais_ecrit() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let (etat, run) = en_ligne(&c, t.path());
    let v = |r: Value| req(&c, r);
    // Pas encore de politique : refus, statut sans politique.
    assert!(v(json!({"op": "utilisateur_verifier", "identifiant": "a"})).is_err());
    assert!(v(json!({"op": "status"})).unwrap()["serveur"]["politique"].is_null());
    politique(&etat, "aucun");
    let e = v(json!({"op": "utilisateur_verifier", "identifiant": "a"})).unwrap_err();
    assert!(e.to_string().contains("mode Aucun"), "{e}");
    politique(&etat, "authentification");
    let st = v(json!({"op": "status"})).unwrap();
    assert_eq!(st["serveur"]["politique"]["mode"], "authentification");
    assert_eq!(st["serveur"]["politique"]["cles"][0]["serie"], "4C530001");
    // Contrôles locaux avant tout envoi.
    for (r, motif) in [
        (
            json!({"op": "utilisateur_verifier", "identifiant": "a b"}),
            "identifiant",
        ),
        (
            json!({"op": "utilisateur_verifier", "identifiant": "a"}),
            "PIN invalide",
        ),
        (
            json!({"op": "utilisateur_verifier", "identifiant": "a", "pin": "12"}),
            "PIN invalide",
        ),
        (
            json!({"op": "utilisateur_pin", "identifiant": "a", "pin": "48291637", "nouveau_pin": "123456"}),
            "nouveau PIN",
        ),
    ] {
        let e = v(r).unwrap_err().to_string();
        assert!(e.contains(motif), "{e}");
    }
    // Agent arrêté : refus clair.
    let e = v(json!({"op": "utilisateur_verifier", "identifiant": "a", "pin": "48291637"}));
    assert!(e.unwrap_err().to_string().contains("agent injoignable"));
    // Relais : identifiant normalisé, PIN transmis, réponse minimale relayée.
    let h = faux_relais(
        &run,
        "{\"version\":1,\"decision\":\"refusee\",\"attente_s\":900,\"heure_serveur\":1}\n",
    );
    let r =
        v(json!({"op": "utilisateur_verifier", "identifiant": " J.Dupont ", "pin": "48291637"}))
            .unwrap();
    assert_eq!(r, json!({"decision": "refusee", "attente_s": 900}));
    let recu: Value = serde_json::from_str(&h.join().unwrap()).unwrap();
    assert_eq!(
        recu,
        json!({"op": "verification", "identifiant": "j.dupont", "pin": "48291637"})
    );
    std::fs::remove_file(run.join("relais.sock")).unwrap();
    let h = faux_relais(
        &run,
        "{\"version\":1,\"decision\":\"acceptee\",\"session\":\"00112233445566778899aabbccddeeff\",\"duree_session_s\":1800,\"heure_serveur\":1}\n",
    );
    let r = v(json!({"op": "utilisateur_pin", "identifiant": "j.dupont", "pin": "48291637", "nouveau_pin": "73928164"}))
        .unwrap();
    assert_eq!(r["decision"], "acceptee");
    assert_eq!(
        serde_json::from_str::<Value>(&h.join().unwrap()).unwrap()["op"],
        "pin"
    );
    // Aucun PIN dans les fichiers d'admind ni de l'agent.
    fn parcourir(d: &Path, motifs: &[&str]) {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                parcourir(&p, motifs);
            } else if let Ok(o) = std::fs::read(&p) {
                for m in motifs {
                    assert!(
                        !String::from_utf8_lossy(&o).contains(m),
                        "{m} dans {}",
                        p.display()
                    );
                }
            }
        }
    }
    parcourir(t.path(), &["48291637", "73928164"]);
}

#[test]
fn rescellement_du_disque_session_et_cle_exigees() {
    let cle = "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv";
    // Borne hors ligne : la clé du coffre reste valable, rien n'est déposé à un serveur.
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    assert!(
        req(&c, json!({"op": "disque_resceller", "cle": cle})).is_err(),
        "sans session"
    );
    let tok = login(&c);
    let r = req(
        &c,
        json!({"op": "disque_resceller", "token": tok, "cle": cle}),
    )
    .unwrap();
    let m = r["message"].as_str().unwrap();
    assert!(m.contains("coffre") && !m.contains("serveur"), "{r}");
    // Borne en ligne : session administrateur exigée, clé strictement contrôlée.
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    en_ligne(&c, t.path());
    assert!(
        req(&c, json!({"op": "disque_resceller", "cle": cle})).is_err(),
        "sans session"
    );
    let tok = login(&c);
    for mauvais in [
        "",
        "abcdefgh",
        &cle.replace('c', "a"),
        &format!("{cle}-cbdefghi"),
        &format!("{cle}\n; reboot"),
    ] {
        let e = req(
            &c,
            json!({"op": "disque_resceller", "token": tok, "cle": mauvais}),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("mal formée"), "{mauvais:?} : {e}");
    }
    // Majuscules et espaces de la saisie tolérés (clavier virtuel).
    let r = req(
        &c,
        json!({"op": "disque_resceller", "token": tok, "cle": format!(" {} ", cle.to_uppercase())}),
    )
    .unwrap();
    assert!(
        r["message"].as_str().unwrap().contains("scellé au TPM"),
        "{r}"
    );
}

#[test]
fn cle_de_secours_affichee_hors_ligne_seulement() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let op = json!({"op": "disque_cle_secours"});
    assert!(req(&c, op.clone()).is_err(), "sans session");
    let tok = login(&c);
    let op = json!({"op": "disque_cle_secours", "token": tok});
    // Aucune commande exécutée dans les tests : sortie vide, donc jamais une fausse clé.
    let e = req(&c, op).unwrap_err().to_string();
    assert!(e.contains("non créée"), "{e}");
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    en_ligne(&c, t.path());
    let tok = login(&c);
    let e = req(&c, json!({"op": "disque_cle_secours", "token": tok}))
        .unwrap_err()
        .to_string();
    assert!(e.contains("déposée au serveur"), "{e}");
}

// ───────────────────────────── PIN nominatifs (v2.6.0) ─────────────────────────────────────────

const POIVRE: [u8; 32] = [5u8; 32];

/// Cache déposé « par l'agent » : (identifiant, PIN) ; validité `valide_s` depuis maintenant.
fn cache_pins(etat: &Path, version: u64, admins: &[(&str, &str)], valide_s: i64) {
    use barbacane_protocole::administration::{CachePins, EntreePin, empreinte_pin};
    let t = now() as u64;
    let c = CachePins {
        version: barbacane_protocole::VERSION,
        version_cache: version,
        heure_serveur: t.saturating_sub(3600),
        valide_jusqua: (t as i64 + valide_s) as u64,
        poivre: hex::encode(POIVRE),
        entrees: admins
            .iter()
            .enumerate()
            .map(|(i, (id, pin))| {
                let sel = [i as u8 + 1; 16];
                EntreePin {
                    identifiant: (*id).into(),
                    sel: hex::encode(sel),
                    empreinte: hex::encode(empreinte_pin(&POIVRE, &sel, pin).unwrap()),
                }
            })
            .collect(),
    };
    // L'encodeur refuse un cache déjà expiré : écrit tel quel pour l'essai de péremption.
    std::fs::write(
        etat.join(nominatif::FICHIER_CACHE),
        serde_json::to_vec(&c).unwrap(),
    )
    .unwrap();
}

/// Événements déposés pour l'agent : (administrateur, action, résultat).
fn evenements(etat: &Path) -> Vec<(String, String, String)> {
    let mut noms: Vec<_> = std::fs::read_dir(etat)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("admin-")
        })
        .collect();
    noms.sort();
    noms.iter()
        .map(|p| {
            let e: barbacane_protocole::administration::EvenementAdministration =
                barbacane_protocole::decoder(&std::fs::read(p).unwrap()).unwrap();
            (e.administrateur, e.action, e.resultat.texte().to_owned())
        })
        .collect()
}

fn connexion(c: &Ctx, id: &str, pin: &str) -> Result<Value> {
    req(c, json!({"op": "login", "identifiant": id, "pin": pin}))
}

fn creer(c: &Ctx, tok: &str, id: &str, pin: &str) -> Result<Value> {
    req(
        c,
        json!({"op": "compte_ajouter", "token": tok, "identifiant": id, "pin": pin}),
    )
}

#[test]
fn comptes_de_la_borne_autonome() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let op = |tok: &str, op: &str, champ: &str, v: &str| {
        let mut r = json!({"op": op, "token": tok});
        r[champ] = json!(v);
        req(&c, r)
    };
    let mode = || req(&c, json!({"op": "status"})).unwrap()["pin_mode"].clone();
    let jeton = |r: &Value| r["token"].as_str().unwrap().to_owned();
    assert!(
        req(
            &c,
            json!({"op": "compte_ajouter", "identifiant": "a", "pin": "502817"})
        )
        .is_err()
    );
    for (id, pin) in [
        ("Alice", "502817"),
        ("", "502817"),
        ("pin-partage", "502817"),
        ("inconnu", "502817"),
        ("alice", "50281"),
        ("alice", "123456"),
        ("alice", "987654"),
        ("alice", "0000000"),
        ("alice", "50281a"),
        ("alice", "5028175028175"),
    ] {
        assert!(creer(&c, &tok, id, pin).is_err(), "{id} {pin}");
    }
    assert_eq!(mode(), "partage");

    // Premier compte : la connexion continue à son nom, le PIN partagé n'existe plus.
    let r = creer(&c, &tok, "alice", "502817").unwrap();
    assert_eq!(r["administrateur"], "alice");
    assert_eq!(mode(), "local");
    assert!(!c.path("pin").exists());
    assert!(connexion(&c, "", "246813").is_err());
    assert!(c.set_pin("246813").is_err(), "--set-pin ne le recrée pas");
    let l = op(&tok, "comptes", "", "").unwrap()["comptes"].clone();
    assert_eq!(
        l,
        json!([{"identifiant": "alice", "provisoire": false, "moi": true}])
    );
    let o = std::fs::read_to_string(c.path(comptes::FICHIER)).unwrap();
    assert!(!o.contains("502817"));

    // Compte ajouté : rien avant d'avoir choisi son PIN.
    creer(&c, &tok, "bob", "730194").unwrap();
    assert!(creer(&c, &tok, "bob", "730195").is_err(), "existe déjà");
    let r = connexion(&c, " Bob ", "730194").unwrap();
    assert_eq!(
        (r["administrateur"].as_str(), r["a_faire"].as_str()),
        (Some("bob"), Some("changer_pin"))
    );
    let bob = jeton(&r);
    assert!(op(&bob, "set_preferences", "theme", "nuit").is_err());
    assert!(op(&bob, "compte_retirer", "identifiant", "alice").is_err());
    assert!(op(&bob, "set_pin", "pin", "730194").is_err(), "le même");
    op(&bob, "set_pin", "pin", "618205").unwrap();
    op(&bob, "set_preferences", "theme", "nuit").unwrap();
    assert!(connexion(&c, "bob", "730194").is_err(), "ancien PIN");

    // Retrait : jamais le sien, donc jamais le dernier.
    assert!(op(&bob, "compte_retirer", "identifiant", "bob").is_err());
    assert!(op(&bob, "compte_retirer", "identifiant", "carol").is_err());
    op(&bob, "compte_retirer", "identifiant", "alice").unwrap();
    assert!(connexion(&c, "alice", "502817").is_err());

    // Liste abîmée : administration fermée, jamais de retour au premier PIN saisi.
    std::fs::write(c.path(comptes::FICHIER), "{").unwrap();
    let e = connexion(&c, "", "135790").unwrap_err().to_string();
    assert!(e.contains("illisibles"), "{e}");
    assert!(!c.path("pin").exists());
    assert_eq!(mode(), "local");
}

#[test]
fn comptes_locaux_verrouillages() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    creer(&c, &tok, "alice", "502817").unwrap();
    creer(&c, &tok, "bob", "730194").unwrap();
    for _ in 0..4 {
        assert!(connexion(&c, "bob", "000000").is_err());
    }
    let e = connexion(&c, "bob", "000000").unwrap_err().to_string();
    assert!(e.contains("identifiant verrouillé 15 min"), "{e}");
    assert!(connexion(&c, "bob", "730194").is_err());
    connexion(&c, "alice", "502817").unwrap();
    for i in 0..10 {
        let e = connexion(&c, &format!("x{i}"), "000000")
            .unwrap_err()
            .to_string();
        assert!(e.contains("identifiant ou PIN incorrect"), "{e}");
    }
    let e = connexion(&c, "alice", "502817").unwrap_err().to_string();
    assert!(e.contains("mode administrateur verrouillé"), "{e}");
}

#[test]
fn pin_nominatif_transition_puis_ancien_pin_refuse() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    // Hors ligne : PIN partagé, aucun événement (v1 inchangée).
    assert_eq!(
        req(&c, json!({"op": "status"})).unwrap()["pin_mode"],
        "partage"
    );
    let (etat, _) = en_ligne(&c, t.path());
    // En ligne sans PIN nominatif reçu : transition, PIN partagé accepté, rapporté au serveur.
    assert_eq!(
        req(&c, json!({"op": "status"})).unwrap()["pin_mode"],
        "transition"
    );
    let r = connexion(&c, "", "246813").unwrap();
    assert_eq!(r["administrateur"], "pin-partage");
    let tok = r["token"].as_str().unwrap().to_owned();
    req(
        &c,
        json!({"op": "set_preferences", "token": tok, "theme": "nuit"}),
    )
    .unwrap();
    assert_eq!(
        evenements(&etat),
        [
            ("pin-partage".into(), "connexion".into(), "reussite".into()),
            (
                "pin-partage".into(),
                "set_preferences".into(),
                "reussite".into()
            )
        ]
    );
    // Cache vide : toujours la transition.
    cache_pins(&etat, 1, &[], 86400);
    assert_eq!(
        req(&c, json!({"op": "status"})).unwrap()["pin_mode"],
        "transition"
    );
    // Premiers PIN nominatifs : mode nominatif définitif, PIN partagé effacé et refusé.
    cache_pins(&etat, 2, &[("alice", "502817"), ("bob", "730194")], 86400);
    let st = req(&c, json!({"op": "status"})).unwrap();
    assert_eq!(
        (st["pin_mode"].as_str(), st["pin_set"].as_bool()),
        (Some("nominatif"), Some(false))
    );
    assert!(!c.path("pin").exists());
    assert!(
        connexion(&c, "", "246813").is_err(),
        "ancien PIN partagé refusé"
    );
    assert!(connexion(&c, "pin-partage", "246813").is_err());
    let e = connexion(&c, "alice", "502818").unwrap_err().to_string();
    assert!(e.contains("identifiant ou PIN incorrect"), "{e}");
    let r = connexion(&c, " Alice ", "502817").unwrap();
    assert_eq!(r["administrateur"], "alice");
    let tok = r["token"].as_str().unwrap().to_owned();
    // Action au nom de l'administrateur ; changer le PIN sur la borne : refusé.
    req(
        &c,
        json!({"op": "set_preferences", "token": tok, "theme": "pierre"}),
    )
    .unwrap();
    let e = req(&c, json!({"op": "set_pin", "token": tok, "pin": "111111"}))
        .unwrap_err()
        .to_string();
    assert!(e.contains("Console"), "{e}");
    req(&c, json!({"op": "logout", "token": tok})).unwrap();
    let ev = evenements(&etat);
    // Ordre : PIN partagé retiré, deux échecs « inconnu » (ancien PIN), échec puis réussite
    // d'alice, son action.
    assert_eq!(
        ev[2..8].to_vec(),
        [
            (
                "pin-partage".into(),
                "pin_partage_retire".into(),
                "reussite".into()
            ),
            ("inconnu".into(), "connexion".into(), "echec".into()),
            ("inconnu".into(), "connexion".into(), "echec".into()),
            ("alice".into(), "connexion".into(), "echec".into()),
            ("alice".into(), "connexion".into(), "reussite".into()),
            ("alice".into(), "set_preferences".into(), "reussite".into()),
        ]
    );
    assert!(ev.contains(&("alice".into(), "set_pin".into(), "echec".into())));
    assert!(ev.contains(&("alice".into(), "logout".into(), "reussite".into())));
    assert!(ev.contains(&(
        "pin-partage".into(),
        "pin_partage_retire".into(),
        "reussite".into()
    )));
    assert!(ev.contains(&("inconnu".into(), "connexion".into(), "echec".into())));
    assert!(ev.contains(&("alice".into(), "connexion".into(), "echec".into())));
    // Jamais de PIN dans les événements ni dans l'état d'admind.
    for d in [&etat, &c.conf.state_dir] {
        for f in std::fs::read_dir(d).unwrap().flatten() {
            if f.path().is_file() {
                let o = std::fs::read(f.path()).unwrap();
                for p in ["502817", "502818", "246813"] {
                    assert!(
                        !o.windows(6).any(|w| w == p.as_bytes()),
                        "{p} dans {:?}",
                        f.path()
                    );
                }
            }
        }
    }
    // Révocation de bob (nouvelle version du cache) : son PIN est refusé.
    assert!(connexion(&c, "bob", "730194").is_ok());
    cache_pins(&etat, 3, &[("alice", "502817")], 86400);
    assert!(
        connexion(&c, "bob", "730194").is_err(),
        "PIN révoqué refusé"
    );
    // Cache plus ancien rejoué : ignoré, aucune connexion (le mode reste nominatif).
    cache_pins(&etat, 2, &[("alice", "502817"), ("bob", "730194")], 86400);
    assert!(connexion(&c, "bob", "730194").is_err());
    assert!(connexion(&c, "alice", "502817").is_err());
    // Cache périmé (plus de 7 jours sans liaison) : aucune connexion.
    cache_pins(&etat, 4, &[("alice", "502817")], -10);
    let e = connexion(&c, "alice", "502817").unwrap_err().to_string();
    assert!(e.contains("périmés"), "{e}");
    cache_pins(&etat, 5, &[("alice", "502817")], 86400);
    assert!(connexion(&c, "alice", "502817").is_ok());
}

#[test]
fn pin_nominatif_verrouillages() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let (etat, _) = en_ligne(&c, t.path());
    cache_pins(&etat, 1, &[("alice", "502817"), ("bob", "730194")], 86400);
    // Par administrateur : 5 échecs → bob verrouillé, même avec le bon PIN ; alice non.
    for _ in 0..4 {
        assert!(connexion(&c, "bob", "000000").is_err());
    }
    let e = connexion(&c, "bob", "000000").unwrap_err().to_string();
    assert!(e.contains("identifiant verrouillé 15 min"), "{e}");
    let e = connexion(&c, "bob", "730194").unwrap_err().to_string();
    assert!(e.contains("verrouillé"), "{e}");
    assert!(
        connexion(&c, "alice", "502817").is_ok(),
        "les autres administrateurs gardent l'accès"
    );
    assert!(evenements(&etat).contains(&(
        "bob".into(),
        "connexion_verrouillee".into(),
        "echec".into()
    )));
    // Global : 10 échecs, identifiants confondus (inconnus compris) → tout est verrouillé.
    for i in 0..9 {
        assert!(connexion(&c, &format!("x{i}"), "000000").is_err());
    }
    let e = connexion(&c, "x9", "000000").unwrap_err().to_string();
    assert!(e.contains("mode administrateur verrouillé 15 min"), "{e}");
    let e = connexion(&c, "alice", "502817").unwrap_err().to_string();
    assert!(e.contains("trop d'échecs"), "{e}");
}

#[test]
fn antivirus_neuf_reglage_trace_et_session() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let session = || req(&c, json!({"op": "nouvelle_session"}));
    // Désactivé par défaut ; sans PIN, refusé
    assert_eq!(c.status()["antivirus_neuf"], false);
    session().unwrap();
    assert!(req(&c, json!({"op": "set_antivirus_neuf", "enabled": true})).is_err());
    let tok = login(&c);
    assert!(req(&c, json!({"op": "set_antivirus_neuf", "token": tok})).is_err());
    for actif in [true, true, false, false] {
        req(
            &c,
            json!({"op": "set_antivirus_neuf", "enabled": actif, "token": tok}),
        )
        .unwrap();
        assert_eq!(c.status()["antivirus_neuf"], actif);
        session().unwrap();
    }
}

#[test]
fn utilisateurs_de_la_borne_autonome() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let id = "0123abcd-0123-4123-8123-0123456789ab";
    let p = c
        .conf
        .reports_dir
        .join(format!("20261228-100000-{id}.json"));
    std::fs::write(&p, "{\"files\":[]}").unwrap();
    let copie = || {
        req(
            &c,
            json!({"op": "trace_debut", "id": id, "operation": "copie"}),
        )
    };
    let operations = || -> Vec<Value> {
        let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        v["operations"].as_array().unwrap().clone()
    };
    let verifier = |i: &str, pin: &str| {
        req(
            &c,
            json!({"op": "utilisateur_verifier", "identifiant": i, "pin": pin}),
        )
    };
    let admin = |mut v: Value| {
        v["token"] = json!(tok);
        req(&c, v)
    };

    // Sans l'option : rien ne change, ni refus ni champ en plus.
    copie().unwrap();
    assert!(operations()[0].get("utilisateur").is_none());
    assert_eq!(c.status()["identification"]["exigee"], false);
    assert!(verifier("a.martin", "502817").is_err());

    // Gestion réservée à l'administrateur ; pas d'option sans utilisateur.
    for op in [
        "utilisateurs",
        "utilisateur_ajouter",
        "utilisateur_retirer",
        "set_identification",
        "set_badge",
        "badge_associer",
        "badge_retirer",
    ] {
        assert!(
            req(&c, json!({"op": op, "enabled": false})).is_err(),
            "{op}"
        );
    }
    assert!(admin(json!({"op": "set_identification", "enabled": true})).is_err());
    for mauvais in ["", "inconnu", "../x", "é"] {
        assert!(
            admin(json!({"op": "utilisateur_ajouter", "identifiant": mauvais, "pin": "502817"}))
                .is_err(),
            "{mauvais}"
        );
    }
    let ajout = json!({"op": "utilisateur_ajouter", "identifiant": "A.Martin", "pin": "502817"});
    admin(ajout.clone()).unwrap();
    assert!(admin(ajout).is_err(), "doublon");
    admin(json!({"op": "set_identification", "enabled": true})).unwrap();
    assert_eq!(
        c.status()["identification"],
        json!({"exigee": true, "utilisateurs": 1, "badge": false, "badge_installe": false}),
        "aucun nom sans connexion"
    );
    let texte = std::fs::read_to_string(c.path("utilisateurs.json")).unwrap();
    assert!(!texte.contains("502817"));

    // Mise à jour lue par l'administrateur : à son nom. Personne : refus.
    copie().unwrap();
    assert!(
        operations()[1]["utilisateur"]
            .as_str()
            .unwrap()
            .contains("administrateur")
    );
    req(&c, json!({"op": "logout", "token": tok})).ok();
    *c.session.lock().unwrap() = None;
    assert!(copie().is_err(), "transfert sans utilisateur");
    assert_eq!(operations().len(), 2);

    // PIN provisoire : à changer avant tout transfert.
    let r = verifier("A.MARTIN ", "502817").unwrap();
    assert_eq!(r["decision"], "pin_a_changer");
    assert!(copie().is_err());
    let changer = |n: &str| {
        req(
            &c,
            json!({"op": "utilisateur_pin", "identifiant": "a.martin", "pin": "502817", "nouveau_pin": n}),
        )
    };
    assert_eq!(
        changer("502817").unwrap()["decision"],
        "pin_a_changer",
        "même PIN"
    );
    assert!(changer("111111").is_err(), "PIN trop simple");
    assert!(copie().is_err());
    assert_eq!(changer("730418").unwrap()["decision"], "acceptee");
    copie().unwrap();
    assert_eq!(operations()[2]["utilisateur"], "a.martin");

    // Passage fini ou abandonné : le suivant s'identifie. Un refus efface aussi le précédent.
    req(&c, json!({"op": "nouvelle_session"})).unwrap();
    assert!(copie().is_err());
    verifier("a.martin", "730418").unwrap();
    req(&c, json!({"op": "utilisateur_fin"})).unwrap();
    assert!(copie().is_err());
    verifier("a.martin", "730418").unwrap();
    assert_eq!(
        verifier("a.martin", "999999").unwrap()["decision"],
        "refusee"
    );
    assert!(copie().is_err());
}

#[test]
fn utilisateurs_blocages_separes_de_l_administration() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    for i in ["a.martin", "b.durand"] {
        req(
            &c,
            json!({"op": "utilisateur_ajouter", "identifiant": i, "pin": "502817", "token": tok}),
        )
        .unwrap();
    }
    req(
        &c,
        json!({"op": "set_identification", "enabled": true, "token": tok}),
    )
    .unwrap();
    let v = |i: &str, p: &str| {
        req(
            &c,
            json!({"op": "utilisateur_verifier", "identifiant": i, "pin": p}),
        )
        .unwrap()
    };
    for _ in 0..5 {
        assert_eq!(v("a.martin", "000000")["decision"], "refusee");
    }
    let r = v("a.martin", "502817");
    assert_eq!(r["decision"], "refusee", "bon PIN pendant le blocage");
    assert!(r["message"].as_str().unwrap().contains("bloqué"));
    assert_eq!(
        v("b.durand", "502817")["decision"],
        "pin_a_changer",
        "les autres passent"
    );
    // Inconnu : même réponse qu'un PIN faux, et compté pour la borne.
    let (inconnu, faux) = (v("personne", "000000"), v("b.durand", "000000"));
    assert_eq!(inconnu, faux);
    for _ in 0..3 {
        v("personne", "000000");
    }
    let r = v("b.durand", "502817");
    assert_eq!(r["decision"], "refusee");
    assert!(
        r["attente_s"].as_i64().unwrap() > 0,
        "borne entière en attente"
    );
    // L'administration reste ouverte.
    req(&c, json!({"op": "login", "pin": "246813"})).unwrap();
    // Retiré puis recréé : sans blocage propre.
    let tok = req(&c, json!({"op": "login", "pin": "246813"})).unwrap()["token"].clone();
    req(
        &c,
        json!({"op": "utilisateur_retirer", "identifiant": "a.martin", "token": tok}),
    )
    .unwrap();
    let vr = std::fs::read_to_string(c.path("verrous-utilisateurs.json")).unwrap();
    assert!(!vr.contains("a.martin"));
}

#[test]
fn identification_imposee_par_le_profil_igi() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let etat = || {
        let s = c.status();
        s["profil"].to_string()
    };
    assert!(etat().contains("transferts anonymes"));
    // L'option par le chemin interne : `set_profil` a d'autres exigences, essayées ailleurs.
    c.write_json("profil.json", &json!({"profil": "igi1300"}))
        .unwrap();
    // Mise à jour d'une borne déjà dans ce profil : rien ne se ferme, l'écart se voit.
    assert_eq!(c.status()["identification"]["exigee"], false);
    c.exiger_identification().unwrap();
    assert!(etat().contains("aucun utilisateur créé"));
    let e = req(
        &c,
        json!({"op": "set_identification", "enabled": false, "token": tok}),
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("impose"), "{e}");
}

/// Faux `barbacane-badge` : une réponse par connexion.
fn faux_badge(c: &Ctx, reponse: Value) -> std::thread::JoinHandle<()> {
    let _ = std::fs::remove_file(&c.conf.badge_socket);
    let l = std::os::unix::net::UnixListener::bind(&c.conf.badge_socket).unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all(reponse.to_string().as_bytes()).unwrap();
    })
}

#[test]
fn badge_associe_et_lu() {
    let t = tempfile::tempdir().unwrap();
    let c = ctx(t.path());
    let tok = login(&c);
    let admin = |mut v: Value| {
        v["token"] = json!(tok);
        req(&c, v)
    };
    for i in ["a.martin", "b.durand"] {
        admin(json!({"op": "utilisateur_ajouter", "identifiant": i, "pin": "502817"})).unwrap();
    }
    admin(json!({"op": "set_identification", "enabled": true})).unwrap();
    let associer = |i: &str, lecteur: bool, numero: Option<&str>, pose: u64| {
        let f = faux_badge(
            &c,
            json!({"lecteur": lecteur, "numero": numero, "illisible": false, "pose": pose}),
        );
        let r = admin(json!({"op": "badge_associer", "identifiant": i}));
        f.join().unwrap();
        r
    };
    let lu = |numero: Option<&str>| {
        let f = faux_badge(
            &c,
            json!({"lecteur": true, "numero": numero, "illisible": false, "pose": 1}),
        );
        let r = req(&c, json!({"op": "badge_lu"})).unwrap();
        f.join().unwrap();
        r
    };
    // Décoché : le service n'est même pas interrogé.
    assert!(admin(json!({"op": "badge_associer", "identifiant": "a.martin"})).is_err());
    assert_eq!(
        req(&c, json!({"op": "badge_lu"})).unwrap()["lecteur"],
        false
    );
    // Borne installée avant la 2.17.0 : refus clair, rien d'activé.
    let e = admin(json!({"op": "set_badge", "enabled": true})).unwrap_err();
    assert!(e.to_string().contains("composants du badge absents"), "{e}");
    assert!(!c.path("badge").exists());
    std::fs::write(&c.conf.badge_programme, "").unwrap();
    admin(json!({"op": "set_badge", "enabled": true})).unwrap();
    // Service arrêté : pas de lecteur, jamais une erreur (l'identifiant se tape).
    assert_eq!(
        req(&c, json!({"op": "badge_lu"})).unwrap()["lecteur"],
        false
    );

    const N: &str = "04a1b2c3d4e5f6";
    assert!(
        associer("a.martin", false, None, 0).is_err(),
        "sans lecteur"
    );
    assert!(associer("a.martin", true, None, 0).is_err(), "sans badge");
    assert!(
        associer("a.martin", true, Some("08a1b2c3"), 1).is_err(),
        "tiré au hasard"
    );
    assert_eq!(
        associer("a.martin", true, Some(N), 1).unwrap()["associe"],
        false
    );
    assert!(
        associer("a.martin", true, Some(N), 1).is_err(),
        "pas reposé"
    );
    assert!(
        associer("a.martin", true, Some("04ffffffffffff"), 3).is_err(),
        "numéro changé"
    );
    assert_eq!(
        associer("a.martin", true, Some(N), 5).unwrap()["associe"],
        false
    );
    assert_eq!(
        associer("a.martin", true, Some(N), 7).unwrap()["associe"],
        true
    );
    assert!(
        associer("b.durand", true, Some(N), 9).is_err(),
        "badge déjà pris"
    );
    let texte = std::fs::read_to_string(c.path("utilisateurs.json")).unwrap();
    assert!(!texte.contains(N), "numéro écrit en clair");

    // Le badge remplit l'identifiant et rien d'autre : le PIN reste exigé.
    let r = lu(Some(N));
    assert_eq!(
        r,
        json!({"lecteur": true, "inconnu": false, "identifiant": "a.martin", "pose": 1})
    );
    *c.session.lock().unwrap() = None;
    assert!(c.auteur().is_err(), "un badge seul n'identifie personne");
    assert_eq!(lu(Some("04000000000000"))["inconnu"], true);
    assert_eq!(lu(None)["inconnu"], false);
    let f = faux_badge(
        &c,
        json!({"lecteur": true, "numero": null, "illisible": true, "pose": 2}),
    );
    let r = req(&c, json!({"op": "badge_lu"})).unwrap();
    f.join().unwrap();
    assert_eq!(
        r,
        json!({"lecteur": true, "inconnu": true, "identifiant": null, "pose": 2})
    );

    let tok = req(&c, json!({"op": "login", "pin": "246813"})).unwrap()["token"].clone();
    req(
        &c,
        json!({"op": "badge_retirer", "identifiant": "a.martin", "token": tok}),
    )
    .unwrap();
    assert_eq!(lu(Some(N))["inconnu"], true);
}
