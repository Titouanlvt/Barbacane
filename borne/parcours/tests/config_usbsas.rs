//! Configuration usbsas de la borne (`systeme/etc/config.toml`) relue par le noyau.
//! Depuis usbsas 0.3.5 (amont fadb01d), une option ou une section inconnue est refusée :
//! usbsas ne démarrerait plus. Le fichier est aussi vérifié tel que le postinst le complète.

use std::path::PathBuf;

fn config_borne() -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../systeme/etc/config.toml");
    std::fs::read_to_string(p).unwrap()
}

#[test]
fn config_de_la_borne_acceptee() {
    let c = usbsas_config::conf_parse(&config_borne()).expect("config.toml refusé par usbsas");
    // D2 : le rapport usbsas (noms de fichiers) n'est jamais écrit sur la clé de sortie
    assert!(!c.report.as_ref().unwrap().write_dest);
    assert_eq!(c.keep_tmp_files, Some(false));
    assert_eq!(c.max_disk_images, 0);
    assert_eq!(c.max_entries, 100_000);
    assert_eq!(c.analyzer.as_ref().unwrap().poll_timeout, 43200);
    assert!(c.ventoy.is_some() && c.official_images.is_some());
}

#[test]
fn filtres_sans_separateur() {
    // Amont 56c52f6 : un filtre est comparé à chaque nom, un « / » ne correspondrait à rien.
    let c = usbsas_config::conf_parse(&config_borne()).unwrap();
    let filtres = c.filters.unwrap();
    for f in &filtres {
        let motifs = f.contain.iter().flatten();
        for m in motifs.chain(&f.start).chain(&f.end).chain(&f.exact) {
            assert!(!m.contains('/'), "filtre sans effet : {m}");
        }
    }
    assert!(
        filtres
            .iter()
            .any(|f| f.exact.as_deref() == Some("$recycle.bin"))
    );
}

/// Le postinst corrige le filtre de la corbeille des bornes mises à jour (sa commande sed exacte).
#[test]
fn postinst_corrige_le_filtre_de_la_corbeille() {
    let racine = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let postinst = std::fs::read_to_string(racine.join("systeme/deb/postinst")).unwrap();
    let ligne = postinst.lines().find(|l| l.contains("recycle")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("config.toml");
    let ancien =
        config_borne().replace("exact = \"$recycle.bin\"", "contain = [\"/$recycle.bin/\"]");
    assert_ne!(ancien, config_borne());
    std::fs::write(&conf, ancien).unwrap();
    let ok = std::process::Command::new("sh")
        .args(["-ec", ligne])
        .env("C", &conf)
        .status()
        .unwrap();
    assert!(ok.success());
    assert_eq!(std::fs::read_to_string(&conf).unwrap(), config_borne());
}

#[test]
fn config_ancienne_borne_completee_par_postinst() {
    // Borne d'avant la v2.1.0 : ni official_images ni max_disk_images (ajoutés par le postinst
    // en tête de fichier) ; le fichier complété doit rester accepté.
    let ancien: String = config_borne()
        .lines()
        .filter(|l| !l.starts_with("official_images") && !l.starts_with("max_disk_images"))
        .map(|l| format!("{l}\n"))
        .collect();
    let complete = format!(
        "max_disk_images = 0\nofficial_images = \"/var/lib/barbacane/listes/images-officielles.sha256\"\n{ancien}"
    );
    let c = usbsas_config::conf_parse(&complete).unwrap();
    assert_eq!(c.max_disk_images, 0);
    // Une option inconnue est bien refusée (garde-fou de ce test)
    assert!(usbsas_config::conf_parse(&format!("{ancien}\noption_inconnue = 1\n")).is_err());
}

/// Ports désignés dans Administration : même texte que celui écrit par admind (`usage.rs`).
#[test]
fn ports_designes_acceptes_par_usbsas() {
    let ports = "\n[usb_port_accesses]\nports_src = [[1, 2], [2, 1]]\nports_dst = [[1, 3]]\n";
    let c = usbsas_config::conf_parse(&(config_borne() + ports)).unwrap();
    let p = c.usb_port_accesses.unwrap();
    assert_eq!(p.ports_src.unwrap(), [vec![1, 2], vec![2, 1]]);
    assert_eq!(p.ports_dst.unwrap(), [vec![1, 3]]);
}
