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
