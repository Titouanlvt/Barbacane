//! ESSAIS SEULEMENT (bancs QEMU, jamais installé) : publie la liste des PIN de borne comme le
//! ferait la Console, avec le poivre donné par le service des clés d'essai.
//!   pins-essai REGISTRE SOCKET VERSION [identifiant:PIN …]
use barbacane_passerelle::pins_admin::{EntreeExport, ExportPins, ecrire_export};
use barbacane_protocole::administration::empreinte_pin;

fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    anyhow::ensure!(
        a.len() >= 4,
        "usage : pins-essai REGISTRE SOCKET VERSION [identifiant:PIN …]"
    );
    let registre = std::path::Path::new(&a[1]);
    let poivre = barbacane_cles::client::Client::new(std::path::Path::new(&a[2]))
        .poivre_pins_bornes()
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    let mut entrees = Vec::new();
    for (i, x) in a[4..].iter().enumerate() {
        let (id, pin) = x
            .split_once(':')
            .ok_or(anyhow::anyhow!("identifiant:PIN"))?;
        let sel = [i as u8 + 1; 16];
        entrees.push(EntreeExport {
            identifiant: id.into(),
            sel: hex::encode(sel),
            empreinte: hex::encode(empreinte_pin(&poivre, &sel, pin).unwrap()),
            defini_le: 1,
            certificat_expire_le: None,
        });
    }
    std::fs::create_dir_all(registre.join("administrateurs"))?;
    ecrire_export(
        registre,
        &ExportPins {
            version: 1,
            version_cache: a[3].parse()?,
            entrees,
        },
    )
}
