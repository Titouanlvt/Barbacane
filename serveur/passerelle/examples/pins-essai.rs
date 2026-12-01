//! ESSAIS SEULEMENT (bancs QEMU, jamais installé) : publie la liste des PIN de borne comme le
//! ferait la Console, à partir du poivre EN FICHIER d'un registre de test (moteur « fichiers »).
//!   pins-essai REGISTRE VERSION [identifiant:PIN …]
use barbacane_passerelle::pins_admin::{EntreeExport, ExportPins, ecrire_export};
use barbacane_protocole::administration::empreinte_pin;

fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    anyhow::ensure!(
        a.len() >= 3,
        "usage : pins-essai REGISTRE VERSION [identifiant:PIN …]"
    );
    let registre = std::path::Path::new(&a[1]);
    let p: [u8; 32] = std::fs::read(registre.join("utilisateurs/poivre-pin"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("poivre de test : 32 octets attendus"))?;
    let poivre = barbacane_cles::secrets::poivre_pins_bornes(&p);
    let mut entrees = Vec::new();
    for (i, x) in a[3..].iter().enumerate() {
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
            version_cache: a[2].parse()?,
            entrees,
        },
    )
}
