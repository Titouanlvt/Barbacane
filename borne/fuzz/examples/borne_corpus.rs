//! Graines des cibles, dans corpus/.
use std::path::Path;

fn main() -> std::io::Result<()> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    for (cible, graines) in [
        ("analyseur", barbacane_borne_fuzz::analyseur::GRAINES),
        ("optique", barbacane_borne_fuzz::OPTIQUE),
    ] {
        std::fs::create_dir_all(dir.join(cible))?;
        for (i, g) in graines.iter().enumerate() {
            std::fs::write(dir.join(cible).join(format!("graine-{i}")), g)?;
        }
    }
    Ok(())
}
