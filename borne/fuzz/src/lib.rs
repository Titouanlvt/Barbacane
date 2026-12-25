//! Cibles de fuzzing du code propre à la borne, avec les vrais fichiers source de l'analyseur
//! (crate binaire : inclus par chemin). Seul l'antivirus est remplacé, voir `av`.

#[allow(dead_code)]
#[path = "../../analyzer/src/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../../analyzer/src/extract.rs"]
mod extract;
#[allow(dead_code)]
#[path = "../../analyzer/src/job.rs"]
mod job;
#[allow(dead_code)]
#[path = "../../analyzer/src/report.rs"]
mod report;
#[allow(dead_code)]
#[path = "../../analyzer/src/scan.rs"]
mod scan;
#[allow(dead_code)]
#[path = "../../analyzer/src/second.rs"]
mod second;
#[allow(dead_code)]
#[path = "../../analyzer/src/stage.rs"]
mod stage;

pub mod analyseur;

/// Antivirus d'essai : un fichier qui commence par `V` est infecté, par `E` fait échouer l'analyse.
mod av {
    use std::path::Path;

    pub enum Detection {
        Clean,
        Found { engine: &'static str, name: String },
    }

    pub const CLAMAV_TAILLE_MAX: u64 = (2 << 30) - 1;

    pub struct Engines;

    impl Engines {
        pub fn scan(&self, path: &Path) -> anyhow::Result<Detection> {
            match std::fs::read(path)?.first() {
                Some(b'V') => Ok(Detection::Found {
                    engine: "essai",
                    name: "virus".into(),
                }),
                Some(b'E') => anyhow::bail!("moteur en erreur"),
                _ => Ok(Detection::Clean),
            }
        }
    }
}

fn espace_libre(_: &std::path::Path) -> Option<u64> {
    None
}

/// Sorties réelles de xorriso (voir les tests de `barbacane-optique`).
pub const OPTIQUE: &[&[u8]] = &[
    b"Media current: CD-RW\nMedia status : is written , is closed\n\
      Media blocks : 189327 readable , 0 writable , 359847 overall\n\
      ISO session  :   1 ,         0 ,    189325s , VOLID\n\
      Other session:   3 ,     20000 ,        50s , \n",
    b"Write speed  :   1764k , 10.0xC\nWrite speed L:    706k ,  4.0xC\n",
    b"xorriso : UPDATE : 12.5% done\n",
];
