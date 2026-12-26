//! `barbacane chercher | head` : la sortie fermée avant la fin ne fait pas paniquer la commande.

use std::process::{Command, Stdio};

#[test]
fn sortie_fermee_par_le_lecteur() {
    for args in [&["chercher"][..], &["chercher", "--json"], &["aide"]] {
        let (lecteur, ecrivain) = std::io::pipe().unwrap();
        drop(lecteur);
        let s = Command::new(env!("CARGO_BIN_EXE_barbacane-serveur"))
            .args(args)
            .stdout(ecrivain)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(
            s.stderr.is_empty(),
            "{args:?} : {}",
            String::from_utf8_lossy(&s.stderr)
        );
    }
}
