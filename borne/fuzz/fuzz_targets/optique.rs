#![no_main]

use barbacane_optique::{outil, toc};

// Sorties de xorriso : leur contenu (étiquettes, tailles) vient du disque inconnu.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let m = toc::parse_toc(&s);
    let _ = (
        m.label(),
        m.capacity(),
        m.rewritable(),
        m.overwritable(),
        m.absent(),
    );
    let _ = toc::slowest_write_speed(&s);
    for l in s.lines() {
        let _ = outil::percent(l);
    }
});
