#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| barbacane_borne_fuzz::analyseur::run(data));
