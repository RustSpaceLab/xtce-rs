#![no_main]

use libfuzzer_sys::fuzz_target;
use xtce_model::XtceDb;

fuzz_target!(|data: &[u8]| {
    if let Ok(xml) = std::str::from_utf8(data) {
        if let Ok(db) = XtceDb::from_xml(xml) {
            let _ = xtce_decode::Decoder::new(&db);
        }
    }
});
