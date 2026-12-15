#![no_main]

use elfin_sandbox::{
    normalize_allow_domain, parse_allow_preset, parse_credential_spec, parse_loopback_listen_addr,
    redact_secret_variants,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = normalize_allow_domain(&text);
    let _ = parse_allow_preset(&text);
    let _ = parse_credential_spec(&text);
    let _ = parse_loopback_listen_addr(&text);
    if !text.is_empty() {
        let _ = redact_secret_variants(data, &text);
    }
});
