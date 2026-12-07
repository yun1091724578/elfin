#![no_main]

use elfin_provider::partial_json::{
    maybe_parse_partial_json, parse_final_tool_args, parse_partial_json,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_partial_json(text);
        let _ = maybe_parse_partial_json(text, text);
        let _ = parse_final_tool_args(text);
    }
});
