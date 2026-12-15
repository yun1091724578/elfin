#![no_main]

use elfin_ir::{
    canonical_json_string, escape_xml_tags, normalize_lexical_path, path_glob_match,
    wildcard_match, SensitivePathPolicy,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let norm = normalize_lexical_path(&text);
    debug_assert_eq!(norm, normalize_lexical_path(&norm));

    let policy = SensitivePathPolicy::default();
    let _ = policy.check_path(&text);

    if let Some((pat, candidate)) = text.split_once('\n') {
        let _ = wildcard_match(pat, candidate);
        let _ = path_glob_match(pat, candidate);
    }
    let _ = escape_xml_tags(&text, &["project_context", "project_instructions"]);
    let _ = canonical_json_string(&serde_json::json!({ "p": text }));
});
