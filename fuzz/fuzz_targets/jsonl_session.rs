#![no_main]

use elfin_session::{encode_session_filename, JsonlSessionStore, SessionPluginConfig};
use libfuzzer_sys::fuzz_target;
use std::path::PathBuf;
use std::sync::OnceLock;

fn scratch_dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("elfin_fuzz_jsonl_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    })
}

fuzz_target!(|data: &[u8]| {
    let sid = String::from_utf8_lossy(&data[..data.len().min(64)]);
    let _ = encode_session_filename(&sid);

    let dir = scratch_dir();
    let file = dir.join(encode_session_filename("fuzz"));
    if std::fs::write(&file, data).is_err() {
        return;
    }

    let cfg = SessionPluginConfig {
        data_dir: dir.to_string_lossy().into_owned(),
        ..SessionPluginConfig::default()
    };
    if let Ok(store) = JsonlSessionStore::open(&cfg) {
        let _ = store.repair("fuzz");
        let _ = store.load("fuzz");
    }
});
