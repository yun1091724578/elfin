use cordis::core::CancelToken;
use cordis_agent_session::{
    encode_session_filename, JsonlSessionStore, SessionAppend, SessionPluginConfig,
    SessionStoreError,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static P2_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = P2_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cordis_session_p2_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn p2_read_journal_non_utf8_classified_as_corrupt_not_io() {
    let dir = TempDir::new("non_utf8");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned());
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    let sid = "bad-utf8-session";
    let file_path = dir.path().join(encode_session_filename(sid));
    std::fs::write(&file_path, [0xffu8, 0xfe, 0x00, 0x01]).expect("write invalid utf8");

    let err = store
        .load_with_cancel(sid, &CancelToken::new())
        .expect_err("invalid UTF-8 must fail");
    assert!(
        matches!(err, SessionStoreError::Corrupt(_)),
        "expected Corrupt, got {err:?}"
    );
}

#[test]
fn p2_append_exceeding_max_file_bytes_preserves_prior_valid_journal() {
    let dir = TempDir::new("max_bytes");
    let mut cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned());
    cfg.max_session_file_bytes = 4096;
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    let sid = "bounded-session";
    let v1 = store
        .append(
            sid,
            0,
            SessionAppend {
                messages: vec![cordis_agent_ir::Message::user_text("hello")],
                ..SessionAppend::default()
            },
        )
        .expect("initial append");
    assert_eq!(v1, 1);

    let err = store
        .append(
            sid,
            1,
            SessionAppend {
                messages: vec![cordis_agent_ir::Message::user_text("x".repeat(5000))],
                ..SessionAppend::default()
            },
        )
        .expect_err("oversized append must fail");
    assert!(matches!(err, SessionStoreError::Io(_)));

    let loaded = store.load(sid).expect("load intact").expect("exists");
    assert_eq!(loaded.version, 1);
    assert_eq!(loaded.messages.len(), 1);
}

#[test]
fn p1_repair_truncates_torn_tail_and_preserves_fail_closed_header_checks() {
    use std::io::Write;

    let dir = TempDir::new("repair");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned());
    assert!(!cfg.salvage_truncated_tail, "default must stay fail-closed");
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    // 1. Missing session -> existed=false, repaired=false
    let missing = store.repair("missing-sess").expect("repair missing");
    assert!(!missing.existed);
    assert!(!missing.repaired);
    assert_eq!(missing.recovered_version, 0);
    assert_eq!(missing.truncated_bytes, 0);

    // 2. Clean session -> existed=true, repaired=false
    let sid = "torn-sess";
    let v1 = store
        .append(
            sid,
            0,
            SessionAppend {
                messages: vec![cordis_agent_ir::Message::user_text("turn 1")],
                ..SessionAppend::default()
            },
        )
        .expect("append v1");
    assert_eq!(v1, 1);
    let clean = store.repair(sid).expect("repair clean");
    assert!(clean.existed);
    assert!(!clean.repaired);
    assert_eq!(clean.recovered_version, 1);
    assert_eq!(clean.truncated_bytes, 0);

    // 3. Append torn trailing line -> default load fails closed with Corrupt;
    //    explicit repair truncates torn bytes and restores appendability.
    let file_path = dir.path().join(encode_session_filename(sid));
    let torn = b"{\"kind\":\"append\",\"v\":1,\"version\":2";
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file_path)
            .expect("open for torn append");
        f.write_all(torn).expect("write torn tail");
    }
    let err = store.load(sid).expect_err("default load must fail closed");
    assert!(matches!(err, SessionStoreError::Corrupt(_)), "{err:?}");

    let rep = store.repair(sid).expect("explicit repair succeeds");
    assert!(rep.existed);
    assert!(rep.repaired);
    assert_eq!(rep.recovered_version, 1);
    assert_eq!(rep.truncated_bytes, torn.len() as u64);

    let loaded = store.load(sid).expect("load after repair").expect("exists");
    assert_eq!(loaded.version, 1);
    assert_eq!(loaded.messages.len(), 1);
    let v2 = store
        .append(
            sid,
            1,
            SessionAppend {
                messages: vec![cordis_agent_ir::Message::user_text("turn 2")],
                ..SessionAppend::default()
            },
        )
        .expect("append after repair");
    assert_eq!(v2, 2);

    // 4. Corrupt header still fails closed even under repair()
    let bad_sid = "bad-header-sess";
    let bad_path = dir.path().join(encode_session_filename(bad_sid));
    std::fs::write(&bad_path, b"not-json-header\n").expect("write bad header");
    let bad_err = store
        .repair(bad_sid)
        .expect_err("corrupt header must fail closed");
    assert!(
        matches!(bad_err, SessionStoreError::Corrupt(_)),
        "{bad_err:?}"
    );
}

#[test]
fn repair_salvages_torn_multibyte_utf8_tail_and_rejects_mid_file_invalid_utf8() {
    use std::io::Write;

    let dir = TempDir::new("session_repair_utf8");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    let sid = "utf8-torn-sess";
    let v1 = store
        .append(
            sid,
            0,
            SessionAppend {
                messages: vec![cordis_agent_ir::Message::user_text("你好世界")],
                ..SessionAppend::default()
            },
        )
        .expect("append v1");
    assert_eq!(v1, 1);

    // Append a torn trailing line ending mid-3-byte CJK UTF-8 character (`0xE4 0xB8`).
    let file_path = dir.path().join(encode_session_filename(sid));
    let torn_utf8 = b"{\"kind\":\"append\",\"v\":1,\"version\":2,\"text\":\"\xE4\xB8";
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file_path)
            .expect("open for torn utf8 append");
        f.write_all(torn_utf8).expect("write torn utf8 tail");
    }

    let load_err = store.load(sid).expect_err("default load must fail closed");
    assert!(
        matches!(load_err, SessionStoreError::Corrupt(_)),
        "{load_err:?}"
    );

    let rep = store
        .repair(sid)
        .expect("repair must salvage torn multibyte UTF-8 tail");
    assert!(rep.existed);
    assert!(rep.repaired);
    assert_eq!(rep.recovered_version, 1);
    assert_eq!(rep.truncated_bytes, torn_utf8.len() as u64);

    let loaded = store.load(sid).expect("load after repair").expect("exists");
    assert_eq!(loaded.version, 1);
    assert_eq!(loaded.messages.len(), 1);

    // Mid-file invalid UTF-8 line (followed by another line) must still fail closed.
    let mid_sid = "utf8-mid-corrupt";
    let mid_path = dir.path().join(encode_session_filename(mid_sid));
    let mut mid_bytes = Vec::new();
    mid_bytes.extend_from_slice(
        format!("{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{mid_sid}\"}}\n").as_bytes(),
    );
    mid_bytes.extend_from_slice(b"{\"kind\":\"append\",\"v\":1,\"text\":\"\xE4\xB8\"}\n");
    mid_bytes.extend_from_slice(b"{\"kind\":\"append\",\"v\":1,\"version\":1,\"messages\":[]}\n");
    std::fs::write(&mid_path, &mid_bytes).expect("write mid-file bad utf8");

    let mid_load_err = store
        .load(mid_sid)
        .expect_err("mid-file invalid utf8 load must fail closed");
    assert!(
        matches!(mid_load_err, SessionStoreError::Corrupt(_)),
        "{mid_load_err:?}"
    );
    let mid_repair_err = store
        .repair(mid_sid)
        .expect_err("mid-file invalid utf8 repair must fail closed");
    assert!(
        matches!(mid_repair_err, SessionStoreError::Corrupt(_)),
        "{mid_repair_err:?}"
    );
}

#[test]
fn fork_and_delete_preserve_history_enforce_target_uniqueness_and_support_prefix_cut() {
    let dir = TempDir::new("session_fork_delete");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    let src = "fork-src";
    store
        .append(
            src,
            0,
            SessionAppend {
                set_system_prompt: Some(Some("sys-prompt".to_string())),
                messages: vec![
                    cordis_agent_ir::Message::user_text("m1"),
                    cordis_agent_ir::Message::user_text("m2"),
                ],
                ..SessionAppend::default()
            },
        )
        .expect("append src");

    let forked = store
        .fork(src, "fork-full", None)
        .expect("full fork succeeds");
    assert_eq!(forked.version, 1);
    assert_eq!(forked.message_count, 2);

    let cut = store
        .fork(src, "fork-cut", Some(1))
        .expect("prefix fork succeeds");
    assert_eq!(cut.version, 1);
    assert_eq!(cut.message_count, 1);
    let cut_rec = store.load("fork-cut").expect("load").expect("exists");
    assert_eq!(cut_rec.system_prompt.as_deref(), Some("sys-prompt"));
    assert_eq!(cut_rec.messages.len(), 1);

    // Forking onto an existing target fails closed with Busy.
    let dup = store
        .fork(src, "fork-full", None)
        .expect_err("duplicate target must fail");
    assert!(matches!(dup, SessionStoreError::Busy(_)), "{dup:?}");

    // Delete removes target and returns false on second call.
    assert!(store.delete("fork-cut").expect("delete existing"));
    assert!(!store.delete("fork-cut").expect("delete missing"));
    assert!(store.load("fork-cut").expect("load deleted").is_none());
}
