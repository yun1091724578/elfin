use corin::core::CancelToken;
use elfin_session::{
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
            "corin_session_p2_{tag}_{}_{id}",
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
                instance: None,
                messages: vec![elfin_ir::Message::user_text("hello")],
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
                instance: None,
                messages: vec![elfin_ir::Message::user_text("x".repeat(5000))],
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
                instance: None,
                messages: vec![elfin_ir::Message::user_text("turn 1")],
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
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
            .unwrap();
    }
    let err = store.load(sid).expect_err("default load must fail closed");
    assert!(matches!(err, SessionStoreError::Corrupt(_)), "{err:?}");

    let before = std::fs::metadata(&file_path).unwrap().modified().unwrap();
    let rep = store.repair(sid).expect("explicit repair succeeds");
    assert_eq!(
        std::fs::metadata(&file_path).unwrap().modified().unwrap(),
        before
    );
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
                instance: None,
                messages: vec![elfin_ir::Message::user_text("turn 2")],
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
                instance: None,
                messages: vec![elfin_ir::Message::user_text("你好世界")],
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
                instance: None,
                set_system_prompt: Some(Some("sys-prompt".to_string())),
                messages: vec![
                    elfin_ir::Message::user_text("m1"),
                    elfin_ir::Message::user_text("m2"),
                ],
                ..SessionAppend::default()
            },
        )
        .expect("append src");

    let put = store
        .put_artifact(src, "read_file", "archived tool output for fork")
        .expect("put artifact on src");

    let forked = store
        .fork(src, "fork-full", None)
        .expect("full fork succeeds");
    assert_eq!(forked.version, 1);
    assert_eq!(forked.message_count, 2);
    let forked_art = store
        .read_artifact("fork-full", &put.artifact_id, 0, None)
        .expect("read artifact on forked session");
    assert!(forked_art.found, "fork must preserve archived artifacts");
    assert_eq!(forked_art.content, "archived tool output for fork");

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

#[test]
fn empty_zero_byte_debris_does_not_poison_scan_and_repairs_cleanly() {
    let dir = TempDir::new("session_zero_byte");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    store
        .append(
            "healthy-sess",
            0,
            SessionAppend {
                instance: None,
                messages: vec![elfin_ir::Message::user_text("ok")],
                ..SessionAppend::default()
            },
        )
        .expect("append healthy");

    let zero_path = store.session_path("crashed-zero");
    std::fs::write(&zero_path, b"").expect("create 0-byte debris");

    let list = store
        .list_sessions()
        .expect("0-byte debris must not break list_sessions");
    assert_eq!(list, vec!["healthy-sess".to_string()]);
    assert_eq!(store.session_count().expect("session_count"), 1);

    let rep = store
        .repair("crashed-zero")
        .expect("repair cleans 0-byte debris");
    assert!(rep.existed && rep.repaired);
    assert!(!zero_path.exists());
}

#[test]
fn rollback_truncation_via_write_reopen_succeeds_after_append_failure_on_windows() {
    use std::io::Write;
    let dir = TempDir::new("session_append_set_len");
    let p = dir.path().join("test.jsonl");
    std::fs::write(&p, b"line1\n").expect("seed");
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&p)
        .expect("open append");
    f.write_all(b"partial").expect("write");
    if f.set_len(6).is_err() {
        drop(f);
        let trunc = std::fs::OpenOptions::new()
            .write(true)
            .open(&p)
            .expect("reopen write-only for truncate");
        trunc
            .set_len(6)
            .expect("reopened write handle must truncate");
    }
    assert_eq!(std::fs::read(&p).unwrap(), b"line1\n");
}

#[test]
fn initial_session_create_rejects_preexisting_file_without_overwriting() {
    let dir = TempDir::new("session_exclusive_create");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned());
    let store_a = JsonlSessionStore::open(&cfg).expect("open store A");
    let store_b = JsonlSessionStore::open(&cfg).expect("open store B");

    store_a
        .append(
            "ext-race",
            0,
            elfin_session::SessionAppend {
                instance: None,
                messages: vec![elfin_ir::Message::user_text("winner")],
                set_system_prompt: None,
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .expect("initial create by store A");

    let target = dir
        .path()
        .join(elfin_session::encode_session_filename("ext-race"));
    let before = std::fs::read(&target).expect("read winner file");

    let err = store_b
        .append(
            "ext-race",
            0,
            elfin_session::SessionAppend {
                instance: None,
                messages: vec![elfin_ir::Message::user_text("loser")],
                set_system_prompt: None,
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .expect_err("expected Busy conflict when target file already exists");
    assert!(
        matches!(err, elfin_session::SessionStoreError::Busy(_)),
        "expected Busy, got {err:?}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), before);
}

#[test]
fn stale_instance_cannot_append_after_delete_and_recreate_at_same_version() {
    let dir = TempDir::new("replace");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned());
    let store = JsonlSessionStore::open(&cfg).unwrap();
    let append = |version, instance| {
        store.append(
            "same",
            version,
            SessionAppend {
                instance,
                messages: vec![elfin_ir::Message::user_text("hello")],
                ..Default::default()
            },
        )
    };
    let original = append(0, None).unwrap();
    let stale = store.load("same").unwrap().unwrap().instance.unwrap();
    assert!(store.delete("same").unwrap());
    assert_eq!(append(0, None).unwrap(), original);
    let current = store.load("same").unwrap().unwrap().instance.unwrap();
    assert_ne!(stale, current);
    assert!(matches!(
        append(original, Some(stale)),
        Err(SessionStoreError::Busy(_))
    ));
    assert_eq!(append(original, Some(current)).unwrap(), original + 1);
}

#[test]
fn checkpoint_only_commit_preserves_conversation_activity() {
    let dir = TempDir::new("activity");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned());
    let store = JsonlSessionStore::open(&cfg).unwrap();
    let first = SessionAppend {
        messages: vec![elfin_ir::Message::user_text("hello")],
        ..Default::default()
    };
    let version = store.append("old", 0, first).unwrap();
    let path = dir.path().join(encode_session_filename("old"));
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
        .unwrap();
    drop(file);
    let activity = || std::fs::metadata(&path).unwrap().modified().unwrap();
    let before = activity();
    let checkpoint = SessionAppend {
        instance: store.load("old").unwrap().unwrap().instance,
        set_usage_checkpoint: Some(None),
        ..Default::default()
    };
    assert_eq!(
        store.append("old", version, checkpoint).unwrap(),
        version + 1
    );
    assert_eq!(activity(), before);
}

#[test]
fn same_size_and_timestamp_replacement_rejects_cached_instance() {
    let dir = TempDir::new("same-stamp");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy());
    let store = JsonlSessionStore::open(&cfg).unwrap();
    let delta = || SessionAppend {
        instance: Some(12345),
        ..Default::default()
    };
    let version = store.append("old", 0, delta()).unwrap();
    let path = dir.path().join(encode_session_filename("old"));
    let stamp = std::fs::metadata(&path).unwrap().modified().unwrap();
    let raw = std::fs::read_to_string(&path).unwrap();
    let replaced = raw.replacen("12345", "54321", 1);
    assert_ne!(replaced, raw);
    std::fs::write(&path, &replaced).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(stamp)
        .unwrap();
    assert!(matches!(
        store.append("old", version, delta()),
        Err(SessionStoreError::Busy(_))
    ));
    assert_eq!(std::fs::read_to_string(path).unwrap(), replaced);
}

#[test]
fn legacy_load_pins_instance_across_reopen_and_rejects_stale_append() {
    let dir = TempDir::new("legacy-instance");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned());
    let store = JsonlSessionStore::open(&cfg).unwrap();
    let version = store.append("old", 0, SessionAppend::default()).unwrap();
    let path = dir.path().join(encode_session_filename("old"));
    let raw = std::fs::read_to_string(&path).unwrap();
    let (header, body) = raw.split_once('\n').unwrap();
    let mut header: serde_json::Value = serde_json::from_str(header).unwrap();
    header.as_object_mut().unwrap().remove("instance");
    std::fs::write(&path, format!("{header}\n{body}")).unwrap();
    let activity = std::fs::metadata(&path).unwrap().modified().unwrap();
    let instance = store.load("old").unwrap().unwrap().instance;
    assert!(instance.is_some());
    assert_eq!(
        activity,
        std::fs::metadata(&path).unwrap().modified().unwrap()
    );
    let other = JsonlSessionStore::open(&cfg).unwrap();
    assert_eq!(other.load("old").unwrap().unwrap().instance, instance);
    other.delete("old").unwrap();
    other.append("old", 0, SessionAppend::default()).unwrap();
    assert!(matches!(
        store.append(
            "old",
            version,
            SessionAppend {
                instance,
                ..Default::default()
            }
        ),
        Err(SessionStoreError::Busy(_))
    ));
}

#[test]
fn recovery_state_persists_across_turns_reloads_vacuums_forks_and_legacy_journals() {
    use elfin_ir::{CompactionCheckpoint, Message, SessionRecoveryState};

    let dir = TempDir::new("session_recovery_persistence");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned())
        .with_fsync(false)
        .with_max_session_file_bytes(4096);
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    // 1. Legacy JSONL (no `recovery` / `set_recovery` fields) loads cleanly with empty recovery.
    let legacy_id = "legacy-no-recovery";
    let legacy_path = store.session_path(legacy_id);
    std::fs::write(
        &legacy_path,
        concat!(
            r#"{"kind":"header","v":1,"session_id":"legacy-no-recovery"}"#,
            "\n",
            r#"{"kind":"append","v":1,"version":1,"messages":[{"role":"user","content":[{"type":"text","text":"hi"}],"timestamp":1}]}"#,
            "\n"
        ),
    )
    .expect("write legacy jsonl");
    let legacy_rec = store.load(legacy_id).unwrap().expect("legacy loaded");
    assert!(legacy_rec.recovery.is_empty());

    // 2. Multi-turn persistence & fresh-store reload.
    let sid = "rec-main";
    let mut rec_state = SessionRecoveryState::default();
    let model_key = SessionRecoveryState::model_key("anthropic", "claude-sonnet-4");
    rec_state.mark_strip_images(model_key.clone());
    rec_state.mark_strip_reasoning(model_key);

    let v1 = store
        .append(
            sid,
            0,
            SessionAppend {
                messages: vec![
                    Message::user_text("u1 ".repeat(300)),
                    Message::user_text("u2 ".repeat(300)),
                ],
                set_recovery: Some(rec_state.clone()),
                ..SessionAppend::default()
            },
        )
        .unwrap();
    let v2 = store
        .append(
            sid,
            v1,
            SessionAppend {
                messages: vec![Message::user_text("u3 ".repeat(200))],
                ..SessionAppend::default()
            },
        )
        .unwrap();

    let reloaded = JsonlSessionStore::open(&cfg)
        .unwrap()
        .load(sid)
        .unwrap()
        .expect("reloaded");
    assert_eq!(reloaded.version, v2);
    assert_eq!(reloaded.recovery, rec_state);

    // 3. Fork of non-vacuumed session preserves recovery state.
    store.fork(sid, "rec-fork-raw", None).unwrap();
    let forked_raw = store.load("rec-fork-raw").unwrap().expect("forked raw");
    assert_eq!(forked_raw.recovery, rec_state);

    // 4. Vacuum into Header + Snapshot preserves recovery state across reloads.
    let v3 = store
        .append(
            sid,
            v2,
            SessionAppend {
                messages: vec![Message::user_text("u4 ".repeat(250))],
                set_compaction: Some(Some(CompactionCheckpoint {
                    covered_until: 3,
                    pruned_until: 3,
                    summary: "compacted summary".to_string(),
                    created_at_ms: 42,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                })),
                ..SessionAppend::default()
            },
        )
        .unwrap();
    let raw_after_vacuum = std::fs::read_to_string(store.session_path(sid)).unwrap();
    assert!(
        raw_after_vacuum.contains(r#""kind":"snapshot""#),
        "expected vacuumed snapshot, got:\n{raw_after_vacuum}"
    );
    let after_vacuum = JsonlSessionStore::open(&cfg)
        .unwrap()
        .load(sid)
        .unwrap()
        .expect("reloaded vacuumed");
    assert_eq!(after_vacuum.version, v3);
    // The prefix was fully visible and contained no tool results. Once it is
    // dropped, a positive tracking record distinguishes this from legacy data.
    rec_state.effects_tracked = Some(true);
    assert_eq!(after_vacuum.recovery, rec_state);

    // 5. Fork of vacuumed session preserves recovery state.
    store.fork(sid, "rec-fork-vac", None).unwrap();
    let forked_vac = store.load("rec-fork-vac").unwrap().expect("forked vac");
    assert_eq!(forked_vac.recovery, rec_state);

    // 6. Clear model recovery flags without discarding Session-owned facts.
    store
        .append(
            sid,
            v3,
            SessionAppend {
                set_recovery: Some(SessionRecoveryState::default()),
                ..SessionAppend::default()
            },
        )
        .unwrap();
    let cleared = JsonlSessionStore::open(&cfg)
        .unwrap()
        .load(sid)
        .unwrap()
        .expect("cleared");
    assert_eq!(
        cleared.recovery,
        SessionRecoveryState {
            effects_tracked: Some(true),
            ..Default::default()
        }
    );
}

#[test]
fn lock_wait_honors_cooperative_cancellation() {
    let dir = TempDir::new("lock_cancel");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy()).with_fsync(false);
    let (s1, s2) = (
        JsonlSessionStore::open(&cfg).unwrap(),
        JsonlSessionStore::open(&cfg).unwrap(),
    );
    let lock_path = s1.session_path("held-sess").with_extension("lock");
    let _held =
        elfin_fs::FileLockGuard::acquire_blocking(&lock_path, std::time::Duration::MAX, || false)
            .unwrap();
    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(25));
        trigger.cancel();
    });
    let err = s2.load_with_cancel("held-sess", &cancel).unwrap_err();
    handle.join().unwrap();
    assert!(matches!(err, SessionStoreError::Cancelled(_)), "{err:?}");
    drop(_held);
}

#[test]
fn resilient_directory_scan_isolates_corrupt_and_mismatched_files_while_direct_load_fails_closed() {
    use std::collections::HashSet;
    use std::time::{Duration, UNIX_EPOCH};

    let dir = TempDir::new("resilient_scan");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    // 1. Seed 2 healthy sessions with distinct deterministic mtimes.
    store
        .append(
            "healthy-old",
            0,
            SessionAppend {
                messages: vec![elfin_ir::Message::user_text("old")],
                ..Default::default()
            },
        )
        .expect("append healthy-old");
    store
        .append(
            "healthy-new",
            0,
            SessionAppend {
                messages: vec![elfin_ir::Message::user_text("new")],
                ..Default::default()
            },
        )
        .expect("append healthy-new");
    {
        let old_f = std::fs::OpenOptions::new()
            .write(true)
            .open(store.session_path("healthy-old"))
            .unwrap();
        old_f
            .set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .unwrap();
        let new_f = std::fs::OpenOptions::new()
            .write(true)
            .open(store.session_path("healthy-new"))
            .unwrap();
        new_f
            .set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_500))
            .unwrap();
    }

    // 2. Plant corrupt & mismatched `sess_*.jsonl` files alongside the 2 healthy sessions.
    std::fs::write(dir.path().join("sess_broken.jsonl"), b"{corrupt-not-jsonl").unwrap();
    let broken_direct_path = store.session_path("broken");
    std::fs::write(&broken_direct_path, b"corrupt-header-payload\n").unwrap();
    let mismatch_path = store.session_path("mismatch-sess");
    std::fs::write(
        &mismatch_path,
        b"{\"kind\":\"header\",\"v\":1,\"session_id\":\"other-id\"}\n",
    )
    .unwrap();

    // 3. `list_sessions` and `session_count` keep working for healthy sessions & record diagnostics.
    let listed = store
        .list_sessions()
        .expect("list_sessions must tolerate corrupt files");
    assert_eq!(
        listed,
        vec!["healthy-new".to_string(), "healthy-old".to_string()]
    );
    assert_eq!(
        store
            .session_count()
            .expect("session_count must tolerate corrupt files"),
        2
    );
    assert!(
        store.skipped_corrupt_scans() >= 6,
        "expected >= 6 skipped corrupt scans across list+count, got {}",
        store.skipped_corrupt_scans()
    );
    let warnings = store.take_scan_warnings();
    assert!(!warnings.is_empty(), "expected diagnostic scan warnings");
    assert!(
        warnings.iter().any(|w| w.contains("sess_broken.jsonl")),
        "warnings should mention sess_broken.jsonl: {warnings:?}"
    );

    // 4. `evict_idle` still evicts the oldest unprotected healthy session cleanly.
    let protected: HashSet<String> = ["healthy-new".to_string()].into_iter().collect();
    assert!(
        store
            .evict_idle(&protected)
            .expect("evict_idle must tolerate corrupt files"),
        "expected healthy-old to be evicted"
    );
    assert_eq!(
        store.list_sessions().expect("list after evict"),
        vec!["healthy-new".to_string()]
    );
    assert_eq!(store.session_count().expect("count after evict"), 1);

    // 5. Direct `load` of corrupt / mismatched sessions STILL fails explicitly with `Corrupt`.
    let err_broken = store
        .load("broken")
        .expect_err("direct load of corrupt session must fail closed");
    assert!(
        matches!(err_broken, SessionStoreError::Corrupt(_)),
        "expected Corrupt for `broken`, got {err_broken:?}"
    );
    let err_mismatch = store
        .load("mismatch-sess")
        .expect_err("direct load of mismatched session must fail closed");
    assert!(
        matches!(err_mismatch, SessionStoreError::Corrupt(_)),
        "expected Corrupt for `mismatch-sess`, got {err_mismatch:?}"
    );
}

#[test]
fn disk_history_preserved_while_active_load_skips_compacted_prefix() {
    use elfin_ir::{CompactionCheckpoint, Message};

    let dir = TempDir::new("disk_preserved_active_load");
    // Default 64 MiB cap: disk journal MUST keep 100% of raw append history below the 48 MiB
    // emergency cap, while `load()` skips `[0..covered_until]` payloads in memory so RAM scales
    // strictly with the active post-compaction working set.
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy()).with_fsync(false);
    let store = JsonlSessionStore::open(&cfg).unwrap();
    let sid = "long-session-disk-preserved";

    let mut version = 0u64;
    let payload = "payload_chunk_0123456789_".repeat(3_200); // ~80 KiB per message
    for idx in 0..18 {
        version = store
            .append(
                sid,
                version,
                SessionAppend {
                    messages: vec![Message::user_text(format!("msg-{idx}: {payload}"))],
                    ..SessionAppend::default()
                },
            )
            .unwrap();
    }
    let path = store.session_path(sid);
    let pre_compact_bytes = std::fs::metadata(&path).unwrap().len();
    assert!(
        pre_compact_bytes > 1_200_000,
        "fixture must exceed 1 MiB (got {pre_compact_bytes}B)"
    );

    // Stage a compaction checkpoint covering the first 16 messages (~1.28 MiB).
    let version_after_compact = store
        .append(
            sid,
            version,
            SessionAppend {
                messages: vec![Message::user_text("post-compaction-turn")],
                set_compaction: Some(Some(CompactionCheckpoint {
                    covered_until: 16,
                    pruned_until: 16,
                    summary: "compact summary of 16 messages".to_string(),
                    created_at_ms: 999,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                })),
                ..SessionAppend::default()
            },
        )
        .unwrap();

    // 1. Disk history MUST remain 100% intact (no premature snapshot vacuum below 48 MiB).
    let post_compact_bytes = std::fs::metadata(&path).unwrap().len();
    assert!(
        post_compact_bytes > pre_compact_bytes,
        "disk journal below 48 MiB must preserve full append history (before={pre_compact_bytes}B, after={post_compact_bytes}B)"
    );
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(
        !raw.contains(r#""kind":"snapshot""#),
        "must not prematurely rewrite journal to snapshot below 75% of max_session_file_bytes"
    );
    assert!(
        raw.contains("msg-0: payload_chunk_0123456789_"),
        "pre-compaction raw message 0 must stay intact on disk"
    );

    // 2. Active `load()` skips `[0..16]` payloads in memory (zero-byte tombstones) while keeping
    //    authoritative length and `[16..19]` verbatim.
    let reloaded = JsonlSessionStore::open(&cfg)
        .unwrap()
        .load(sid)
        .unwrap()
        .expect("reloaded session");
    assert_eq!(reloaded.version, version_after_compact);
    assert_eq!(reloaded.messages.len(), 19);
    assert_eq!(
        reloaded.compaction.as_ref().map(|c| c.covered_until),
        Some(16)
    );
    for (idx, msg) in reloaded.messages[..16].iter().enumerate() {
        assert!(
            msg.is_compacted_tombstone(),
            "in-memory load must replace compacted slot {idx} with zero-payload tombstone"
        );
        assert_eq!(elfin_ir::message_content_byte_size(msg), 0);
    }
    assert!(
        elfin_ir::message_content_byte_size(&reloaded.messages[16]) > 70_000,
        "surviving active message[16] must remain verbatim"
    );
    assert!(
        elfin_ir::message_content_byte_size(&reloaded.messages[18]) > 0,
        "newest post-compaction message[18] must remain verbatim"
    );

    // 3. Because full history is preserved on disk, forking BEFORE `covered_until` (limit=2)
    //    MUST still succeed and recover verbatim original messages [0..2].
    let forked = store
        .fork(sid, "fork-pre-compaction", Some(2))
        .expect("fork before covered_until must succeed when disk history is preserved");
    assert_eq!(forked.message_count, 2);
    let forked_rec = store
        .load("fork-pre-compaction")
        .unwrap()
        .expect("forked record");
    assert_eq!(forked_rec.messages.len(), 2);
    assert!(forked_rec.compaction.is_none());
    assert!(
        elfin_ir::message_content_byte_size(&forked_rec.messages[0]) > 70_000,
        "forked pre-compaction message[0] must retain full original payload from disk"
    );

    // 4. Clearing compaction on the original session restores full history on subsequent `load()`.
    let v_cleared = store
        .append(
            sid,
            version_after_compact,
            SessionAppend {
                set_compaction: Some(None),
                ..SessionAppend::default()
            },
        )
        .unwrap();
    let restored = JsonlSessionStore::open(&cfg)
        .unwrap()
        .load(sid)
        .unwrap()
        .expect("restored after clearing compaction");
    assert_eq!(restored.version, v_cleared);
    assert!(restored.compaction.is_none());
    assert!(
        elfin_ir::message_content_byte_size(&restored.messages[0]) > 70_000,
        "clearing compaction must load full original message[0] back from intact disk history"
    );
}
