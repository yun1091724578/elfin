use elfin_ir::{CompactionCheckpoint, Message};
use elfin_session::{
    encode_session_filename, JsonlSessionStore, SessionAppend, SessionPluginConfig,
    SessionStoreError,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

static P0_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = P0_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "elfin_session_p0_{tag}_{}_{id}",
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

#[cfg(unix)]
fn count_lock_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".lock"))
        })
        .count()
}

#[test]
fn p0_vacuum_triggers_at_75_percent_and_reclaims_superseded_compacted_history() {
    let dir = TempDir::new("vacuum_75");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned())
        .with_fsync(true)
        .with_max_session_file_bytes(4096);
    let store = JsonlSessionStore::open(&cfg).expect("open store");
    let sid = "long-running-sess";
    let path = store.session_path(sid);

    // Append 3 large messages (~2.6 KiB total) plus a compaction checkpoint covering them.
    let v1 = store
        .append(
            sid,
            0,
            SessionAppend {
                set_system_prompt: Some(Some("sys-prompt".to_string())),
                messages: vec![
                    Message::user_text("a".repeat(800)),
                    Message::user_text("b".repeat(800)),
                ],
                ..Default::default()
            },
        )
        .expect("v1");
    let msg3 = Message::user_text("surviving-msg-3");
    let v2 = store
        .append(
            sid,
            v1,
            SessionAppend {
                messages: vec![Message::user_text("c".repeat(800)), msg3.clone()],
                set_compaction: Some(Some(CompactionCheckpoint {
                    covered_until: 3,
                    pruned_until: 3,
                    summary: "compacted turns 0..3".to_string(),
                    created_at_ms: 100,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                })),
                ..Default::default()
            },
        )
        .expect("v2");
    assert_eq!(v2, 2);

    // Next append pushes projected size past 75% of 4096 (3072B), triggering automatic vacuum.
    let msg4 = Message::user_text("d".repeat(500));
    let v3 = store
        .append(
            sid,
            v2,
            SessionAppend {
                messages: vec![msg4.clone()],
                ..Default::default()
            },
        )
        .expect("v3 should auto-vacuum instead of growing unboundedly");
    assert_eq!(v3, 3);

    let raw = std::fs::read_to_string(&path).expect("read vacuumed journal");
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "vacuumed journal should have Header + Snapshot"
    );
    assert!(
        lines[1].contains("\"kind\":\"snapshot\""),
        "expected snapshot line, got: {}",
        lines[1]
    );
    assert!(
        lines[1].contains("\"dropped_prefix_messages\":3"),
        "expected dropped_prefix_messages=3, got: {}",
        lines[1]
    );
    assert!(
        raw.len() < 2000,
        "vacuum should shrink journal well below 4096B cap (got {}B)",
        raw.len()
    );

    // Subsequent O(delta) append continues monotonically after Snapshot.
    let msg5 = Message::user_text("post-vacuum-turn");
    let v4 = store
        .append(
            sid,
            v3,
            SessionAppend {
                messages: vec![msg5.clone()],
                ..Default::default()
            },
        )
        .expect("v4 after vacuum");
    assert_eq!(v4, 4);

    // Reopen fresh store instance and verify exact recovered state & indices.
    let reopened = JsonlSessionStore::open(&cfg).expect("reopen");
    let rec = reopened.load(sid).expect("load").expect("exists");
    assert_eq!(rec.version, 4);
    assert_eq!(rec.system_prompt.as_deref(), Some("sys-prompt"));
    assert_eq!(
        rec.messages.len(),
        6,
        "authoritative message index space preserved"
    );
    assert_eq!(
        rec.compaction.as_ref().map(|c| c.covered_until),
        Some(3),
        "compaction covered_until preserved"
    );
    assert_eq!(rec.messages[3], msg3);
    assert_eq!(rec.messages[4], msg4);
    assert_eq!(rec.messages[5], msg5);

    // Forking a vacuumed session preserves snapshot compactness, compaction checkpoint, and surviving messages.
    let forked = reopened
        .fork(sid, "long-running-fork", None)
        .expect("fork vacuumed session");
    assert_eq!(forked.version, 1);
    assert_eq!(forked.message_count, 6);
    let forked_rec = reopened
        .load("long-running-fork")
        .expect("load fork")
        .expect("exists");
    assert_eq!(forked_rec.messages.len(), 6);
    assert_eq!(forked_rec.messages[3], msg3);
    assert_eq!(forked_rec.messages[4], msg4);
    assert_eq!(forked_rec.messages[5], msg5);
    assert_eq!(
        forked_rec.compaction.as_ref().map(|c| c.covered_until),
        Some(3)
    );
}

#[test]
fn p0_manual_compact_succeeds_at_max_file_bytes_limit_and_preserves_activity() {
    let dir = TempDir::new("compact_at_limit");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned())
        .with_fsync(false)
        .with_max_session_file_bytes(4096);
    let store = JsonlSessionStore::open(&cfg).expect("open store");
    let sid = "near-cap-sess";
    let path = store.session_path(sid);

    // Fill session right near the 4096B ceiling (~3950B) with no compaction yet.
    let mut ver = 0;
    let mut msg_count = 0usize;
    for i in 0..7 {
        ver = store
            .append(
                sid,
                ver,
                SessionAppend {
                    messages: vec![Message::user_text(format!("turn-{i}-{}", "x".repeat(420)))],
                    ..Default::default()
                },
            )
            .expect("fill append");
        msg_count += 1;
    }
    let size_before = std::fs::metadata(&path).expect("stat").len() as usize;
    assert!(
        size_before > 3600 && size_before <= 4096,
        "expected journal right near 4096B cap, got {size_before}B"
    );

    // Pin an older activity timestamp to ensure checkpoint-only /compact vacuum preserves it.
    let pinned_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_123);
    {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for mtime");
        f.set_modified(pinned_mtime).expect("set mtime");
    }
    let mtime_before = std::fs::metadata(&path).unwrap().modified().unwrap();

    // Send a /compact write whose raw append line would push the file well over 4096B.
    let instance = store.load(sid).unwrap().unwrap().instance;
    let compact_ver = store
        .append(
            sid,
            ver,
            SessionAppend {
                instance,
                messages: Vec::new(),
                set_compaction: Some(Some(CompactionCheckpoint {
                    covered_until: msg_count - 1,
                    pruned_until: msg_count - 1,
                    summary: "S".repeat(600),
                    created_at_ms: 999,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                })),
                set_usage_checkpoint: Some(None),
                ..Default::default()
            },
        )
        .expect("/compact must vacuum and succeed even right at max_session_file_bytes");
    assert_eq!(compact_ver, ver + 1);

    let size_after = std::fs::metadata(&path).expect("stat after").len() as usize;
    assert!(
        size_after < 1800,
        "/compact vacuum must shrink file substantially (before={size_before}, after={size_after})"
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        mtime_before,
        "checkpoint-only /compact vacuum must preserve conversation activity timestamp"
    );

    // Session is fully alive again and accepts multiple rounds of new writes + further compactions.
    let recovered_msg = Message::user_text("recovered-after-compact");
    let next_ver = store
        .append(
            sid,
            compact_ver,
            SessionAppend {
                instance,
                messages: vec![recovered_msg.clone()],
                ..Default::default()
            },
        )
        .expect("append after /compact vacuum");
    let rec = store.load(sid).unwrap().unwrap();
    assert_eq!(rec.version, next_ver);
    assert_eq!(rec.messages.len(), msg_count + 1);
    assert_eq!(rec.messages.last(), Some(&recovered_msg));
}

#[test]
fn p0_vacuum_compacts_redundant_compaction_records_without_covered_until() {
    let dir = TempDir::new("redundant_cp");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned())
        .with_fsync(false)
        .with_max_session_file_bytes(4096);
    let store = JsonlSessionStore::open(&cfg).expect("open store");
    let sid = "redundant-cp-sess";
    let path = store.session_path(sid);

    let base_msg = Message::user_text("base-message");
    let mut ver = store
        .append(
            sid,
            0,
            SessionAppend {
                messages: vec![base_msg.clone()],
                ..Default::default()
            },
        )
        .expect("v1");

    // Repeatedly persist compaction checkpoints with covered_until=0 (micro-prune / summary churn)
    // totaling > 6 KiB of raw append lines across 25 updates -> must never brick at 4096B!
    for i in 1..=25u64 {
        ver = store
            .append(
                sid,
                ver,
                SessionAppend {
                    set_compaction: Some(Some(CompactionCheckpoint {
                        covered_until: 0,
                        pruned_until: 1,
                        summary: format!("iter-{i}-{}", "m".repeat(220)),
                        created_at_ms: i,
                        folded_min_bytes: Some(512),
                        preserved_skills_frozen: None,
                    })),
                    ..Default::default()
                },
            )
            .unwrap_or_else(|e| panic!("redundant compaction update #{i} failed: {e}"));
    }

    assert_eq!(ver, 26);
    let final_size = std::fs::metadata(&path).unwrap().len() as usize;
    assert!(final_size <= 4096);
    let rec = store.load(sid).unwrap().unwrap();
    assert_eq!(rec.version, 26);
    assert_eq!(rec.messages, vec![base_msg]);
    assert!(rec
        .compaction
        .as_ref()
        .is_some_and(|cp| cp.summary.starts_with("iter-25-")));
}

#[test]
fn p0_corrupt_snapshot_lines_fail_closed() {
    let dir = TempDir::new("corrupt_snap");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    // 1. Snapshot appearing at line 3 (after an Append) must fail closed.
    let sid1 = "snap-line3";
    let p1 = dir.path().join(encode_session_filename(sid1));
    std::fs::write(
        &p1,
        format!(
            "{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{sid1}\"}}\n\
             {{\"kind\":\"append\",\"v\":1,\"version\":1,\"messages\":[]}}\n\
             {{\"kind\":\"snapshot\",\"v\":1,\"version\":2,\"messages\":[]}}\n"
        ),
    )
    .unwrap();
    assert!(matches!(
        store.load(sid1),
        Err(SessionStoreError::Corrupt(_))
    ));

    // 2. Snapshot with version 0 must fail closed.
    let sid2 = "snap-ver0";
    let p2 = dir.path().join(encode_session_filename(sid2));
    std::fs::write(
        &p2,
        format!(
            "{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{sid2}\"}}\n\
             {{\"kind\":\"snapshot\",\"v\":1,\"version\":0,\"messages\":[]}}\n"
        ),
    )
    .unwrap();
    assert!(matches!(
        store.load(sid2),
        Err(SessionStoreError::Corrupt(_))
    ));

    // 3. Snapshot with huge dropped_prefix_messages (OOM bomb) must fail closed.
    let sid3 = "snap-oom";
    let p3 = dir.path().join(encode_session_filename(sid3));
    std::fs::write(
        &p3,
        format!(
            "{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{sid3}\"}}\n\
             {{\"kind\":\"snapshot\",\"v\":1,\"version\":5,\"dropped_prefix_messages\":999999999,\"messages\":[]}}\n"
        ),
    )
    .unwrap();
    assert!(matches!(
        store.load(sid3),
        Err(SessionStoreError::Corrupt(_))
    ));

    // 4. Snapshot with dropped_prefix_messages > 0 and compaction: None must fail closed.
    let sid4 = "snap-dropped-no-compaction";
    let p4 = dir.path().join(encode_session_filename(sid4));
    std::fs::write(
        &p4,
        format!(
            "{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{sid4}\"}}\n\
             {{\"kind\":\"snapshot\",\"v\":1,\"version\":2,\"dropped_prefix_messages\":3,\"messages\":[]}}\n"
        ),
    )
    .unwrap();
    assert!(matches!(
        store.load(sid4),
        Err(SessionStoreError::Corrupt(_))
    ));

    // 5. Snapshot with dropped_prefix_messages > compaction.covered_until must fail closed.
    let sid5 = "snap-dropped-under-covered";
    let p5 = dir.path().join(encode_session_filename(sid5));
    std::fs::write(
        &p5,
        format!(
            "{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{sid5}\"}}\n\
             {{\"kind\":\"snapshot\",\"v\":1,\"version\":2,\"dropped_prefix_messages\":3,\"messages\":[],\
               \"compaction\":{{\"covered_until\":2,\"summary\":\"too short\",\"created_at_ms\":1}}}}\n"
        ),
    )
    .unwrap();
    assert!(matches!(
        store.load(sid5),
        Err(SessionStoreError::Corrupt(_))
    ));
}

#[test]
fn p0_fork_rejects_truncating_vacuumed_session_before_compacted_boundary() {
    let dir = TempDir::new("fork_vacuum_boundary");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned())
        .with_fsync(false)
        .with_max_session_file_bytes(4096);
    let store = JsonlSessionStore::open(&cfg).expect("open store");
    let sid = "vacuumed-src";

    // Build a vacuumed session with 6 total messages, dropped_prefix_messages = 3,
    // covered_until = 3, and pruned_until = 5.
    let mut ver = store
        .append(
            sid,
            0,
            SessionAppend {
                messages: vec![
                    Message::user_text("a".repeat(900)),
                    Message::user_text("b".repeat(900)),
                ],
                ..Default::default()
            },
        )
        .unwrap();
    ver = store
        .append(
            sid,
            ver,
            SessionAppend {
                messages: vec![
                    Message::user_text("c".repeat(900)),
                    Message::user_text("msg-3"),
                    Message::user_text("msg-4"),
                    Message::user_text("msg-5"),
                ],
                set_compaction: Some(Some(CompactionCheckpoint {
                    covered_until: 3,
                    pruned_until: 5,
                    summary: "compacted turns 0..3".to_string(),
                    created_at_ms: 42,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                })),
                ..Default::default()
            },
        )
        .unwrap();
    // Push over 75% to trigger snapshot vacuum.
    let _ver = store
        .append(
            sid,
            ver,
            SessionAppend {
                messages: vec![Message::user_text("d".repeat(800))],
                ..Default::default()
            },
        )
        .unwrap();
    let raw = std::fs::read_to_string(store.session_path(sid)).unwrap();
    assert!(
        raw.contains("\"kind\":\"snapshot\"") && raw.contains("\"dropped_prefix_messages\":3"),
        "expected vacuumed snapshot journal, got: {raw}"
    );

    // 1. Forking before dropped_prefix_messages / covered_until (limit=2) must fail closed with BadRequest.
    let err_before_covered = store
        .fork(sid, "fork-bad-covered", Some(2))
        .expect_err("fork before covered_until must fail");
    assert!(
        matches!(err_before_covered, SessionStoreError::BadRequest(_)),
        "expected BadRequest, got {err_before_covered:?}"
    );
    assert!(
        !store.session_path("fork-bad-covered").exists(),
        "rejected fork must leave zero target file debris"
    );

    // 2. Forking before pruned_until (limit=4, between covered_until=3 and pruned_until=5)
    //    would drop compaction while dropped_prefix_messages=3 > 0; must fail with BadRequest.
    let err_before_pruned = store
        .fork(sid, "fork-bad-pruned", Some(4))
        .expect_err("fork before pruned_until must fail");
    assert!(
        matches!(err_before_pruned, SessionStoreError::BadRequest(_)),
        "expected BadRequest, got {err_before_pruned:?}"
    );
    assert!(!store.session_path("fork-bad-pruned").exists());

    // 3. Forking at limit=0 produces a clean empty session (no tombstones, no compaction).
    let empty_fork = store
        .fork(sid, "fork-empty", Some(0))
        .expect("fork at 0 must succeed cleanly");
    assert_eq!(empty_fork.message_count, 0);
    let empty_rec = store.load("fork-empty").unwrap().unwrap();
    assert!(empty_rec.messages.is_empty());
    assert!(empty_rec.compaction.is_none());

    // 4. Forking at limit=5 (>= max(dropped, covered_until, pruned_until)) succeeds and reloads cleanly!
    let valid_fork = store
        .fork(sid, "fork-at-boundary", Some(5))
        .expect("fork at boundary must succeed");
    assert_eq!(valid_fork.message_count, 5);
    let valid_rec = store.load("fork-at-boundary").unwrap().unwrap();
    assert_eq!(valid_rec.messages.len(), 5);
    assert_eq!(
        valid_rec
            .compaction
            .as_ref()
            .map(|c| (c.covered_until, c.pruned_until)),
        Some((3, 5))
    );
}

#[test]
fn p0_legacy_upgrade_near_max_file_bytes_succeeds_and_reloads_cleanly() {
    let dir = TempDir::new("legacy_headroom");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned())
        .with_fsync(false)
        .with_max_session_file_bytes(4096);
    let store = JsonlSessionStore::open(&cfg).expect("open store");
    let sid = "legacy-near-cap";
    let path = store.session_path(sid);

    // Write a legacy (no `instance`) journal right at 4092B (within 4 bytes of max_file_bytes).
    let header = format!("{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{sid}\"}}\n");
    let prefix = "{\"kind\":\"append\",\"v\":1,\"version\":1,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"";
    let suffix = "\"}],\"timestamp\":0}]}\n";
    let pad_len = 4092usize
        .saturating_sub(header.len())
        .saturating_sub(prefix.len())
        .saturating_sub(suffix.len());
    let raw = format!("{header}{prefix}{}{suffix}", "z".repeat(pad_len));
    assert_eq!(raw.len(), 4092);
    std::fs::write(&path, &raw).expect("write legacy journal");

    // Read-only load() must upgrade header with `instance` using headroom instead of bricking!
    let rec = store
        .load(sid)
        .expect("legacy load near cap must succeed")
        .expect("exists");
    assert!(rec.instance.is_some());
    assert_eq!(rec.version, 1);
    assert_eq!(rec.messages.len(), 1);
    let upgraded_len = std::fs::metadata(&path).unwrap().len() as usize;
    assert!(
        upgraded_len > 4096,
        "upgraded file ({upgraded_len}B) crossed 4096B due to instance field"
    );

    // Reopening a fresh store instance must still load the upgraded journal cleanly!
    let fresh = JsonlSessionStore::open(&cfg).expect("reopen");
    let rec2 = fresh
        .load(sid)
        .expect("reload after legacy upgrade must succeed")
        .expect("exists");
    assert_eq!(rec2.instance, rec.instance);
    assert_eq!(rec2.messages.len(), 1);

    // And /compact brings the session back well under max_session_file_bytes.
    let v2 = fresh
        .append(
            sid,
            1,
            SessionAppend {
                instance: rec2.instance,
                set_compaction: Some(Some(CompactionCheckpoint {
                    covered_until: 1,
                    pruned_until: 1,
                    summary: "compacted legacy session".to_string(),
                    created_at_ms: 1,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                })),
                ..Default::default()
            },
        )
        .expect("/compact on upgraded legacy session must vacuum cleanly");
    assert_eq!(v2, 2);
    assert!(std::fs::metadata(&path).unwrap().len() < 1024);

    // A wildly oversized legacy file (> max_file_bytes + 4 KiB headroom) still fails closed.
    let huge_sid = "legacy-way-too-big";
    let huge_path = store.session_path(huge_sid);
    let huge_header = format!("{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{huge_sid}\"}}\n");
    let huge_raw = format!("{huge_header}{prefix}{}{suffix}", "q".repeat(12_000));
    std::fs::write(&huge_path, &huge_raw).unwrap();
    assert!(matches!(
        store.load(huge_sid),
        Err(SessionStoreError::Corrupt(_))
    ));
}

#[test]
fn p0_fork_holds_deterministic_locks_copies_artifacts_atomically_and_protects_existing_target() {
    let dir = TempDir::new("fork_locks");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(true);
    let store = Arc::new(JsonlSessionStore::open(&cfg).expect("open store"));

    // 1. Self-fork rejected cleanly.
    store
        .append(
            "sess-a",
            0,
            SessionAppend {
                messages: vec![Message::user_text("alpha")],
                ..Default::default()
            },
        )
        .unwrap();
    let beta_msg = Message::user_text("beta");
    store
        .append(
            "sess-b",
            0,
            SessionAppend {
                messages: vec![beta_msg.clone()],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(matches!(
        store.fork("sess-a", "sess-a", None),
        Err(SessionStoreError::BadRequest(_))
    ));

    // Seed artifacts on sess-a plus a stray .tmp file that must NOT be copied.
    let art1 = store
        .put_artifact("sess-a", "shell", "artifact payload one")
        .expect("put art1");
    let art2 = store
        .put_artifact("sess-a", "read_file", "artifact payload two")
        .expect("put art2");
    let src_art_dir = dir.path().join("artifacts").join(
        encode_session_filename("sess-a")
            .strip_suffix(".jsonl")
            .unwrap(),
    );
    std::fs::write(
        src_art_dir.join("art_0123456789abcdef.tmp.999.1"),
        b"partial",
    )
    .unwrap();

    // 2. Forking onto existing target returns Busy and NEVER deletes/alters target.
    let target_art = store
        .put_artifact("sess-b", "shell", "existing target artifact")
        .expect("put target art");
    assert!(matches!(
        store.fork("sess-a", "sess-b", None),
        Err(SessionStoreError::Busy(_))
    ));
    let b_rec = store.load("sess-b").unwrap().expect("sess-b still intact");
    assert_eq!(b_rec.messages, vec![beta_msg]);
    assert_eq!(
        store
            .read_artifact("sess-b", &target_art.artifact_id, 0, None)
            .unwrap()
            .content,
        "existing target artifact"
    );

    // 3. Clean fork copies valid artifacts atomically and skips stray .tmp debris.
    let forked = store.fork("sess-a", "sess-forked", None).expect("fork ok");
    assert_eq!(forked.version, 1);
    assert_eq!(forked.message_count, 1);
    assert_eq!(
        store
            .read_artifact("sess-forked", &art1.artifact_id, 0, None)
            .unwrap()
            .content,
        "artifact payload one"
    );
    assert_eq!(
        store
            .read_artifact("sess-forked", &art2.artifact_id, 0, None)
            .unwrap()
            .content,
        "artifact payload two"
    );
    let dst_art_dir = dir.path().join("artifacts").join(
        encode_session_filename("sess-forked")
            .strip_suffix(".jsonl")
            .unwrap(),
    );
    let dst_names: Vec<String> = std::fs::read_dir(&dst_art_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert_eq!(
        dst_names.len(),
        2,
        "only valid .txt artifacts copied: {dst_names:?}"
    );
    assert!(dst_names.iter().all(|n| !n.contains(".tmp.")));

    // 4. Bidirectional concurrent forks (sess-a <-> sess-b) never deadlock and never corrupt.
    let mut handles = Vec::new();
    for tid in 0..4 {
        let s = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            for iter in 0..10 {
                let (src, dst) = if (tid + iter) % 2 == 0 {
                    ("sess-a", "sess-b")
                } else {
                    ("sess-b", "sess-a")
                };
                let res = s.fork(src, dst, None);
                assert!(
                    matches!(res, Err(SessionStoreError::Busy(_))),
                    "existing target must always return Busy, got {res:?}"
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("no deadlock or panic");
    }
    assert!(store.load("sess-a").unwrap().is_some());
    assert!(store.load("sess-b").unwrap().is_some());
}

#[test]
fn p0_artifact_quota_evicts_oldest_and_sweeps_stray_tmp_files() {
    let dir = TempDir::new("artifact_quota");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned())
        .with_fsync(true)
        .with_max_session_artifacts(3)
        .with_max_session_artifact_bytes(1024);
    let store = JsonlSessionStore::open(&cfg).expect("open store");
    let sid = "quota-sess";

    // Reject single artifact exceeding max_session_artifact_bytes.
    let too_big = store.put_artifact(sid, "shell", &"X".repeat(1200));
    assert!(
        matches!(too_big, Err(SessionStoreError::BadRequest(_))),
        "oversized artifact must fail with BadRequest, got {too_big:?}"
    );

    let art_dir = dir
        .path()
        .join("artifacts")
        .join(encode_session_filename(sid).strip_suffix(".jsonl").unwrap());

    // Put 5 artifacts with explicit strictly increasing mtimes so oldest eviction is deterministic.
    let mut ids = Vec::new();
    for i in 0..5u64 {
        let res = store
            .put_artifact(sid, "shell", &format!("payload-{i}-{}", "p".repeat(180)))
            .expect("put artifact");
        let p = art_dir.join(format!("{}.txt", res.artifact_id));
        let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000 + i * 10))
            .unwrap();
        ids.push(res.artifact_id);
        if i == 1 {
            // Plant a stray temp file; subsequent put under lock must sweep it.
            std::fs::write(art_dir.join("art_deadbeefdeadbeef.tmp.123.1"), b"junk").unwrap();
        }
    }

    // Oldest 2 evicted, newest 3 retained, stray .tmp swept.
    assert!(!store.read_artifact(sid, &ids[0], 0, None).unwrap().found);
    assert!(!store.read_artifact(sid, &ids[1], 0, None).unwrap().found);
    assert!(store.read_artifact(sid, &ids[2], 0, None).unwrap().found);
    assert!(store.read_artifact(sid, &ids[3], 0, None).unwrap().found);
    assert!(store.read_artifact(sid, &ids[4], 0, None).unwrap().found);

    let remaining: Vec<String> = std::fs::read_dir(&art_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert_eq!(
        remaining.len(),
        3,
        "expected 3 retained artifacts: {remaining:?}"
    );
    assert!(remaining.iter().all(|n| !n.contains(".tmp.")));
}

#[test]
fn p0_lock_sidecars_pruned_cleanly_and_safe_under_concurrency() {
    let dir = TempDir::new("lock_hygiene");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let store = Arc::new(JsonlSessionStore::open(&cfg).expect("open store"));

    // Probing missing sessions leaves zero stray .lock files on Unix (Windows keeps 0-byte
    // sidecars intentionally to avoid ERROR_DELETE_PENDING / ERROR_ACCESS_DENIED races).
    assert!(store.load("does-not-exist-1").unwrap().is_none());
    assert!(!store.contains("does-not-exist-2").unwrap());
    #[cfg(unix)]
    assert_eq!(count_lock_files(dir.path()), 0);

    // Append -> reset removes .lock sidecar cleanly on Unix.
    store
        .append(
            "ephemeral-1",
            0,
            SessionAppend {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(store.reset("ephemeral-1").unwrap());
    #[cfg(unix)]
    assert_eq!(count_lock_files(dir.path()), 0);

    // Evict idle removes victim's .lock sidecar cleanly on Unix.
    store
        .append(
            "evict-me",
            0,
            SessionAppend {
                messages: vec![Message::user_text("bye")],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(store.evict_idle(&HashSet::new()).unwrap());
    #[cfg(unix)]
    assert_eq!(count_lock_files(dir.path()), 0);

    // Multi-threaded append/reset/load/contains stress on shared session IDs must never hit
    // spurious I/O errors or corrupt state.
    let mut handles = Vec::new();
    for tid in 0..4 {
        let s = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            for i in 0..25 {
                let sid = if (tid + i) % 2 == 0 { "hot-a" } else { "hot-b" };
                match i % 4 {
                    0 => {
                        let ver = s.load(sid).expect("load").map_or(0, |r| r.version);
                        match s.append(
                            sid,
                            ver,
                            SessionAppend {
                                messages: vec![Message::user_text(format!("t{tid}-{i}"))],
                                ..Default::default()
                            },
                        ) {
                            Ok(_) | Err(SessionStoreError::Busy(_)) => {}
                            Err(e) => panic!("unexpected append error under lock pruning: {e:?}"),
                        }
                    }
                    1 => {
                        let _ = s.contains(sid).expect("contains");
                    }
                    2 => {
                        let _ = s.load(sid).expect("load");
                    }
                    _ => {
                        let _ = s.reset(sid).expect("reset");
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("stress thread clean");
    }
    let _ = store.reset("hot-a").unwrap();
    let _ = store.reset("hot-b").unwrap();
    #[cfg(unix)]
    assert_eq!(count_lock_files(dir.path()), 0);
}

#[cfg(unix)]
#[test]
fn p0_unix_private_0600_permissions_on_sessions_vacuum_upgrade_and_artifacts() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("unix_0600");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned())
        .with_fsync(false)
        .with_max_session_file_bytes(4096);
    let store = JsonlSessionStore::open(&cfg).expect("open store");

    let assert_0600 = |p: &Path, label: &str| {
        let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "{label} ({}) must have 0o600 permissions, got {:04o}",
            p.display(),
            mode
        );
    };

    // 1. Newly created session journal
    let v1 = store
        .append(
            "priv-sess",
            0,
            SessionAppend {
                messages: vec![
                    Message::user_text("a".repeat(1600)),
                    Message::user_text("b".repeat(1600)),
                ],
                ..Default::default()
            },
        )
        .unwrap();
    let sess_path = store.session_path("priv-sess");
    assert_0600(&sess_path, "new session journal");

    // 2. Vacuumed session journal
    store
        .append(
            "priv-sess",
            v1,
            SessionAppend {
                set_compaction: Some(Some(CompactionCheckpoint {
                    covered_until: 1,
                    pruned_until: 1,
                    summary: "summary".to_string(),
                    created_at_ms: 1,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                })),
                messages: vec![Message::user_text("c".repeat(500))],
                ..Default::default()
            },
        )
        .unwrap();
    assert_0600(&sess_path, "vacuumed session journal");

    // 3. Artifact put + fork copy
    let art = store
        .put_artifact("priv-sess", "shell", "secret tool output")
        .unwrap();
    let src_art_path = dir
        .path()
        .join("artifacts")
        .join(
            encode_session_filename("priv-sess")
                .strip_suffix(".jsonl")
                .unwrap(),
        )
        .join(format!("{}.txt", art.artifact_id));
    assert_0600(&src_art_path, "put_artifact file");

    store.fork("priv-sess", "priv-fork", None).unwrap();
    assert_0600(&store.session_path("priv-fork"), "forked session journal");
    let dst_art_path = dir
        .path()
        .join("artifacts")
        .join(
            encode_session_filename("priv-fork")
                .strip_suffix(".jsonl")
                .unwrap(),
        )
        .join(format!("{}.txt", art.artifact_id));
    assert_0600(&dst_art_path, "forked artifact file");

    // 4. Upgraded legacy session journal (even if original legacy file was 0o644)
    let leg_path = store.session_path("legacy-0644");
    std::fs::write(
        &leg_path,
        "{\"kind\":\"header\",\"v\":1,\"session_id\":\"legacy-0644\"}\n\
         {\"kind\":\"append\",\"v\":1,\"version\":1,\"messages\":[]}\n",
    )
    .unwrap();
    std::fs::set_permissions(&leg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    store.load("legacy-0644").unwrap().unwrap();
    assert_0600(&leg_path, "upgraded legacy session journal");
}
