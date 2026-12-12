use elfin_ir::Message;
use elfin_session::{
    encode_session_filename, JsonlSessionStore, SessionAppend, SessionPluginConfig,
    SessionStoreError,
};
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static FUZZ_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = FUZZ_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "corin_session_fuzz_{tag}_{}_{id}",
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

struct Rng(u64);

impl Rng {
    fn from_env() -> (Self, u64) {
        let seed = std::env::var("CORIN_PROP_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x517C_C1B7_2722_0A95);
        (Self(seed), seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

#[test]
fn prop_jsonl_state_machine_matches_oracle_including_torn_tail_repair() {
    let dir = TempDir::new("oracle");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let store = JsonlSessionStore::open(&cfg).expect("open store");
    let (mut rng, seed) = Rng::from_env();

    let session_ids = ["s-alpha", "s-beta", "s-gamma", "s-delta"];
    let mut oracle: HashMap<&str, (u64, Vec<Message>)> = HashMap::new();

    for step in 0..150 {
        let sid = session_ids[rng.gen_range(session_ids.len())];
        match rng.gen_range(5) {
            0 | 1 => {
                // AppendValid
                let cur_ver = oracle.get(sid).map_or(0, |(v, _)| *v);
                let msg = Message::user_text(format!("step-{step}-{}", rng.next_u64()));
                let new_ver = store
                    .append(
                        sid,
                        cur_ver,
                        SessionAppend {
                            instance: None,
                            messages: vec![msg.clone()],
                            ..SessionAppend::default()
                        },
                    )
                    .unwrap_or_else(|e| panic!("seed={seed} step={step}: append failed: {e}"));
                assert_eq!(new_ver, cur_ver + 1, "seed={seed} step={step}");
                let entry = oracle.entry(sid).or_insert((0, Vec::new()));
                entry.0 = new_ver;
                entry.1.push(msg);
            }
            2 => {
                // AppendStaleOrFuture -> must return Busy and preserve state
                let cur_ver = oracle.get(sid).map_or(0, |(v, _)| *v);
                let bad_ver = if cur_ver > 0 && (rng.next_u64() & 1) == 0 {
                    cur_ver - 1
                } else {
                    cur_ver + 1 + (rng.gen_range(5) as u64)
                };
                let err = store
                    .append(
                        sid,
                        bad_ver,
                        SessionAppend {
                            instance: None,
                            messages: vec![Message::user_text("should-fail")],
                            ..SessionAppend::default()
                        },
                    )
                    .expect_err("wrong expected_version must fail");
                assert!(
                    matches!(err, SessionStoreError::Busy(_)),
                    "seed={seed} step={step}: expected Busy, got {err:?}"
                );
            }
            3 => {
                // Load -> exact oracle match
                let loaded = store
                    .load(sid)
                    .unwrap_or_else(|e| panic!("seed={seed} step={step}: load failed: {e}"));
                match (oracle.get(sid), loaded) {
                    (None, None) => {}
                    (Some((ver, msgs)), Some(rec)) => {
                        assert_eq!(rec.version, *ver, "seed={seed} step={step}");
                        assert_eq!(rec.messages, *msgs, "seed={seed} step={step}");
                    }
                    (exp, got) => panic!("seed={seed} step={step}: oracle={exp:?} got={got:?}"),
                }
            }
            _ => {
                // Reset or InjectTornTailAndRepair
                if let Some((ver, msgs)) = oracle.get(sid) {
                    if (rng.next_u64() & 1) == 0 {
                        let path = dir.path().join(encode_session_filename(sid));
                        let torn = b"{\"kind\":\"append\",\"v\":1,\"torn";
                        {
                            let mut f = std::fs::OpenOptions::new()
                                .append(true)
                                .open(&path)
                                .expect("open for torn append");
                            f.write_all(torn).expect("write torn");
                        }
                        let corrupt = store.load(sid).expect_err("torn tail must fail closed");
                        assert!(matches!(corrupt, SessionStoreError::Corrupt(_)));

                        let rep = store.repair(sid).expect("repair torn tail");
                        assert!(rep.existed, "seed={seed} step={step}");
                        assert!(rep.repaired, "seed={seed} step={step}");
                        assert_eq!(rep.recovered_version, *ver, "seed={seed} step={step}");
                        assert_eq!(
                            rep.truncated_bytes,
                            torn.len() as u64,
                            "seed={seed} step={step}"
                        );

                        let rec = store.load(sid).expect("load after repair").expect("exists");
                        assert_eq!(rec.version, *ver, "seed={seed} step={step}");
                        assert_eq!(rec.messages, *msgs, "seed={seed} step={step}");
                    } else {
                        assert!(store.reset(sid).expect("reset"));
                        oracle.remove(sid);
                    }
                } else {
                    assert!(!store.reset(sid).expect("reset missing"));
                }
            }
        }
    }
}

#[test]
fn prop_concurrent_multi_store_cas_linearizability() {
    let dir = TempDir::new("cas_threads");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let sid = "shared-cas-session";

    const THREADS: usize = 6;
    const ATTEMPTS_PER_THREAD: usize = 15;

    let mut handles = Vec::new();
    for tid in 0..THREADS {
        let cfg_clone = cfg.clone();
        handles.push(std::thread::spawn(move || {
            let store = JsonlSessionStore::open(&cfg_clone).expect("thread store");
            let mut committed: Vec<(u64, String)> = Vec::new();
            for i in 0..ATTEMPTS_PER_THREAD {
                let expected_ver = store.load(sid).expect("load").map_or(0, |r| r.version);
                let tag = format!("t{tid}-k{i}");
                match store.append(
                    sid,
                    expected_ver,
                    SessionAppend {
                        instance: None,
                        messages: vec![Message::user_text(&tag)],
                        ..SessionAppend::default()
                    },
                ) {
                    Ok(v) => committed.push((v, tag)),
                    Err(SessionStoreError::Busy(_)) => {}
                    Err(other) => panic!("unexpected non-Busy error in CAS race: {other:?}"),
                }
            }
            Ok::<_, SessionStoreError>(committed)
        }));
    }

    let mut all_committed = Vec::new();
    for h in handles {
        all_committed.extend(h.join().expect("thread join").expect("thread ok"));
    }

    let verify_store = JsonlSessionStore::open(&cfg).expect("verify store");
    let final_rec = verify_store.load(sid).expect("final load");
    let total = all_committed.len();
    let expected_versions: BTreeSet<u64> = (1..=total as u64).collect();
    let got_versions: BTreeSet<u64> = all_committed.iter().map(|(v, _)| *v).collect();
    assert_eq!(got_versions.len(), total, "duplicate version committed!");
    assert_eq!(got_versions, expected_versions, "version gap detected!");

    if total > 0 {
        let rec = final_rec.expect("session exists");
        assert_eq!(rec.version, total as u64);
        assert_eq!(rec.messages.len(), total);
        let expected_tags: BTreeSet<String> =
            all_committed.into_iter().map(|(_, tag)| tag).collect();
        let stored_tags: BTreeSet<String> = rec
            .messages
            .iter()
            .map(|m| match m {
                Message::User { content, .. } => format!("{content:?}"),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(stored_tags.len(), total);
        for tag in expected_tags {
            assert!(
                stored_tags.iter().any(|s| s.contains(&tag)),
                "lost committed tag {tag}"
            );
        }
    }
}

#[test]
fn fuzz_corrupted_jsonl_blobs_fail_closed() {
    let dir = TempDir::new("corrupt_blobs");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy().into_owned()).with_fsync(false);
    let store = JsonlSessionStore::open(&cfg).expect("open store");
    let (mut rng, seed) = Rng::from_env();

    let sid = "corrupt-target";
    let path = dir.path().join(encode_session_filename(sid));

    for iter in 0..200 {
        let blob: Vec<u8> = match rng.gen_range(6) {
            0 => Vec::new(),
            1 => vec![0xFF, 0xFE, 0x00, 0x80],
            2 => b"{\"kind\":\"header\",\"v\":1,\"session_id\":\"wrong\"}\n".to_vec(),
            3 => format!(
                "{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{sid}\"}}\n\n{{\"kind\":\"append\",\"v\":1,\"version\":1,\"messages\":[]}}\n"
            )
            .into_bytes(),
            4 => format!(
                "{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{sid}\"}}\n{{\"kind\":\"append\",\"v\":1,\"version\":2,\"messages\":[]}}\n"
            )
            .into_bytes(),
            _ => (0..(1 + rng.gen_range(128)))
                .map(|_| rng.next_u64() as u8)
                .collect(),
        };
        std::fs::write(&path, &blob).expect("write corrupt blob");
        let err = store
            .load(sid)
            .expect_err("corrupt JSONL blob must fail closed");
        assert!(
            matches!(err, SessionStoreError::Corrupt(_)),
            "seed={seed} iter={iter}: expected Corrupt, got {err:?}"
        );
        let _ = Arc::strong_count(&Arc::new(()));
    }
}
