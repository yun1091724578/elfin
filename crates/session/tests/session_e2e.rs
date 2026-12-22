use corin::core::{App, ErrorPayload, Plugin};
use elfin_engine::{
    EngineErrorKind, EnginePlugin, Message, RunRequest, RunStatus, SessionAppend,
    SESSION_SERVICE_KEY,
};
use elfin_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use elfin_session::{
    SessionPlugin, SessionPluginConfig, SessionService, SessionStoreError, ERROR_CODE_CORRUPT,
};
use elfin_tools::ToolsPlugin;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "corin_session_e2e_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sse_tape_entry(frames: &[String]) -> TapeEntry {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers,
        chunks: frames.iter().map(|s| s.as_bytes().to_vec()).collect(),
        send_error: None,
        stream_error: None,
    }
}

fn openai_text_tape(text: &str) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-1",
            "choices": [{
                "index": 0,
                "delta": { "content": text },
                "finish_reason": "stop"
            }]
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn openai_tool_calls_tape(calls: &[(&str, &str, String)]) -> TapeEntry {
    let tc_json: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(idx, (id, name, args))| {
            json!({
                "index": idx,
                "id": id,
                "type": "function",
                "function": { "name": name, "arguments": args }
            })
        })
        .collect();
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-tools",
            "choices": [{
                "index": 0,
                "delta": { "tool_calls": tc_json },
                "finish_reason": "tool_calls"
            }]
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn provider_cfg() -> Value {
    json!({
        "providers": {
            "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
        },
        "models": { "m": { "id": "gpt-4o", "provider": "oai" } },
        "default_model": "m"
    })
}

#[tokio::test]
async fn t1_jsonl_incremental_append_cas_conflict_tri_state_prompt_and_listing() {
    let dir = TempDir::new("jsonl_cas");
    let cfg = SessionPluginConfig::new(dir.path_str());
    let svc1 = SessionService::open(&cfg).unwrap();
    let svc2 = SessionService::open(&cfg).unwrap();

    // v0 -> v1: set system prompt + 1 message
    let v1 = svc1
        .append(
            "sess/Alpha",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: Some(Some("initial sys".to_string())),
                messages: vec![Message::user_text("msg 1")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    assert_eq!(v1, 1);

    // v1 -> v2: omit set_system_prompt (`None`) -> keeps "initial sys"; persist CompactionCheckpoint!
    let cp = elfin_engine::CompactionCheckpoint {
        covered_until: 1,
        pruned_until: 0,
        summary: "earlier summary".to_string(),
        created_at_ms: 42,
        folded_min_bytes: None,
        preserved_skills_frozen: None,
    };
    let v2 = svc1
        .append(
            "sess/Alpha",
            1,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("msg 2")],
                set_compaction: Some(Some(cp.clone())),
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    assert_eq!(v2, 2);
    let rec2 = svc1.load("sess/Alpha").unwrap().unwrap();
    assert_eq!(rec2.version, 2);
    assert_eq!(rec2.system_prompt.as_deref(), Some("initial sys"));
    assert_eq!(rec2.compaction, Some(cp));
    assert_eq!(rec2.messages.len(), 2);

    // v2 -> v3: explicitly clear system prompt (`Some(None)`) & compaction (`Some(None)`)
    let v3 = svc1
        .append(
            "sess/Alpha",
            2,
            SessionAppend {
                instance: None,
                set_system_prompt: Some(None),
                messages: vec![Message::user_text("msg 3")],
                set_compaction: Some(None),
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    assert_eq!(v3, 3);
    let rec3 = svc2.load("sess/Alpha").unwrap().unwrap();
    assert_eq!(rec3.version, 3);
    assert_eq!(rec3.system_prompt, None);
    assert_eq!(rec3.compaction, None);
    assert_eq!(rec3.messages.len(), 3);

    // Verify JSONL file has exactly 1 header + 3 append lines (true O(delta) append-only!).
    let raw = std::fs::read_to_string(svc1.session_path("sess/Alpha")).unwrap();
    assert_eq!(raw.lines().count(), 4, "expected header + 3 delta lines");

    // Cross-instance optimistic CAS conflict detection (`svc2` passing stale version 2).
    let err = svc2
        .append(
            "sess/Alpha",
            2,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("stale write")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, SessionStoreError::Busy(_)), "{err:?}");

    // Case-distinct and traversal-shaped session IDs stay isolated inside data_dir.
    svc1.append(
        "sess/alpha",
        0,
        SessionAppend {
            instance: None,
            set_system_prompt: None,
            messages: vec![Message::user_text("lowercase")],
            set_compaction: None,
            set_usage_checkpoint: None,
            set_recovery: None,
        },
    )
    .unwrap();
    svc1.append(
        "../../CON",
        0,
        SessionAppend {
            instance: None,
            set_system_prompt: None,
            messages: vec![Message::user_text("safe")],
            set_compaction: None,
            set_usage_checkpoint: None,
            set_recovery: None,
        },
    )
    .unwrap();
    assert_eq!(
        svc1.list_sessions().unwrap(),
        vec!["../../CON", "sess/Alpha", "sess/alpha"]
    );
    assert_eq!(svc1.session_count().unwrap(), 3);
    assert!(svc1.contains("sess/Alpha").unwrap());
    assert!(svc1.reset("sess/Alpha").unwrap());
    assert!(!svc1.contains("sess/Alpha").unwrap());
    assert!(!svc1.reset("sess/Alpha").unwrap());
}

#[tokio::test]
async fn t2_fail_closed_config_corrupt_jsonl_and_opt_in_tail_salvage() {
    let dir = TempDir::new("corrupt");
    let plugin = SessionPlugin::new();

    // Missing required data_dir or non-existent dir with create_dir_if_missing=false fails closed.
    assert!(plugin.validate(json!({})).is_err());
    assert!(plugin.validate(json!({ "data_dir": "" })).is_err());
    assert!(plugin
        .validate(json!({
            "data_dir": dir.path().join("missing_sub").to_string_lossy(),
            "create_dir_if_missing": false
        }))
        .is_err());

    // Create a regular file and try to use it as data_dir -> fail closed.
    let file_not_dir = dir.path().join("not_a_dir.txt");
    std::fs::write(&file_not_dir, "nope").unwrap();
    assert!(plugin
        .validate(json!({ "data_dir": file_not_dir.to_string_lossy() }))
        .is_err());

    let store_dir = dir.path().join("store");
    let cfg_strict = SessionPluginConfig::new(store_dir.to_string_lossy());
    let strict_svc = SessionService::open(&cfg_strict).unwrap();
    strict_svc
        .append(
            "s-corrupt",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: Some(Some("sys".to_string())),
                messages: vec![Message::user_text("valid turn 1")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();

    // Simulate power loss appending a half-written JSON fragment without newline.
    let file_path = strict_svc.session_path("s-corrupt");
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file_path)
            .unwrap();
        f.write_all(br#"{"v":1,"kind":"append","version":2,"messages":[{"role":"us"#)
            .unwrap();
    }

    // Default strict mode MUST fail closed with Corrupt (both direct API and Corin wire!).
    let direct_err = strict_svc.load("s-corrupt").unwrap_err();
    assert!(
        matches!(direct_err, SessionStoreError::Corrupt(_)),
        "{direct_err:?}"
    );

    let app = App::new();
    app.plugin(
        Arc::new(SessionPlugin::new()),
        json!({ "data_dir": store_dir.to_string_lossy() }),
    )
    .await
    .unwrap();
    let wire_err = app
        .root
        .call_iface(
            SESSION_SERVICE_KEY,
            1,
            "load",
            json!({ "session_id": "s-corrupt" }),
        )
        .await
        .unwrap_err();
    assert_eq!(
        wire_err
            .downcast_ref::<ErrorPayload>()
            .expect("expected structured ErrorPayload")
            .code,
        ERROR_CODE_CORRUPT
    );
    app.close().await;

    // Explicit opt-in `salvage_truncated_tail: true` salvages v1 and truncates corrupt tail on v2!
    let cfg_salvage =
        SessionPluginConfig::new(store_dir.to_string_lossy()).with_salvage_truncated_tail(true);
    let salvage_svc = SessionService::open(&cfg_salvage).unwrap();
    let rec = salvage_svc.load("s-corrupt").unwrap().unwrap();
    assert_eq!(rec.version, 1);
    assert_eq!(rec.messages.len(), 1);

    let v2 = salvage_svc
        .append(
            "s-corrupt",
            1,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("recovered turn 2")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    assert_eq!(v2, 2);

    // After self-healing write, even strict mode reads v2 cleanly!
    let strict_after = strict_svc.load("s-corrupt").unwrap().unwrap();
    assert_eq!(strict_after.version, 2);
    assert_eq!(strict_after.messages.len(), 2);
}

#[tokio::test]
async fn t3_four_plugin_corin_app_cross_restart_persistence_resume_and_fail_closed_require() {
    let session_dir = TempDir::new("four_plugin_sessions");
    let workspace_dir = TempDir::new("four_plugin_ws");
    std::fs::write(workspace_dir.path().join("hello.txt"), "state: v1\n").unwrap();

    // 1. `require_session_service: true` fails closed when `session@1` is NOT mounted.
    {
        let app_no_sess = App::new();
        app_no_sess
            .plugin(
                Arc::new(ProviderPlugin::with_transport(Arc::new(
                    TapeReplayTransport::new(vec![]),
                ))),
                provider_cfg(),
            )
            .await
            .unwrap();
        let mount_res = app_no_sess
            .plugin(
                Arc::new(EnginePlugin::new()),
                json!({ "require_session_service": true }),
            )
            .await;
        assert!(
            mount_res.is_err(),
            "require_session_service: true must fail closed without session@1"
        );
        app_no_sess.close().await;
    }

    // 2. Full 4-plugin App #1: provider@1 + tools@1 + session@1 + engine@1.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[
                (
                    "c_r",
                    "read_file",
                    json!({ "path": "hello.txt" }).to_string(),
                ),
                (
                    "c_e",
                    "edit_file",
                    json!({
                        "path": "hello.txt",
                        "old_text": "state: v1",
                        "new_text": "state: v2"
                    })
                    .to_string(),
                ),
            ]),
            openai_text_tape("updated hello.txt to v2"),
        ]));

        let app1 = App::new();
        let prov_fiber = app1
            .plugin(
                Arc::new(ProviderPlugin::with_transport(replay)),
                provider_cfg(),
            )
            .await
            .unwrap();
        app1.plugin(
            Arc::new(ToolsPlugin::new()),
            json!({ "workspace_root": workspace_dir.path_str() }),
        )
        .await
        .unwrap();
        app1.plugin(
            Arc::new(SessionPlugin::new()),
            json!({ "data_dir": session_dir.path_str() }),
        )
        .await
        .unwrap();
        let engine_plugin = Arc::new(EnginePlugin::new());
        let engine_fiber = app1
            .plugin(
                Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
                json!({
                    "default_system_prompt": "persisted sys",
                    "require_session_service": true,
                    "approval_mode": "allow_all"
                }),
            )
            .await
            .unwrap();

        assert!(engine_fiber.declares_optional_inject(SESSION_SERVICE_KEY));

        let engine = engine_plugin.service().unwrap();
        let r1 = engine
            .run(
                RunRequest::user_text("persist-1", "upgrade hello.txt"),
                None,
            )
            .await
            .unwrap();
        assert_eq!(r1.status, RunStatus::Completed);
        assert_eq!(r1.turns, 2);
        assert_eq!(
            std::fs::read_to_string(workspace_dir.path().join("hello.txt")).unwrap(),
            "state: v2\n"
        );

        // Restarting provider@1 cascades engine restart, yet session@1 retains full history!
        prov_fiber.restart().await.unwrap();
        engine_fiber.settle().await;
        let engine_after_restart = engine_plugin.service().unwrap();
        let snap = engine_after_restart.get_session("persist-1").await.unwrap();
        assert_eq!(snap.messages.len(), 5);
        assert_eq!(snap.system_prompt.as_deref(), Some("persisted sys"));

        app1.close().await;
    }

    // 3. Brand-new App #2 mounting the SAME `data_dir` resumes seamlessly + tests unload fail-closed
    //    and disk-backed `lru_idle` eviction!
    {
        let replay2 = Arc::new(TapeReplayTransport::new(vec![
            openai_text_tape("resumed across process restart"),
            openai_text_tape("session 2 ok"),
            openai_text_tape("session 3 ok after lru eviction"),
        ]));

        let app2 = App::new();
        app2.plugin(
            Arc::new(ProviderPlugin::with_transport(replay2)),
            provider_cfg(),
        )
        .await
        .unwrap();
        let session_plugin = Arc::new(SessionPlugin::new());
        let session_fiber = app2
            .plugin(
                Arc::clone(&session_plugin) as Arc<dyn Plugin>,
                json!({ "data_dir": session_dir.path_str() }),
            )
            .await
            .unwrap();
        let engine_plugin = Arc::new(EnginePlugin::new());
        app2.plugin(
            Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
            json!({
                "require_session_service": true,
                "max_sessions": 2,
                "session_eviction": "lru_idle"
            }),
        )
        .await
        .unwrap();

        let engine = engine_plugin.service().unwrap();
        let snap_loaded = engine.get_session("persist-1").await.unwrap();
        assert_eq!(snap_loaded.messages.len(), 5);
        assert!(!snap_loaded.is_running);

        // Resume persisted session across full App restart with empty input!
        let r_resume = engine
            .run(RunRequest::resume("persist-1"), None)
            .await
            .unwrap();
        assert_eq!(r_resume.status, RunStatus::Completed);
        assert_eq!(
            r_resume.final_message.unwrap().text(),
            "resumed across process restart"
        );
        assert_eq!(
            engine
                .get_session("persist-1")
                .await
                .unwrap()
                .messages
                .len(),
            6
        );

        // Persistent `session@1` does NOT enforce ephemeral in-memory `max_sessions = 2` or delete
        // historical user sessions on disk: all 3 sessions persist intact!
        assert!(engine.is_persistent_session_store());
        assert_eq!(
            engine
                .run(RunRequest::user_text("persist-2", "hi 2"), None)
                .await
                .unwrap()
                .status,
            RunStatus::Completed
        );
        assert_eq!(
            engine
                .run(RunRequest::user_text("persist-3", "hi 3"), None)
                .await
                .unwrap()
                .status,
            RunStatus::Completed
        );
        let sess_svc = session_plugin.service().unwrap();
        assert_eq!(sess_svc.session_count().unwrap(), 3);
        assert!(sess_svc.contains("persist-1").unwrap());
        assert!(sess_svc.contains("persist-2").unwrap());
        assert!(sess_svc.contains("persist-3").unwrap());

        // Unloading session@1 causes CorinSessionStore to fail closed (ZERO memory fallback!).
        session_fiber.dispose().await;
        let err_unloaded = engine.get_session("persist-3").await.unwrap_err();
        assert_eq!(err_unloaded.kind, EngineErrorKind::LifecycleUnavailable);

        app2.close().await;
    }
}

#[tokio::test]
async fn t4_concurrent_multi_instance_cas_never_corrupts_and_call_cancel_propagates() {
    use corin::core::{CallOptions, CancelToken};

    let dir = TempDir::new("concurrent_cas");
    let cfg = SessionPluginConfig::new(dir.path_str()).with_fsync(false);
    let svc1 = Arc::new(SessionService::open(&cfg).unwrap());
    let svc2 = Arc::new(SessionService::open(&cfg).unwrap());

    // Seed version 1 so both independent SessionService instances contend on version >= 1
    // (where `create_new` no longer protects against cross-process/cross-instance append races).
    let v1 = svc1
        .append(
            "contended",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: Some(Some("seed".to_string())),
                messages: vec![Message::user_text("init")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    assert_eq!(v1, 1);

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for (worker_id, svc) in [(1usize, Arc::clone(&svc1)), (2usize, Arc::clone(&svc2))] {
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for step in 0..30usize {
                loop {
                    let cur = svc.load("contended").expect("load must never see Corrupt");
                    let ver = cur.as_ref().map_or(0, |r| r.version);
                    match svc.append(
                        "contended",
                        ver,
                        SessionAppend {
                            instance: None,
                            set_system_prompt: None,
                            messages: vec![Message::user_text(format!("w{worker_id}-s{step}"))],
                            set_compaction: None,
                            set_usage_checkpoint: None,
                            set_recovery: None,
                        },
                    ) {
                        Ok(_) => break,
                        Err(SessionStoreError::Busy(_)) => continue,
                        Err(other) => {
                            panic!("unexpected non-Busy error under concurrent CAS: {other:?}")
                        }
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let final_rec = svc1.load("contended").unwrap().unwrap();
    assert_eq!(final_rec.version, 1 + 60);
    assert_eq!(final_rec.messages.len(), 1 + 60);

    // Wire `CallOptions::with_cancel`:
    // (a) Pre-cancelled token short-circuits with `host_cancel` / `session.cancelled`;
    // (b) Mid-flight cancel while `session@1::load` waits on an externally held OS lock aborts
    //     cleanly via `CallContext::cancel()` without stalling Tokio worker threads!
    let app = App::new();
    app.plugin(
        Arc::new(SessionPlugin::new()),
        json!({ "data_dir": dir.path_str() }),
    )
    .await
    .unwrap();
    let pre_cancel = CancelToken::new();
    pre_cancel.cancel();
    let pre_err = app
        .root
        .call_iface_with(
            SESSION_SERVICE_KEY,
            1,
            "load",
            json!({ "session_id": "contended" }),
            CallOptions::new().with_cancel(pre_cancel),
        )
        .await
        .unwrap_err();
    let pre_code = pre_err
        .downcast_ref::<ErrorPayload>()
        .map(|p| p.code.as_str())
        .unwrap_or("");
    assert!(
        matches!(pre_code, "host_cancel" | "session.cancelled"),
        "expected host_cancel/session.cancelled for pre-cancelled call, got code={pre_code:?} err={pre_err}"
    );

    // Mid-flight cancel: hold the session's OS lock externally via a second `SessionService`
    // call or lock file, then cancel after 30ms.
    let mid_cancel = CancelToken::new();
    let mid_trigger = mid_cancel.clone();
    let lock_path = svc1.session_path("contended").with_extension("lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    let _external_lock = hold_os_lock(&lock_file);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(35)).await;
        mid_trigger.cancel();
    });
    let mid_err = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        app.root.call_iface_with(
            SESSION_SERVICE_KEY,
            1,
            "load",
            json!({ "session_id": "contended" }),
            CallOptions::new().with_cancel(mid_cancel),
        ),
    )
    .await
    .expect("mid-flight cancelled session@1::load must not hang")
    .unwrap_err();
    drop(_external_lock);
    let mid_code = mid_err
        .downcast_ref::<ErrorPayload>()
        .map(|p| p.code.as_str())
        .unwrap_or("");
    assert!(
        matches!(mid_code, "session.cancelled" | "host_cancel"),
        "expected session.cancelled/host_cancel for mid-flight cancel, got code={mid_code:?} err={mid_err}"
    );
    app.close().await;
}

#[cfg(windows)]
fn hold_os_lock(file: &std::fs::File) -> impl Drop + '_ {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct Ov {
        a: usize,
        b: usize,
        c: u32,
        d: u32,
        e: *mut core::ffi::c_void,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            h: *mut core::ffi::c_void,
            flags: u32,
            r: u32,
            lo: u32,
            hi: u32,
            ov: *mut Ov,
        ) -> i32;
        fn UnlockFileEx(h: *mut core::ffi::c_void, r: u32, lo: u32, hi: u32, ov: *mut Ov) -> i32;
    }
    struct Guard<'a>(&'a std::fs::File);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            let mut ov = Ov {
                a: 0,
                b: 0,
                c: 0,
                d: 0,
                e: core::ptr::null_mut(),
            };
            // SAFETY: `self.0` holds a live OS file handle and `ov` is a valid zeroed OVERLAPPED struct.
            unsafe {
                let _ = UnlockFileEx(self.0.as_raw_handle(), 0, 1, 0, &mut ov);
            }
        }
    }
    let mut ov = Ov {
        a: 0,
        b: 0,
        c: 0,
        d: 0,
        e: core::ptr::null_mut(),
    };
    // SAFETY: `file` is a valid open handle and `ov` is a valid zeroed OVERLAPPED struct.
    let ok = unsafe { LockFileEx(file.as_raw_handle(), 0x2 | 0x1, 0, 1, 0, &mut ov) };
    assert_ne!(ok, 0, "failed to acquire external test OS lock");
    Guard(file)
}

#[cfg(unix)]
fn hold_os_lock(file: &std::fs::File) -> impl Drop + '_ {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    struct Guard<'a>(&'a std::fs::File);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an open file descriptor owned for the lifetime of `Guard`.
            unsafe {
                let _ = flock(self.0.as_raw_fd(), 8);
            }
        }
    }
    // SAFETY: `file` is an open file descriptor valid for the duration of this call.
    let rc = unsafe { flock(file.as_raw_fd(), 2 | 4) };
    assert_eq!(rc, 0, "failed to acquire external test OS lock");
    Guard(file)
}

#[test]
fn t5_phase4_session_plugin_exposes_valid_config_schema() {
    use std::collections::BTreeSet;

    let plugin = SessionPlugin::new();
    let raw = plugin.config_schema().expect("session config_schema");
    let schema: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON schema");
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["required"], json!(["data_dir"]));

    let full_cfg = SessionPluginConfig::new("/tmp/corin-session-schema-test");
    let serialized = serde_json::to_value(&full_cfg).expect("serialize SessionPluginConfig");
    let struct_keys: BTreeSet<String> = serialized
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    let schema_keys: BTreeSet<String> = schema["properties"]
        .as_object()
        .expect("properties object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        struct_keys, schema_keys,
        "SessionPlugin::config_schema() properties must match SessionPluginConfig fields"
    );
    assert_eq!(
        schema["properties"]["max_session_file_bytes"]["minimum"],
        json!(elfin_session::config::MIN_MAX_SESSION_FILE_BYTES)
    );
    let dir = TempDir::new("schema_roundtrip");
    let valid_cfg = serde_json::to_value(SessionPluginConfig::new(dir.path().to_string_lossy()))
        .expect("serialize");
    plugin
        .validate(valid_cfg)
        .expect("serialized SessionPluginConfig must pass SessionPlugin::validate");
}

#[tokio::test]
async fn t6_p0_jsonl_framing_concurrent_scan_and_oversized_header() {
    use elfin_ir::{Message, SessionAppend};

    let dir = TempDir::new("p0_framing");
    let strict_cfg = SessionPluginConfig::new(dir.path().to_string_lossy()).with_fsync(false);
    let salvage_cfg = SessionPluginConfig::new(dir.path().to_string_lossy())
        .with_fsync(false)
        .with_salvage_truncated_tail(true);
    let strict_svc = SessionService::open(&strict_cfg).unwrap();
    let salvage_svc = SessionService::open(&salvage_cfg).unwrap();

    // 1. Missing trailing newline on last line fails closed in strict mode (prevents `{...}{...}`).
    let v1 = strict_svc
        .append(
            "s-no-nl",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("hello")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    assert_eq!(v1, 1);
    let no_nl_path = strict_svc.session_path("s-no-nl");
    let mut bytes = std::fs::read(&no_nl_path).unwrap();
    assert_eq!(bytes.pop(), Some(b'\n'));
    std::fs::write(&no_nl_path, &bytes).unwrap();

    let err = strict_svc.load("s-no-nl").unwrap_err();
    assert!(matches!(err, SessionStoreError::Corrupt(_)), "{err:?}");

    // Salvage mode truncates the unterminated line (or drops back to valid prefix) on next append.
    // Since line 2 was the only append and lacked `\n`, salvage recovers v0 (header only).
    let salvaged = salvage_svc.load("s-no-nl").unwrap().unwrap();
    assert_eq!(salvaged.version, 0);
    let v_next = salvage_svc
        .append(
            "s-no-nl",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("recovered")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    assert_eq!(v_next, 1);
    let strict_ok = strict_svc.load("s-no-nl").unwrap().unwrap();
    assert_eq!(strict_ok.version, 1);
    assert_eq!(strict_ok.messages.len(), 1);

    // 2. Trailing blank line fails closed in strict mode and self-heals in salvage mode.
    strict_svc
        .append(
            "s-blank-tail",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("one")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    let blank_path = strict_svc.session_path("s-blank-tail");
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&blank_path)
            .unwrap();
        f.write_all(b"\n").unwrap();
    }
    let err = strict_svc.load("s-blank-tail").unwrap_err();
    assert!(matches!(err, SessionStoreError::Corrupt(_)), "{err:?}");

    let sal = salvage_svc.load("s-blank-tail").unwrap().unwrap();
    assert_eq!(sal.version, 1);
    let v2 = salvage_svc
        .append(
            "s-blank-tail",
            1,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("two")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .unwrap();
    assert_eq!(v2, 2);
    let strict_after = strict_svc.load("s-blank-tail").unwrap().unwrap();
    assert_eq!(strict_after.version, 2);
    assert_eq!(strict_after.messages.len(), 2);

    // 3. Line 1 Header without trailing newline fails even in salvage mode.
    let hdr_only_path = strict_svc.session_path("s-hdr-no-nl");
    std::fs::write(
        &hdr_only_path,
        br#"{"type":"header","v":1,"session_id":"s-hdr-no-nl"}"#,
    )
    .unwrap();
    assert!(matches!(
        salvage_svc.load("s-hdr-no-nl").unwrap_err(),
        SessionStoreError::Corrupt(_)
    ));

    // 4. Oversized header without newline is skipped during resilient list_sessions (while direct
    //    load still fails explicitly with Corrupt).
    let big_hdr_path = strict_svc.session_path("s-big-hdr");
    std::fs::write(&big_hdr_path, vec![b'x'; 8192]).unwrap();
    let listed = strict_svc
        .list_sessions()
        .expect("list_sessions must isolate corrupt oversized header");
    assert!(!listed.iter().any(|id| id == "s-big-hdr"));
    assert!(!strict_svc.take_scan_warnings().is_empty());
    assert!(matches!(
        strict_svc.load("s-big-hdr").unwrap_err(),
        SessionStoreError::Corrupt(_)
    ));
    let _ = std::fs::remove_file(&big_hdr_path);

    // 5. Concurrent session creation + list_sessions never observes spurious Corrupt.
    let conc_dir = TempDir::new("p0_conc_scan");
    let conc_cfg = SessionPluginConfig::new(conc_dir.path().to_string_lossy()).with_fsync(false);
    let s1 = Arc::new(SessionService::open(&conc_cfg).unwrap());
    let s2 = Arc::new(SessionService::open(&conc_cfg).unwrap());
    let w1 = tokio::spawn({
        let s = Arc::clone(&s1);
        async move {
            for i in 0..25 {
                s.append(
                    &format!("conc-{i}"),
                    0,
                    SessionAppend {
                        instance: None,
                        set_system_prompt: None,
                        messages: vec![Message::user_text("x")],
                        set_compaction: None,
                        set_usage_checkpoint: None,
                        set_recovery: None,
                    },
                )
                .unwrap();
            }
        }
    });
    let w2 = tokio::spawn({
        let s = Arc::clone(&s2);
        async move {
            for _ in 0..40 {
                let ids = s
                    .list_sessions()
                    .expect("concurrent list must not see Corrupt");
                assert!(ids.len() <= 25);
                tokio::task::yield_now().await;
            }
        }
    });
    w1.await.unwrap();
    w2.await.unwrap();
}

#[tokio::test]
async fn artifact_put_read_dedup_pagination_cleanup_and_usage_checkpoint_persist() {
    let dir = TempDir::new("phase3_artifacts_and_uc");
    let cfg = SessionPluginConfig::new(dir.path().to_string_lossy()).with_fsync(false);
    let app = App::new();
    app.plugin(
        Arc::new(SessionPlugin::new()),
        serde_json::to_value(&cfg).expect("cfg json"),
    )
    .await
    .expect("mount session plugin");

    let client = elfin_contracts::SessionContractClient::new(&app.root);
    let payload = "alpha-beta-gamma-0123456789".repeat(40);
    let put1 = client
        .put_artifact(elfin_ir::SessionPutArtifactRequest {
            session_id: "art-sess".to_string(),
            tool_name: "read_file".to_string(),
            content: payload.clone(),
        })
        .await
        .expect("put_artifact 1");
    assert!(put1.artifact_id.starts_with("art_"));
    assert_eq!(put1.artifact_id.len(), 20);
    assert_eq!(put1.bytes, payload.len());

    // Content-addressed deduplication produces the exact same ID.
    let put2 = client
        .put_artifact(elfin_ir::SessionPutArtifactRequest {
            session_id: "art-sess".to_string(),
            tool_name: "read_file".to_string(),
            content: payload.clone(),
        })
        .await
        .expect("put_artifact 2");
    assert_eq!(put1, put2);

    // Paginated read recovers exact slices and reports total_bytes + truncated.
    let page1 = client
        .read_artifact(elfin_ir::SessionReadArtifactRequest {
            session_id: "art-sess".to_string(),
            artifact_id: put1.artifact_id.clone(),
            offset_bytes: 0,
            max_bytes: Some(50),
        })
        .await
        .expect("read page 1");
    assert!(page1.found);
    assert!(page1.truncated);
    assert_eq!(page1.total_bytes, payload.len());
    assert_eq!(page1.content, &payload[..50]);

    let page2 = client
        .read_artifact(elfin_ir::SessionReadArtifactRequest {
            session_id: "art-sess".to_string(),
            artifact_id: put1.artifact_id.clone(),
            offset_bytes: 50,
            max_bytes: Some(payload.len()),
        })
        .await
        .expect("read page 2");
    assert!(page2.found);
    assert!(!page2.truncated);
    assert_eq!(format!("{}{}", page1.content, page2.content), payload);

    // Invalid artifact_id is rejected fail-closed.
    assert!(client
        .read_artifact(elfin_ir::SessionReadArtifactRequest {
            session_id: "art-sess".to_string(),
            artifact_id: "../escape".to_string(),
            offset_bytes: 0,
            max_bytes: None,
        })
        .await
        .is_err());

    // UsageCheckpoint persists across append -> load -> reopen.
    let uc = elfin_ir::UsageCheckpoint {
        measured_prompt_tokens: 1234,
        heuristic_prompt_tokens: 0,
        authoritative_len: 1,
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: 0x1111,
        prefix_fingerprint: 0x2222,
        overlay_fingerprint: None,
    };
    client
        .append(elfin_ir::SessionAppendRequest {
            session_id: "art-sess".to_string(),
            expected_version: 0,
            delta: SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("hello")],
                set_compaction: None,
                set_usage_checkpoint: Some(Some(uc.clone())),
                set_recovery: None,
            },
        })
        .await
        .expect("append with usage_checkpoint");

    let reopened = SessionService::open(&cfg).expect("reopen");
    let loaded = reopened
        .load("art-sess")
        .expect("load")
        .expect("record exists");
    assert_eq!(loaded.usage_checkpoint, Some(uc));

    // Reset removes both the session journal and its externalized artifacts.
    client
        .reset(elfin_ir::SessionResetRequest {
            session_id: "art-sess".to_string(),
        })
        .await
        .expect("reset");
    let after_reset = client
        .read_artifact(elfin_ir::SessionReadArtifactRequest {
            session_id: "art-sess".to_string(),
            artifact_id: put1.artifact_id,
            offset_bytes: 0,
            max_bytes: None,
        })
        .await
        .expect("read after reset");
    assert!(!after_reset.found);

    // Multi-byte UTF-8 (CJK) paginated reads never corrupt boundary characters with U+FFFD.
    let cjk = "日志输出：架构边界守卫测试——零破坏分页读取！".repeat(12);
    let put_cjk = client
        .put_artifact(elfin_ir::SessionPutArtifactRequest {
            session_id: "cjk-sess".to_string(),
            tool_name: "read_file".to_string(),
            content: cjk.clone(),
        })
        .await
        .expect("put cjk artifact");
    let mut reconstructed = String::new();
    let mut offset = 0usize;
    loop {
        let page = client
            .read_artifact(elfin_ir::SessionReadArtifactRequest {
                session_id: "cjk-sess".to_string(),
                artifact_id: put_cjk.artifact_id.clone(),
                offset_bytes: offset,
                max_bytes: Some(17), // intentionally not a multiple of 3 (UTF-8 CJK width)
            })
            .await
            .expect("read cjk page");
        assert!(page.found);
        assert!(
            !page.content.contains('\u{FFFD}'),
            "UTF-8 page boundary corrupted at offset {offset}: {:?}",
            page.content
        );
        assert!(!page.content.is_empty());
        reconstructed.push_str(&page.content);
        offset += page.content.len();
        if !page.truncated {
            break;
        }
    }
    assert_eq!(reconstructed, cjk);

    // Small max_bytes (< 4) still advances by >= 1 full UTF-8 character (never stalls), and
    // mid-codepoint offset_bytes is rejected fail-closed.
    let tiny_page = client
        .read_artifact(elfin_ir::SessionReadArtifactRequest {
            session_id: "cjk-sess".to_string(),
            artifact_id: put_cjk.artifact_id.clone(),
            offset_bytes: 0,
            max_bytes: Some(2),
        })
        .await
        .expect("tiny page");
    assert!(tiny_page.found);
    assert!(tiny_page.truncated);
    assert!(!tiny_page.content.is_empty());
    assert!(!tiny_page.content.contains('\u{FFFD}'));
    assert!(client
        .read_artifact(elfin_ir::SessionReadArtifactRequest {
            session_id: "cjk-sess".to_string(),
            artifact_id: put_cjk.artifact_id.clone(),
            offset_bytes: 1, // inside first 3-byte CJK character
            max_bytes: Some(16),
        })
        .await
        .is_err());

    // Same-process concurrent put_artifact calls never collide on temp files.
    let conc_payload = "concurrent-artifact-payload-".repeat(20);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = client.clone();
        let body = conc_payload.clone();
        handles.push(tokio::spawn(async move {
            c.put_artifact(elfin_ir::SessionPutArtifactRequest {
                session_id: "conc-art-sess".to_string(),
                tool_name: "shell".to_string(),
                content: body,
            })
            .await
            .expect("concurrent put_artifact")
        }));
    }
    let mut ids = Vec::new();
    for h in handles {
        ids.push(h.await.unwrap().artifact_id);
    }
    assert!(ids.iter().all(|id| id == &ids[0]));

    // evict_idle cleans up both the session journal and its externalized artifacts.
    client
        .append(elfin_ir::SessionAppendRequest {
            session_id: "conc-art-sess".to_string(),
            expected_version: 0,
            delta: SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("evict me")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        })
        .await
        .expect("append conc-art-sess");
    let evict = client
        .evict_idle(elfin_ir::SessionEvictIdleRequest {
            protected_ids: vec!["cjk-sess".to_string()],
        })
        .await
        .expect("evict_idle");
    assert!(evict.evicted);
    let after_evict = client
        .read_artifact(elfin_ir::SessionReadArtifactRequest {
            session_id: "conc-art-sess".to_string(),
            artifact_id: ids[0].clone(),
            offset_bytes: 0,
            max_bytes: None,
        })
        .await
        .expect("read after evict");
    assert!(
        !after_evict.found,
        "evict_idle must remove evicted session's externalized artifacts"
    );

    app.close().await;
}
