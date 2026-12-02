use cordis::core::{App, ErrorPayload, Plugin};
use cordis_agent_engine::{
    EngineErrorKind, EnginePlugin, EngineService, Message, RunRequest, RunStatus, SessionAppend,
    SESSION_SERVICE_KEY,
};
use cordis_agent_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use cordis_agent_session::{
    SessionPlugin, SessionPluginConfig, SessionService, SessionStoreError, ERROR_CODE_CORRUPT,
};
use cordis_agent_tools::ToolsPlugin;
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
            "cordis_session_e2e_{tag}_{}_{id}",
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
                set_system_prompt: Some(Some("initial sys".to_string())),
                messages: vec![Message::user_text("msg 1")],
            },
        )
        .unwrap();
    assert_eq!(v1, 1);

    // v1 -> v2: omit set_system_prompt (`None`) -> keeps "initial sys"
    let v2 = svc1
        .append(
            "sess/Alpha",
            1,
            SessionAppend {
                set_system_prompt: None,
                messages: vec![Message::user_text("msg 2")],
            },
        )
        .unwrap();
    assert_eq!(v2, 2);
    let rec2 = svc1.load("sess/Alpha").unwrap().unwrap();
    assert_eq!(rec2.version, 2);
    assert_eq!(rec2.system_prompt.as_deref(), Some("initial sys"));
    assert_eq!(rec2.messages.len(), 2);

    // v2 -> v3: explicitly clear system prompt (`Some(None)`)
    let v3 = svc1
        .append(
            "sess/Alpha",
            2,
            SessionAppend {
                set_system_prompt: Some(None),
                messages: vec![Message::user_text("msg 3")],
            },
        )
        .unwrap();
    assert_eq!(v3, 3);
    let rec3 = svc2.load("sess/Alpha").unwrap().unwrap();
    assert_eq!(rec3.version, 3);
    assert_eq!(rec3.system_prompt, None);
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
                set_system_prompt: None,
                messages: vec![Message::user_text("stale write")],
            },
        )
        .unwrap_err();
    assert!(matches!(err, SessionStoreError::Busy(_)), "{err:?}");

    // Case-distinct and traversal-shaped session IDs stay isolated inside data_dir.
    svc1.append(
        "sess/alpha",
        0,
        SessionAppend {
            set_system_prompt: None,
            messages: vec![Message::user_text("lowercase")],
        },
    )
    .unwrap();
    svc1.append(
        "../../CON",
        0,
        SessionAppend {
            set_system_prompt: None,
            messages: vec![Message::user_text("safe")],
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
                set_system_prompt: Some(Some("sys".to_string())),
                messages: vec![Message::user_text("valid turn 1")],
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

    // Default strict mode MUST fail closed with Corrupt (both direct API and Cordis wire!).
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
                set_system_prompt: None,
                messages: vec![Message::user_text("recovered turn 2")],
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
async fn t3_four_plugin_cordis_app_cross_restart_persistence_resume_and_fail_closed_require() {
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
        let engine_fiber = app1
            .plugin(
                Arc::new(EnginePlugin::new()),
                json!({
                    "default_system_prompt": "persisted sys",
                    "require_session_service": true
                }),
            )
            .await
            .unwrap();

        assert!(engine_fiber.declares_optional_inject(SESSION_SERVICE_KEY));

        let engine = EngineService::of(&app1.root).unwrap();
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
        let engine_after_restart = EngineService::of(&app1.root).unwrap();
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
        let session_fiber = app2
            .plugin(
                Arc::new(SessionPlugin::new()),
                json!({ "data_dir": session_dir.path_str() }),
            )
            .await
            .unwrap();
        app2.plugin(
            Arc::new(EnginePlugin::new()),
            json!({
                "require_session_service": true,
                "max_sessions": 2,
                "session_eviction": "lru_idle"
            }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app2.root).unwrap();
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

        // Create s2 (count=2 == max_sessions), then s3 -> evicts idle session on disk via session@1!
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
        let sess_svc = SessionService::of(&app2.root).unwrap();
        assert_eq!(sess_svc.session_count().unwrap(), 2);
        assert!(sess_svc.contains("persist-3").unwrap());

        // Unloading session@1 causes CordisSessionStore to fail closed (ZERO memory fallback!).
        session_fiber.dispose().await;
        let err_unloaded = engine.get_session("persist-3").await.unwrap_err();
        assert_eq!(err_unloaded.kind, EngineErrorKind::LifecycleUnavailable);

        app2.close().await;
    }
}
