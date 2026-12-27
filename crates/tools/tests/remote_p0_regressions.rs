use corin::core::{App, CallOptions, CancelToken, ErrorPayload, Plugin};
use elfin_ir::MAX_SAFE_TIMEOUT_MS;
use elfin_tools::remote::supervisor::{WorkerSpec, WorkerSupervisor};
use elfin_tools::remote::wire::WireErrorCodes;
use elfin_tools::{
    validate_remote_config, RemoteToolsConfig, RemoteToolsPlugin, ToolsPlugin, ToolsPluginConfig,
    WorkspaceLease, ERROR_CODE_DISCONNECTED, ERROR_CODE_UNAVAILABLE, TOOLS_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static P0_WS_SEQ: AtomicU64 = AtomicU64::new(1);
const WORKER_BIN: &str = env!("CARGO_BIN_EXE_elfin-tools-worker");

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = P0_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("corin_remote_p0_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn fake_shell_worker(script: &str) -> (String, Vec<String>) {
    if cfg!(windows) {
        let comspec =
            std::env::var("COMSPEC").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".to_string());
        (
            comspec,
            vec!["/D".to_string(), "/C".to_string(), script.to_string()],
        )
    } else {
        (
            "/bin/sh".to_string(),
            vec!["-c".to_string(), script.to_string()],
        )
    }
}

#[path = "support/staged_worker.rs"]
mod staged_worker;

fn fake_staged_worker(
    ws: &TempWorkspace,
    prefix: &str,
    stages: &[Vec<Value>],
    exit_after: bool,
) -> (String, Vec<String>) {
    for (idx, lines) in stages.iter().enumerate() {
        let name = format!("{prefix}_{idx}.jsonl");
        let mut body = lines
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        body.push('\n');
        std::fs::write(ws.path().join(&name), body).unwrap();
    }
    staged_worker::command(prefix, stages.len(), exit_after, 0)
}

#[test]
fn remote_config_reserves_host_managed_lease_for_the_launcher() {
    let ws = TempWorkspace::new("reserved_flag");
    let cfg = RemoteToolsConfig {
        tools: ToolsPluginConfig::default().with_workspace_root(ws.path_str()),
        worker_args: vec!["--host-managed-lease".into()],
        ..Default::default()
    };
    assert_eq!(
        validate_remote_config(&cfg).unwrap_err(),
        ["worker_args must not include internal --host-managed-lease flag"]
    );
}

#[tokio::test]
async fn lazy_mount_rejects_exclusive_workspace_and_overlapping_roots() {
    let ws = TempWorkspace::new("exclusive");
    let child = ws.path().join("child");
    std::fs::create_dir(&child).unwrap();
    for (private, remote) in [
        (ws.path(), ws.path()),
        (ws.path(), child.as_path()),
        (child.as_path(), ws.path()),
    ] {
        let _driver = WorkspaceLease::exclusive(private).unwrap();
        let app = App::new();
        let err = app
            .plugin(
                Arc::new(RemoteToolsPlugin::new()),
                json!({"workspace_root": remote, "worker_path": WORKER_BIN, "eager_start": false}),
            )
            .await
            .err()
            .expect("mount admitted an isolated workspace");
        assert!(
            err.to_string().contains("workspace admission failed:"),
            "{err}"
        );
        app.close().await;
    }
}

#[tokio::test]
async fn lazy_host_lease_survives_start_without_a_worker_home_and_ends_at_close() {
    let ws = TempWorkspace::new("lazy_lease");
    let app = App::new();
    let plugin = Arc::new(RemoteToolsPlugin::new());
    app.plugin(
        plugin.clone(),
        json!({
            "workspace_root": ws.path_str(), "worker_path": WORKER_BIN, "eager_start": false,
            "shell_env_allowlist": ["PATH", "SystemRoot", "WINDIR", "PATHEXT"],
            "enable_write": false, "extra_deny_paths": ["private.txt"]
        }),
    )
    .await
    .unwrap();
    let service = plugin.service().unwrap();
    assert!(service.worker_pid().is_none());
    assert!(WorkspaceLease::exclusive(ws.path()).is_err());
    let client = elfin_contracts::ToolsContractClient::new(&app.root);
    let specs = client.list().await.unwrap();
    assert!(!specs
        .iter()
        .any(|s| matches!(s.definition.name.as_str(), "write_file" | "shell")));
    assert!(service.worker_pid().is_some());
    assert!(WorkspaceLease::exclusive(ws.path()).is_err());
    std::fs::write(ws.path().join("private.txt"), "denied").unwrap();
    let result = app
        .root
        .call_iface(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": "private", "name": "read_file", "arguments": {"path": "private.txt"}
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["is_error"], true);
    app.close().await;
    assert!(service.worker_pid().is_none());
    WorkspaceLease::exclusive(ws.path()).expect("closed service handle retained admission");
}

#[tokio::test]
async fn remote_grants_require_admission_before_start_and_follow_live_root_changes() {
    let ws = TempWorkspace::new("grant");
    let extra = TempWorkspace::new("grant_extra");
    let driver = WorkspaceLease::exclusive(extra.path()).unwrap();
    let app = App::new();
    let plugin = Arc::new(RemoteToolsPlugin::new());
    app.plugin(
        plugin.clone(),
        json!({
            "workspace_root": ws.path_str(), "worker_path": WORKER_BIN, "eager_start": false,
            "shell_env_allowlist": ["PATH", "SystemRoot", "WINDIR", "PATHEXT"]
        }),
    )
    .await
    .unwrap();
    let service = plugin.service().unwrap();
    let initial = service.config();
    let grant = initial
        .clone()
        .with_extra_write_roots(vec![extra.path_str()]);
    for err in [
        service
            .configure_access(true, false, true)
            .await
            .unwrap_err(),
        service
            .apply_tools_config(initial.clone().with_host_full_access(true))
            .unwrap_err(),
        service.apply_tools_config(grant.clone()).unwrap_err(),
    ] {
        assert!(
            err.to_string().starts_with("workspace admission failed:"),
            "{err}"
        );
    }
    assert_eq!(service.config(), initial);
    assert!(service.worker_pid().is_none());
    assert!(WorkspaceLease::exclusive(ws.path()).is_err());
    drop(driver);

    service.apply_tools_config(grant).unwrap();
    assert!(service.worker_pid().is_none());
    assert!(WorkspaceLease::exclusive(extra.path()).is_err());
    let file = extra.path().join("allowed.txt");
    std::fs::write(&file, "allowed").unwrap();
    let read = |id: &str| {
        app.root.call_iface(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": id, "name": "read_file", "arguments": {"path": file}
            }),
        )
    };
    assert_eq!(read("granted").await.unwrap()["is_error"], false);
    service.apply_tools_config(initial.clone()).unwrap();
    assert_eq!(read("revoked").await.unwrap()["is_error"], true);
    WorkspaceLease::exclusive(extra.path()).expect("revoked grant still leased");
    assert!(WorkspaceLease::exclusive(ws.path()).is_err());
    app.close().await;
}

#[tokio::test]
async fn p0_pre_handshake_eof_reports_unavailable_not_executed() {
    let ws = TempWorkspace::new("pre_hello_eof");
    let (bin, args) = fake_shell_worker("exit 0");

    let app = App::new();
    app.plugin(
        Arc::new(RemoteToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "worker_path": bin,
            "worker_args": args,
            "shell_env_allowlist": ["PATH", "SystemRoot", "WINDIR", "PATHEXT"],
            "eager_start": false,
            "handshake_timeout_ms": 2000
        }),
    )
    .await
    .unwrap();

    let err = app
        .root
        .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
        .await
        .unwrap_err();
    let payload = err
        .downcast_ref::<ErrorPayload>()
        .expect("structured ErrorPayload");
    assert_eq!(payload.code, ERROR_CODE_UNAVAILABLE);
    assert_eq!(payload.certainty, "not_executed");
    app.close().await;
}

#[tokio::test]
async fn p0_dropped_call_future_during_handshake_does_not_leak_or_hang_shutdown() {
    let ws = TempWorkspace::new("drop_handshake");
    let (bin, args) = if cfg!(windows) {
        fake_shell_worker("ping -n 31 127.0.0.1 >nul")
    } else {
        fake_shell_worker("sleep 30")
    };

    let mut spec = WorkerSpec::new(
        PathBuf::from(&bin),
        ws.path().to_path_buf(),
        vec![
            "PATH".into(),
            "SystemRoot".into(),
            "WINDIR".into(),
            "PATHEXT".into(),
        ],
    );
    spec.args = args;
    spec.handshake_timeout = Duration::from_secs(10);
    spec.error_codes = WireErrorCodes {
        unavailable: ERROR_CODE_UNAVAILABLE.into(),
        disconnected: ERROR_CODE_DISCONNECTED.into(),
        protocol: "tools.protocol".into(),
    };
    let sup = WorkerSupervisor::new(
        spec,
        serde_json::to_value(ToolsPluginConfig {
            workspace_root: Some(ws.path_str()),
            ..Default::default()
        })
        .unwrap(),
    );
    let cancel = CancelToken::new();
    let call_fut = sup.call("list", json!({}), None, None, None, &cancel, &cancel);
    let timed = tokio::time::timeout(Duration::from_millis(80), call_fut).await;
    assert!(timed.is_err());

    tokio::time::timeout(Duration::from_secs(3), sup.shutdown())
        .await
        .expect("supervisor shutdown must not hang after dropped handshake future");
}

#[tokio::test]
async fn worker_missing_scope_is_refused_before_configure() {
    let ws = TempWorkspace::new("missing_scope");
    let (bin, args) = fake_staged_worker(
        &ws,
        "legacy",
        &[vec![json!({
            "type":"hello","proto":"tools-wire/1","worker_version":"0.1.0",
            "pid":1,"capabilities":["release_session"]
        })]],
        false,
    );
    let app = App::new();
    let err = app
        .plugin(
            Arc::new(RemoteToolsPlugin::new()),
            json!({
                "workspace_root":ws.path_str(),"worker_path":bin,"worker_args":args,
                "eager_start":true
            }),
        )
        .await
        .err()
        .expect("legacy worker accepted");
    assert!(
        err.to_string().contains("elfin.execution_scope.v1"),
        "{err}"
    );
    app.close().await;
}

#[tokio::test]
async fn p0_worker_panic_aborts_fault_domain_and_recovers_on_next_call() {
    let ws = TempWorkspace::new("panic_recover");
    let (bin, args) = fake_staged_worker(
        &ws,
        "crash_exec",
        &[
            vec![json!({
                "type": "hello",
                "proto": "tools-wire/1",
                "worker_version": "0.1.0",
                "pid": 1,
                "capabilities": ["release_session","elfin.execution_scope.v1"]
            })],
            vec![json!({
                "type": "res",
                "id": 1,
                "ok": null
            })],
        ],
        true,
    );

    let app = App::new();
    app.plugin(
        Arc::new(RemoteToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "worker_path": bin,
            "worker_args": args,
            "shell_env_allowlist": ["PATH", "SystemRoot", "WINDIR", "PATHEXT"],
            "eager_start": true
        }),
    )
    .await
    .unwrap();

    let err = tokio::time::timeout(
        Duration::from_secs(3),
        app.root.call_iface(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({ "tool_call_id": "c1", "name": "shell", "arguments": { "command": "echo hi" } }),
        ),
    )
    .await
    .expect("must not hang on worker crash")
    .unwrap_err();
    let payload = err.downcast_ref::<ErrorPayload>().expect("ErrorPayload");
    assert_eq!(payload.code, ERROR_CODE_DISCONNECTED);
    assert_eq!(payload.certainty, "unknown");
    app.close().await;
}

#[tokio::test]
async fn p0_worker_oversized_outbound_frame_returns_compact_error_without_killing_sibling() {
    let ws = TempWorkspace::new("oversized_reply");
    let big_content = "A".repeat(8192);
    std::fs::write(ws.path().join("big.txt"), &big_content).unwrap();
    std::fs::write(ws.path().join("small.txt"), "ok").unwrap();

    let app = App::new();
    app.plugin(
        Arc::new(RemoteToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "worker_path": WORKER_BIN,
            "worker_args": ["--max-frame-bytes", "2048"],
            "max_frame_bytes": 2048,
            "eager_start": true,
            "handshake_timeout_ms": 3000
        }),
    )
    .await
    .unwrap();

    let err = app
        .root
        .call_iface(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": "c_big",
                "name": "read_file",
                "arguments": { "path": "big.txt" }
            }),
        )
        .await
        .unwrap_err();
    let payload = err.downcast_ref::<ErrorPayload>().expect("ErrorPayload");
    assert_eq!(payload.category, "protocol");
    assert_eq!(payload.certainty, "unknown");

    // Worker stays alive and healthy for subsequent calls!
    let small_val = app
        .root
        .call_iface(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": "c_small",
                "name": "read_file",
                "arguments": { "path": "small.txt" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(small_val["is_error"], json!(false));
    app.close().await;
}

#[tokio::test]
async fn p0_cancel_excises_queued_req_before_worker_execution() {
    let ws = TempWorkspace::new("cancel_excise");
    let marker = ws.path().join("should_not_exist.txt");
    let app = App::new();
    app.plugin(
        Arc::new(RemoteToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "worker_path": WORKER_BIN,
            "eager_start": true,
            "handshake_timeout_ms": 3000
        }),
    )
    .await
    .unwrap();

    let cancel = CancelToken::new();
    cancel.cancel();
    let err = app
        .root
        .call_iface_with(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": "c_cancelled",
                "name": "edit_file",
                "arguments": {
                    "path": "should_not_exist.txt",
                    "old_text": "",
                    "new_text": "nope",
                    "create_if_missing": true
                }
            }),
            CallOptions::new().with_cancel(cancel),
        )
        .await
        .unwrap_err();
    let payload = err.downcast_ref::<ErrorPayload>().expect("ErrorPayload");
    assert_eq!(payload.category, "cancel");
    assert!(!marker.exists());
    app.close().await;
}

#[test]
fn p0_tools_and_remote_tools_config_schema_match_structs_and_bounds() {
    let ws = TempWorkspace::new("schema_align");
    let tools_plugin = ToolsPlugin::new();
    let tools_schema: Value =
        serde_json::from_str(&tools_plugin.config_schema().unwrap()).expect("tools schema");
    let tools_cfg = ToolsPluginConfig {
        workspace_root: Some(ws.path_str()),
        shell_program: Some("cmd".to_string()),
        commit_base: Some("a".repeat(40)),
        ..Default::default()
    };
    let tools_json = serde_json::to_value(&tools_cfg).unwrap();
    let tools_keys: BTreeSet<String> = tools_json.as_object().unwrap().keys().cloned().collect();
    let tools_schema_keys: BTreeSet<String> = tools_schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(tools_keys, tools_schema_keys);
    assert_eq!(
        tools_schema["properties"]["default_shell_timeout_ms"]["maximum"],
        json!(MAX_SAFE_TIMEOUT_MS)
    );
    assert_eq!(
        tools_schema["properties"]["max_shell_timeout_ms"]["maximum"],
        json!(MAX_SAFE_TIMEOUT_MS)
    );
    tools_plugin.validate(tools_json.clone()).unwrap();
    let mut invalid = tools_json;
    invalid["commit_base"] = json!("HEAD");
    assert!(tools_plugin.validate(invalid).is_err());

    let remote_plugin = RemoteToolsPlugin::new();
    let remote_schema: Value =
        serde_json::from_str(&remote_plugin.config_schema().unwrap()).expect("remote schema");
    let remote_cfg = RemoteToolsConfig {
        tools: tools_cfg,
        worker_path: Some(WORKER_BIN.to_string()),
        worker_args: vec!["--max-frame-bytes".into(), "4096".into()],
        max_frame_bytes: 4096,
        worker_sha256: Some("0".repeat(64)),
        job_memory_limit_bytes: Some(64 * 1024 * 1024),
        active_process_limit: Some(16),
        ..Default::default()
    };
    let remote_json = serde_json::to_value(&remote_cfg).unwrap();
    let remote_keys: BTreeSet<String> = remote_json.as_object().unwrap().keys().cloned().collect();
    let remote_schema_keys: BTreeSet<String> = remote_schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(remote_keys, remote_schema_keys);
    remote_plugin.validate(remote_json).unwrap();
}

#[tokio::test]
async fn concurrent_apply_volatile_serializes_updates_without_lost_fields() {
    let ws = TempWorkspace::new("concurrent_volatile");
    let app = App::new();
    let plugin = Arc::new(RemoteToolsPlugin::new());
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn Plugin>,
        json!({
            "workspace_root": ws.path_str(),
            "max_read_lines": 500,
            "max_search_results": 100,
            "worker_path": WORKER_BIN,
            "eager_start": true
        }),
    )
    .await
    .expect("mount RemoteToolsPlugin");

    let mut handles = Vec::new();
    for i in 0..8usize {
        let p = Arc::clone(&plugin);
        let root_ctx = app.root.clone();
        handles.push(std::thread::spawn(move || {
            for j in 0..10usize {
                let val = if (i + j) % 2 == 0 {
                    vec![("max_read_lines".to_string(), json!(123))]
                } else {
                    vec![("max_search_results".to_string(), json!(45))]
                };
                p.apply_volatile(&root_ctx, &val).expect("apply_volatile");
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    let svc = plugin.service().unwrap();
    let final_cfg = svc.config();
    assert_eq!(
        final_cfg.max_read_lines, 123,
        "max_read_lines update was lost under concurrent apply_volatile"
    );
    assert_eq!(
        final_cfg.max_search_results, 45,
        "max_search_results update was lost under concurrent apply_volatile"
    );

    app.close().await;
}

#[tokio::test]
async fn access_update_waits_for_worker_rejection_even_on_lazy_start() {
    let ws = TempWorkspace::new("rejected_access");
    let original = TempWorkspace::new("original_grant");
    let candidate = TempWorkspace::new("rejected_grant");
    let (bin, args) = fake_staged_worker(
        &ws,
        "negative_ack",
        &[
            vec![
                json!({"type":"hello","proto":"tools-wire/1","worker_version":"0.1.0","pid":1,
                    "capabilities":["release_session","elfin.execution_scope.v1"]}),
            ],
            vec![json!({"type":"res","id":1,"ok":null})],
            vec![
                json!({"type":"res","id":2,"err":{"code":"tools.config","category":"business",
                    "certainty":"not_executed","retry":"never","message":"fixture rejected shell"}}),
            ],
            vec![
                json!({"type":"res","id":3,"err":{"code":"tools.config","category":"business",
                    "certainty":"not_executed","retry":"never","message":"fixture rejected roots"}}),
            ],
            vec![json!({"type":"res","id":4,"ok":null})],
        ],
        true,
    );
    let app = App::new();
    let plugin = Arc::new(RemoteToolsPlugin::new());
    let fiber = app
        .plugin(
            plugin.clone(),
            json!({
                "workspace_root": ws.path_str(), "worker_path": bin, "worker_args": args,
                "enable_shell":false, "eager_start":false,
                "extra_write_roots": [original.path_str()],
                "shell_env_allowlist": ["PATH", "SystemRoot", "WINDIR", "PATHEXT"]
            }),
        )
        .await
        .unwrap();
    let service = plugin.service().unwrap();
    assert!(service.worker_pid().is_none());
    let err = service
        .configure_access(true, true, false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("fixture rejected shell"), "{err}");
    assert!(!service.config().enable_shell);
    assert_eq!(fiber.resolved()["enable_shell"], false);
    let before = service.config();
    let next = before
        .clone()
        .with_extra_write_roots(vec![candidate.path_str()]);
    let err = service
        .apply_tools_config_confirmed(next)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("fixture rejected roots"), "{err}");
    assert_eq!(service.config(), before);
    assert!(WorkspaceLease::exclusive(original.path()).is_err());
    WorkspaceLease::exclusive(candidate.path()).expect("rejected lease retained");
    let receipt = service.configure_access(true, false, false).await.unwrap();
    assert!(service.worker_pid().is_some());
    service.confirm_receipt(receipt).unwrap();
    app.close().await;
}

#[tokio::test]
async fn access_update_is_confirmed_by_the_worker_before_the_fiber_commit() {
    let ws = TempWorkspace::new("ack_access");
    let app = App::new();
    let plugin = Arc::new(RemoteToolsPlugin::new());
    let mut cfg = json!({"workspace_root":ws.path_str(), "worker_path":WORKER_BIN, "enable_shell":false, "enable_write":true});
    let fiber = app.plugin(plugin.clone(), cfg.clone()).await.unwrap();
    let svc = plugin.service().unwrap();
    let receipt = svc.configure_access(false, false, false).await.unwrap();
    let pid = svc.worker_pid().unwrap();
    svc.confirm_receipt(receipt).unwrap();
    assert_eq!(fiber.resolved()["enable_write"], true);
    cfg["enable_write"] = json!(false);
    fiber.try_update_volatile(&cfg).await.unwrap().unwrap();
    assert_eq!(fiber.resolved()["enable_write"], false);
    let specs = elfin_contracts::ToolsContractClient::new(&app.root)
        .list()
        .await
        .unwrap();
    assert!(specs.iter().any(|s| s.definition.name == "read_file"));
    assert!(!specs.iter().any(|s| s.definition.name == "write_file"));
    assert_eq!(svc.worker_pid(), Some(pid));
    svc.confirm_receipt(receipt).unwrap();
    app.close().await;
}

#[tokio::test]
async fn newer_access_config_invalidates_receipt_on_the_same_worker() {
    let ws = TempWorkspace::new("stale_access");
    let app = App::new();
    let plugin = Arc::new(RemoteToolsPlugin::new());
    app.plugin(
        plugin.clone(),
        json!({"workspace_root": ws.path_str(), "worker_path": WORKER_BIN, "eager_start": false}),
    )
    .await
    .unwrap();
    let svc = plugin.service().unwrap();
    assert!(svc.worker_pid().is_none());
    let first = svc.configure_access(false, false, false).await.unwrap();
    let pid = svc.worker_pid().unwrap();
    svc.confirm_receipt(first).unwrap();

    let second = svc.configure_access(true, false, false).await.unwrap();
    assert_eq!(svc.worker_pid(), Some(pid));
    assert_eq!(first.worker_gen, second.worker_gen);
    assert!(second.config_gen > first.config_gen);
    assert!(svc.confirm_receipt(first).is_err());
    svc.confirm_receipt(second).unwrap();
    app.close().await;
}

#[tokio::test]
async fn rejected_reconfigure_preserves_both_service_and_fiber() {
    let app = App::new();
    let ws = TempWorkspace::new("rejected");
    let plugin = Arc::new(RemoteToolsPlugin::new());
    let cfg =
        json!({"workspace_root":ws.path_str(), "worker_path":WORKER_BIN, "enable_shell":false});
    let fiber = app.plugin(plugin.clone(), cfg.clone()).await.unwrap();
    let service = plugin.service().unwrap();
    let mut changed_root = service.config();
    changed_root.workspace_root = None;
    assert!(service.apply_tools_config(changed_root).is_err());
    service.shutdown().await;
    let mut candidate = cfg.clone();
    candidate["enable_shell"] = json!(true);
    let err = fiber.update(candidate).await.unwrap_err();
    assert!(err.to_string().contains("draining"), "{err}");
    assert_eq!(fiber.config(), cfg);
    assert!(!service.config().enable_shell);
    let mut direct = service.config();
    direct.enable_shell = true;
    assert!(service.apply_tools_config(direct).is_err());
    assert!(!service.config().enable_shell);
    app.close().await;
}

#[tokio::test]
async fn local_and_remote_removals_restore_identical_tool_defaults() {
    let ws = TempWorkspace::new("volatile_reset");
    let raw = json!({"workspace_root":ws.path_str(), "enable_shell":true, "max_read_lines":12});
    let app = App::new();
    let local = Arc::new(ToolsPlugin::new());
    let fiber = app.plugin(local.clone(), raw.clone()).await.unwrap();
    let service = local.service().unwrap();
    let reset = json!({"workspace_root":ws.path_str()});
    fiber.update(reset.clone()).await.unwrap();
    assert!(Arc::ptr_eq(&service, &local.service().unwrap()));
    assert!(!service.config().enable_shell);
    assert_eq!(
        service.config().max_read_lines,
        ToolsPluginConfig::default().max_read_lines
    );
    app.close().await;

    let app = App::new();
    let remote = Arc::new(RemoteToolsPlugin::new());
    let mut config = raw;
    config["worker_path"] = json!(WORKER_BIN);
    let fiber = app.plugin(remote.clone(), config).await.unwrap();
    let proxy = remote.service().unwrap();
    let mut config = reset;
    config["worker_path"] = json!(WORKER_BIN);
    fiber.update(config).await.unwrap();
    assert!(Arc::ptr_eq(&proxy, &remote.service().unwrap()));
    assert!(!proxy.config().enable_shell);
    assert_eq!(
        proxy.config().max_read_lines,
        service.config().max_read_lines
    );
    app.close().await;
}

#[tokio::test]
async fn rejected_live_frame_keeps_catalog_and_next_update_usable() {
    let app = App::new();
    let ws = TempWorkspace::new("live_frame");
    let plugin = Arc::new(RemoteToolsPlugin::new());
    let initial = json!({"workspace_root":ws.path_str(), "worker_path":WORKER_BIN,
        "eager_start":true, "max_frame_bytes":65536, "enable_shell":false});
    let fiber = app.plugin(plugin.clone(), initial.clone()).await.unwrap();
    let service = plugin.service().unwrap();
    let pid = service.worker_pid().unwrap();
    let client = elfin_contracts::ToolsContractClient::new(&app.root);
    let has_shell =
        |tools: &[elfin_ir::ToolSpec]| tools.iter().any(|tool| tool.definition.name == "shell");
    assert!(!has_shell(&client.list().await.unwrap()));
    let mut oversized = service.config();
    oversized.ignore_dirs.push("x".repeat(70_000));
    oversized.enable_shell = true;
    assert!(service.apply_tools_config(oversized).is_err());
    assert!(!service.config().enable_shell);
    assert_eq!(fiber.config(), initial);
    assert!(!has_shell(&client.list().await.unwrap()));
    let mut update = initial;
    update["enable_shell"] = json!(true);
    fiber.update(update).await.unwrap();
    assert!(service.config().enable_shell);
    assert!(has_shell(&client.list().await.unwrap()));
    assert_eq!(service.worker_pid(), Some(pid));
    app.close().await;
}
