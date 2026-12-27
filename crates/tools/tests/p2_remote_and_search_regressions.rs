use corin::core::{App, CallOptions, CancelToken, TraceRecord, TraceSink};
use elfin_ir::ToolStreamFrame;
use elfin_tools::remote::validate_remote_config;
use elfin_tools::remote::wire::{read_bounded_line, BoundedLine};
use elfin_tools::{
    RemoteToolsConfig, RemoteToolsPlugin, ToolExecutionRequest, ToolsPluginConfig, ToolsService,
    WorkspaceLease,
};
use serde_json::json;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static P2_WS_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = P2_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("corin_tools_p2_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn p2_bounded_line_returns_truncated_eof_on_partial_frame() {
    let mut cursor = Cursor::new(b"{\"partial\":");
    let res = read_bounded_line(&mut cursor, 1024).expect("read");
    assert!(
        matches!(res, BoundedLine::TruncatedEof(ref b) if b == b"{\"partial\":"),
        "expected TruncatedEof, got {res:?}"
    );
}

#[test]
fn p2_remote_config_rejects_nul_and_conflicting_max_frame_bytes_in_worker_args() {
    let nul_cfg = RemoteToolsConfig {
        worker_args: vec!["--flag\0bad".into()],
        ..RemoteToolsConfig::default()
    };
    let issues = validate_remote_config(&nul_cfg).expect_err("must reject NUL byte");
    assert!(issues.iter().any(|s| s.contains("NUL")));

    let conflict_cfg = RemoteToolsConfig {
        max_frame_bytes: 2048,
        worker_args: vec!["--max-frame-bytes".into(), "9999".into()],
        ..RemoteToolsConfig::default()
    };
    let issues2 = validate_remote_config(&conflict_cfg).expect_err("must reject conflicting flag");
    assert!(issues2.iter().any(|s| s.contains("--max-frame-bytes")));

    let eq_conflict = RemoteToolsConfig {
        max_frame_bytes: 2048,
        worker_args: vec!["--max-frame-bytes=4096".into()],
        ..RemoteToolsConfig::default()
    };
    assert!(validate_remote_config(&eq_conflict).is_err());
}

#[tokio::test]
async fn confirmed_full_access_holds_global_admission_until_downgrade() {
    let ws = TempWorkspace::new("full_access");
    let other = TempWorkspace::new("other");
    let app = App::new();
    let plugin = Arc::new(RemoteToolsPlugin::new());
    app.plugin(
        plugin.clone(),
        json!({
            "workspace_root": ws.path(),
            "worker_path": env!("CARGO_BIN_EXE_elfin-tools-worker"),
            "shell_env_allowlist": ["PATH", "SystemRoot", "WINDIR", "PATHEXT"]
        }),
    )
    .await
    .unwrap();
    let svc = plugin.service().unwrap();
    let full = svc.configure_access(true, false, true).await.unwrap();
    svc.confirm_receipt(full).unwrap();
    assert!(svc.config().host_full_access);
    assert!(WorkspaceLease::exclusive(other.path()).is_err());

    let restricted = svc.configure_access(true, false, false).await.unwrap();
    svc.confirm_receipt(restricted).unwrap();
    assert_eq!(full.worker_gen, restricted.worker_gen);
    assert!(!svc.config().host_full_access);
    WorkspaceLease::exclusive(other.path()).expect("downgrade retained Full Access lease");
    assert!(WorkspaceLease::exclusive(ws.path()).is_err());
    app.close().await;
}

#[tokio::test]
async fn p2_search_files_respects_early_stop_and_depth() {
    let ws = TempWorkspace::new("search_p2");
    for i in 0..10 {
        std::fs::write(ws.path().join(format!("f{i}.txt")), "ok\n").expect("write file");
    }
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        max_search_results: 3,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "s1".into(),
                name: "search_files".into(),
                arguments: json!({ "max_results": 3 }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!out.is_error);
    let txt = out
        .content
        .iter()
        .filter_map(|c| match c {
            elfin_ir::UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(txt.contains("f0.txt"), "{txt}");
    assert!(txt.contains("truncated"), "{txt}");
}

struct TraceRecorder(Arc<Mutex<Vec<TraceRecord>>>);
impl TraceSink for TraceRecorder {
    fn record(&self, record: TraceRecord) {
        self.0.lock().unwrap().push(record);
    }
}

#[tokio::test]
async fn remote_tools_t3_streams_live_shell_deltas_and_records_variant_sha256() {
    let ws = TempWorkspace::new("t3_stream");
    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    app.set_trace_sink(Arc::new(TraceRecorder(Arc::clone(&traces))));

    app.plugin(
        Arc::new(RemoteToolsPlugin::new()),
        json!({
            "workspace_root": ws.path().to_string_lossy(),
            "worker_path": env!("CARGO_BIN_EXE_elfin-tools-worker"),
            "enable_shell": true,
            "eager_start": true
        }),
    )
    .await
    .expect("mount remote tools");

    let mut stream = elfin_contracts::ToolsContractClient::new(&app.root)
        .with_options(CallOptions::new().with_cancel(CancelToken::new()))
        .execute_stream(elfin_ir::ToolExecutionRequest {
            scope: None,
            tool_call_id: "tc-stream-1".to_string(),
            name: "shell".to_string(),
            arguments: json!({ "command": "echo hello-t3-stream" }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .expect("execute_stream");

    let mut deltas = Vec::new();
    let mut finals = Vec::new();
    while let Some(item) = stream.next().await.expect("stream chunk") {
        let frame: ToolStreamFrame = serde_json::from_value(item).expect("ToolStreamFrame");
        match frame {
            ToolStreamFrame::Delta { delta, .. } => deltas.push(delta),
            ToolStreamFrame::Final { output } => finals.push(output),
        }
    }

    assert_eq!(finals.len(), 1, "expected exactly 1 Final frame");
    assert!(!finals[0].is_error);
    let final_text = finals[0]
        .content
        .iter()
        .filter_map(|c| match c {
            elfin_ir::UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        final_text.contains("hello-t3-stream"),
        "final output missing marker: {final_text}"
    );
    assert!(
        !deltas.is_empty(),
        "expected at least one streamed ToolStreamFrame::Delta"
    );
    assert!(
        deltas.concat().contains("hello-t3-stream"),
        "streamed deltas missing marker: {deltas:?}"
    );

    let recs = traces.lock().unwrap().clone();
    assert!(
        recs.iter().any(|r| {
            r.name.as_ref() == "tools@1.execute_stream"
                && r.variant_sha256
                    .as_deref()
                    .is_some_and(|sha| sha.len() == 64)
        }),
        "expected variant_sha256 recorded on tools@1.execute_stream trace: {recs:?}"
    );
    app.close().await;
}

#[tokio::test]
async fn remote_tools_sandbox_policy_reports_truthful_caps_and_strict_fails_closed() {
    let ws = TempWorkspace::new("t3_sandbox");

    let app_adv = App::new();
    let adv_plugin = Arc::new(RemoteToolsPlugin::new());
    app_adv
        .plugin(
            Arc::clone(&adv_plugin) as Arc<dyn corin::core::Plugin>,
            json!({
                "workspace_root": ws.path().to_string_lossy(),
                "worker_path": env!("CARGO_BIN_EXE_elfin-tools-worker"),
                "eager_start": true,
                "sandbox_enforcement": "advisory",
                "sandbox_deny_privilege_escalation": true,
                "sandbox_deny_ui_access": true
            }),
        )
        .await
        .expect("advisory sandbox policy must mount");
    let svc = adv_plugin.service().expect("resolve RemoteToolsService");
    let caps = svc
        .effective_sandbox_capabilities()
        .expect("capabilities reported after eager_start");
    assert!(caps.env_filtered);
    assert!(caps.process_tree_isolated);
    assert_eq!(caps.ui_isolated, cfg!(windows));
    assert_eq!(caps.no_new_privs, cfg!(target_os = "linux"));
    assert!(!caps.network_isolated);
    app_adv.close().await;

    let app_strict = App::new();
    let err = app_strict
        .plugin(
            Arc::new(RemoteToolsPlugin::new()),
            json!({
                "workspace_root": ws.path().to_string_lossy(),
                "worker_path": env!("CARGO_BIN_EXE_elfin-tools-worker"),
                "eager_start": true,
                "sandbox_enforcement": "strict",
                "sandbox_deny_network": true
            }),
        )
        .await
        .err()
        .expect("strict deny_network without custom launcher must fail closed");
    assert!(
        err.to_string().contains("process.sandbox_unsupported")
            || err.to_string().contains("network_isolated"),
        "unexpected strict sandbox error: {err}"
    );
    app_strict.close().await;
}

#[tokio::test]
async fn p2_remote_shell_inherit_all_env_does_not_disable_worker_env_isolation() {
    let ws = TempWorkspace::new("worker_env_decouple");
    let app = App::new();
    let plugin = Arc::new(RemoteToolsPlugin::new());
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn corin::core::Plugin>,
        json!({
            "workspace_root": ws.path().to_string_lossy(),
            "worker_path": env!("CARGO_BIN_EXE_elfin-tools-worker"),
            "eager_start": true,
            "enable_shell": true,
            "shell_inherit_all_env": true
        }),
    )
    .await
    .expect("mount remote tools with shell_inherit_all_env=true");
    let svc = plugin.service().expect("resolve RemoteToolsService");
    let caps = svc
        .effective_sandbox_capabilities()
        .expect("capabilities reported after eager_start");
    assert!(
        caps.env_filtered,
        "worker process must keep env_filtered=true unless worker_inherit_all_env is explicitly set"
    );
    app.close().await;
}
