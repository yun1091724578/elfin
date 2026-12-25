//! Self-audit class-level security regression tests for `elfin-cli`:
//! - N3: Startup banner & `/settings show` custom CA cert + source visibility
//! - M3: `!cmd` redacts secrets in attached `cmd` & `output`, notifies user, and scrubs `history.jsonl`
//! - L2: `history.jsonl` and `trace.jsonl` created via `elfin-fs` private append (`0o600` on Unix)
//! - N6: Default `~/.elfin/mcp_pins.json` wiring & rejection of workspace-contained host-state paths

use corin::core::{App, BoxFuture, CancelToken};
use elfin_cli::app::prepare_mcp_servers_with_pin_store;
use elfin_cli::editor::{append_history_sync, load_history_sync, PromptOutcome};
use elfin_cli::render::{HeaderState, Renderer};
use elfin_cli::trust::trust_workspace_sync;
use elfin_cli::{CaCertSource, CliArgs, CliPlugin, CliService, ResolvedUiMode, TerminalIo};
use elfin_engine::EnginePlugin;
use elfin_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use elfin_tools::McpServerConfig;
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "elfin_cli_sec_audit_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct ScriptedIo {
    tty: bool,
    inputs: Mutex<VecDeque<String>>,
    out: Mutex<String>,
    err: Mutex<String>,
}

impl ScriptedIo {
    fn new(tty: bool, lines: &[&str]) -> Self {
        Self {
            tty,
            inputs: Mutex::new(lines.iter().map(|s| format!("{s}\n")).collect()),
            out: Mutex::new(String::new()),
            err: Mutex::new(String::new()),
        }
    }
}

impl TerminalIo for ScriptedIo {
    fn is_tty(&self) -> bool {
        self.tty
    }

    fn write_out(&self, text: &str) {
        self.out.lock().unwrap().push_str(text);
    }

    fn write_err(&self, text: &str) {
        self.err.lock().unwrap().push_str(text);
    }

    fn flush(&self) {}

    fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        let next = self.inputs.lock().unwrap().pop_front();
        Box::pin(async move { Ok(next) })
    }

    fn read_prompt(
        &self,
        _prompt_prefix: &str,
        _mode_hint: &str,
        _history: &[String],
        _slash_cmds: &[(&'static str, &'static str)],
        _workspace_files: &[String],
        _cancel: CancelToken,
    ) -> BoxFuture<Result<PromptOutcome, String>> {
        let next = self.inputs.lock().unwrap().pop_front();
        Box::pin(async move {
            match next {
                Some(line) => Ok(PromptOutcome::Submit(line)),
                None => Ok(PromptOutcome::Eof),
            }
        })
    }
}

fn mock_provider_cfg() -> serde_json::Value {
    json!({
        "default_model": "mock-chat",
        "providers": {
            "mock": {
                "api": "openai-completions",
                "base_url": "https://mock.local/v1",
                "api_key": "test-key"
            }
        },
        "models": {
            "mock-chat": {
                "provider": "mock",
                "id": "mock-chat",
                "context_window": 32000,
                "max_tokens": 4096
            }
        }
    })
}

fn openai_text_tape(text: &str) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-sec",
            "choices": [{
                "index": 0,
                "delta": { "content": text },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 4,
                "total_tokens": 14
            }
        })
    );
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    TapeEntry {
        url: "https://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers,
        chunks: vec![f1.into_bytes(), b"data: [DONE]\n\n".to_vec()],
        send_error: None,
        stream_error: None,
    }
}

#[test]
fn n3_startup_banner_surfaces_custom_ca_cert_and_source_in_cli_and_tui_modes() {
    for mode in [ResolvedUiMode::Cli, ResolvedUiMode::Tui] {
        let io = Arc::new(ScriptedIo::new(false, &[]));
        let renderer = Renderer::new(
            Arc::clone(&io) as Arc<dyn TerminalIo>,
            mode,
            false,
            false,
            false,
        );
        let header = HeaderState {
            model: "gpt-4o".to_string(),
            session_id: "s-ca".to_string(),
            mode,
            workspace: Some("/work/repo".to_string()),
            isolated_tools: false,
            read_only: false,
            permission_mode: None,
            sandbox_status: elfin_ir::SandboxStatusReport::unconfined(),
            sandbox_proxy_summary: None,
            ca_cert: Some((
                "/etc/ssl/corp-mitm\x1b[31m.pem".to_string(),
                CaCertSource::SslCertFileEnv,
            )),
            total_turns: 0,
            total_in: 0,
            total_out: 0,
            total_cache_read: 0,
        };
        renderer.render_banner(&header);
        let out = io.out.lock().unwrap().clone();
        assert!(
            out.contains("/etc/ssl/corp-mitm.pem"),
            "banner ({mode}) must show sanitized custom CA path: {out}"
        );
        assert!(
            out.contains("SSL_CERT_FILE"),
            "banner ({mode}) must show custom CA provenance: {out}"
        );
        assert!(
            !out.contains("\x1b[31m"),
            "banner ({mode}) must strip ANSI escape from CA path: {out:?}"
        );
    }
}

#[tokio::test]
async fn n3_settings_show_displays_active_ca_cert_and_source_in_text_and_json() {
    // 1. CLI text mode with explicit --ca-cert shows path + (--ca-cert) in both banner & /settings show.
    let io_cli = Arc::new(ScriptedIo::new(false, &["/settings show", "/exit"]));
    let app = App::new();
    let replay = Arc::new(TapeReplayTransport::new(Vec::new()));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(CliPlugin::with_io(
            Arc::clone(&io_cli) as Arc<dyn TerminalIo>
        )),
        json!({
            "mode": "cli",
            "model": "mock-chat",
            "ca_cert_path": "/corp/proxy-root.pem",
            "color": false
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);
    app.close().await;

    let out = io_cli.out.lock().unwrap().clone();
    assert!(
        out.contains("[tls] custom CA: /corp/proxy-root.pem (source: --ca-cert)"),
        "startup banner must display active CA cert and source: {out}"
    );
    assert!(
        out.contains("ca_cert:  /corp/proxy-root.pem (--ca-cert)"),
        "/settings show must display active CA cert and source: {out}"
    );

    // 2. JSON mode emits structured `ca_cert` and `ca_cert_source` fields.
    let io_json = Arc::new(ScriptedIo::new(false, &["/settings show", "/exit"]));
    let app2 = App::new();
    app2.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(Vec::new()),
        ))),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app2.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat" }),
    )
    .await
    .unwrap();
    app2.plugin(
        Arc::new(CliPlugin::with_io(
            Arc::clone(&io_json) as Arc<dyn TerminalIo>
        )),
        json!({
            "mode": "cli",
            "json_output": true,
            "model": "mock-chat",
            "ca_cert_path": "/corp/proxy-root.pem"
        }),
    )
    .await
    .unwrap();

    let cli2 = CliService::of(&app2.root).unwrap();
    assert_eq!(cli2.run_interactive(false).await, 0);
    app2.close().await;

    let err_json = io_json.err.lock().unwrap().clone();
    let parsed: serde_json::Value =
        serde_json::from_str(err_json.trim()).expect("valid JSON settings line");
    assert_eq!(parsed["type"], "cli_settings");
    assert_eq!(parsed["ca_cert"], "/corp/proxy-root.pem");
    assert_eq!(parsed["ca_cert_source"], "--ca-cert");
}

#[tokio::test]
async fn m3_local_shell_attachment_redacts_secrets_before_sending_to_llm() {
    let secret = "sk-proj-1234567890abcdef123456";
    let shell_cmd = format!("!echo API_KEY={secret}");
    let io = Arc::new(ScriptedIo::new(
        false,
        &[&shell_cmd, "summarize the output", "/exit"],
    ));
    let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape("done")]));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&replay) as Arc<dyn elfin_provider::HttpTransport>
        )),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
        json!({
            "mode": "cli",
            "model": "mock-chat",
            "workspace_label": ".",
            "color": false
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);
    app.close().await;

    let captured = replay.captured_requests();
    assert_eq!(captured.len(), 1, "expected exactly 1 provider turn");
    let (_, _, req_body) = &captured[0];
    assert!(
        req_body.contains("[Local shell output]"),
        "expected attached local shell prefix in request body: {req_body}"
    );
    assert!(
        !req_body.contains(secret),
        "raw secret from `!cmd` or its output must NEVER be sent to provider: {req_body}"
    );
    assert!(
        req_body.contains("REDACTED"),
        "attached local shell context must carry redaction placeholder: {req_body}"
    );

    let out = io.out.lock().unwrap().clone();
    assert!(
        out.contains("secrets redacted before attaching to next turn"),
        "user must be notified when secrets are redacted before attaching: {out}"
    );
}

#[test]
fn m3_and_l2_history_jsonl_scrubs_secrets_and_uses_private_permissions() {
    let dir = unique_temp_dir("history");
    let history_path = dir.join("nested").join("history.jsonl");

    append_history_sync(
        &history_path,
        "!export OPENAI_API_KEY=sk-proj-9876543210fedcba987654",
    );
    append_history_sync(&history_path, "explain borrow checker");

    let raw = std::fs::read_to_string(&history_path).expect("history.jsonl written");
    assert!(
        !raw.contains("sk-proj-9876543210fedcba987654"),
        "raw secret must never be persisted in history.jsonl: {raw}"
    );
    assert!(raw.contains("REDACTED"), "expected redaction marker: {raw}");

    let loaded = load_history_sync(&history_path);
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[1], "explain borrow checker");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = std::fs::metadata(&history_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        let dir_mode = std::fs::metadata(history_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn l2_trace_jsonl_uses_private_append_via_elfin_fs() {
    let dir = unique_temp_dir("trace");
    let trace_path = dir.join("logs").join("trace.jsonl");
    let io: Arc<dyn TerminalIo> = Arc::new(ScriptedIo::new(false, &[]));
    let args = CliArgs {
        workspace: None,
        no_hooks: true,
        no_skills: true,
        trace_jsonl: Some(trace_path.to_string_lossy().into_owned()),
        ..CliArgs::default()
    };
    let app = elfin_cli::bootstrap_app_with_trust(&args, io, None)
        .await
        .expect("bootstrap trace");
    app.close().await;

    assert!(trace_path.is_file(), "trace.jsonl must be created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = std::fs::metadata(&trace_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        let dir_mode = std::fs::metadata(trace_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn n6_mcp_pin_store_defaults_outside_workspace_and_rejects_in_workspace_host_state() {
    let root = unique_temp_dir("n6_host_state");
    let ws = root.join("untrusted_repo");
    let host_home = root.join("host_elfin");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&host_home).unwrap();

    let io = Arc::new(ScriptedIo::new(false, &[]));
    let io_dyn: Arc<dyn TerminalIo> = Arc::clone(&io) as Arc<dyn TerminalIo>;
    let default_pin = host_home.join("mcp_pins.json");

    // 1. Default pin_store_path outside workspace is automatically populated on MCP servers.
    let base_srv = McpServerConfig {
        name: "docs".to_string(),
        command: "docs-mcp".to_string(),
        ..McpServerConfig::default()
    };
    let prepared = prepare_mcp_servers_with_pin_store(
        std::slice::from_ref(&base_srv),
        Some(&default_pin),
        Some(&ws),
        &io_dyn,
    )
    .expect("external default pin_store_path must be accepted");
    assert_eq!(
        prepared[0].pin_store_path.as_deref(),
        Some(default_pin.to_string_lossy().as_ref())
    );

    // 2. Explicit pin_store_path inside workspace MUST be rejected.
    let evil_srv = McpServerConfig {
        pin_store_path: Some(ws.join("mcp_pins.json").to_string_lossy().into_owned()),
        ..base_srv.clone()
    };
    let err = prepare_mcp_servers_with_pin_store(
        std::slice::from_ref(&evil_srv),
        Some(&default_pin),
        Some(&ws),
        &io_dyn,
    )
    .expect_err("explicit pin_store_path inside workspace must be rejected");
    assert!(
        err.contains("must not resolve inside workspace"),
        "unexpected error: {err}"
    );

    // 3. Default pin_store_path that falls inside workspace is skipped with a warning (fail-closed).
    let ws_default_pin = ws.join(".elfin").join("mcp_pins.json");
    let skipped =
        prepare_mcp_servers_with_pin_store(&[base_srv], Some(&ws_default_pin), Some(&ws), &io_dyn)
            .expect("in-workspace default pin_store_path should skip with warning");
    assert_eq!(skipped[0].pin_store_path, None);
    assert!(
        io.err.lock().unwrap().contains("[mcp warning]"),
        "expected warning when skipping workspace-contained default pin store"
    );

    // 4. bootstrap_app rejects workspace-contained settings_path AND MCP pin_store_path.
    let bad_settings_args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        no_hooks: true,
        no_skills: true,
        settings_path: Some(ws.join("settings.json").to_string_lossy().into_owned()),
        ..CliArgs::default()
    };
    let settings_err =
        match elfin_cli::bootstrap_app_with_trust(&bad_settings_args, Arc::clone(&io_dyn), None)
            .await
        {
            Ok(app) => {
                app.close().await;
                panic!("workspace-contained settings_path must fail bootstrap");
            }
            Err(err) => err,
        };
    assert!(
        settings_err.contains("settings_path") && settings_err.contains("inside workspace"),
        "unexpected settings_path error: {settings_err}"
    );

    let bad_mcp_args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        no_hooks: true,
        no_skills: true,
        mcp_servers: vec![evil_srv],
        ..CliArgs::default()
    };
    let mcp_err =
        match elfin_cli::bootstrap_app_with_trust(&bad_mcp_args, Arc::clone(&io_dyn), None).await {
            Ok(app) => {
                app.close().await;
                panic!("workspace-contained MCP pin_store_path must fail bootstrap");
            }
            Err(err) => err,
        };
    assert!(
        mcp_err.contains("pin_store_path") && mcp_err.contains("inside workspace"),
        "unexpected mcp pin_store_path error: {mcp_err}"
    );

    // 5. Spoofed trust.json inside workspace is caught by validate_host_state_path_outside_workspace.
    let spoofed_trust = ws.join(".elfin").join("trust.json");
    trust_workspace_sync(&spoofed_trust, &ws).expect("seed spoofed trust file");
    assert!(
        elfin_cli::validate_host_state_path_outside_workspace(
            "trust_path",
            &spoofed_trust,
            Some(&ws),
        )
        .is_err(),
        "spoofed trust.json inside workspace must be rejected"
    );

    let _ = std::fs::remove_dir_all(&root);
}
