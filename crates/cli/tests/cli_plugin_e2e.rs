use corin::core::{
    to_error_payload, App, BoxFuture, CallInterceptor, CallInvocation, CallOptions, CancelToken,
    Config, InterceptDecision, Plugin, TraceRecord, TraceSink,
};
use corin::ErrorPayload;
use elfin_cli::{
    editor::PromptOutcome, CliPlugin, CliService, PermissionMode, ShellToggleFn,
    TerminalApprovalProvider, TerminalIo, CLI_SERVICE_KEY,
};

fn shell_toggle_for(fiber: Arc<corin::core::Fiber>) -> Option<ShellToggleFn> {
    let f: ShellToggleFn = Arc::new(move || {
        let fiber = Arc::clone(&fiber);
        Box::pin(async move {
            let mut cfg = fiber.config();
            let current = cfg
                .get("enable_shell")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let next = !current;
            if let Some(obj) = cfg.as_object_mut() {
                obj.insert("enable_shell".to_string(), json!(next));
            } else {
                cfg = json!({ "enable_shell": next });
            }
            fiber.update(cfg).await.map_err(|e| e.to_string())?;
            Ok(next)
        })
    });
    Some(f)
}
use elfin_contracts::EngineContractClient;
use elfin_engine::{EnginePlugin, RunStatus, ENGINE_SERVICE_KEY};
use elfin_permission::ApprovalPlugin;
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeEntry, TapeReplayTransport,
};
use elfin_tools::ToolsPlugin;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct MockTerminalIo {
    tty: bool,
    inputs: Mutex<VecDeque<String>>,
    out: Mutex<String>,
    err: Mutex<String>,
}

impl MockTerminalIo {
    fn new(tty: bool, lines: &[&str]) -> Self {
        Self {
            tty,
            inputs: Mutex::new(lines.iter().map(|s| format!("{s}\n")).collect()),
            out: Mutex::new(String::new()),
            err: Mutex::new(String::new()),
        }
    }
}

impl TerminalIo for MockTerminalIo {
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

    fn read_line(&self, cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        let next = if cancel.is_cancelled() {
            Err("cancelled".to_string())
        } else {
            Ok(self.inputs.lock().unwrap().pop_front())
        };
        Box::pin(async move { next })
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

fn openai_text_tape(text: &str, input_tok: u64, output_tok: u64) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-1",
            "choices": [{
                "index": 0,
                "delta": { "content": text },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": input_tok,
                "completion_tokens": output_tok,
                "total_tokens": input_tok + output_tok
            }
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn openai_tool_call_tape(id: &str, name: &str, args: &str) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-tool",
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "id": id,
                        "type": "function",
                        "function": { "name": name, "arguments": args }
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": { "prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30 }
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn mock_provider_cfg() -> Value {
    json!({
        "providers": {
            "mock": {
                "api": "openai-completions",
                "base_url": "http://mock.local/v1",
                "api_key": "mock-key"
            }
        },
        "models": {
            "mock-chat": {
                "id": "mock-chat",
                "provider": "mock",
                "max_tokens": 1024
            }
        },
        "default_model": "mock-chat"
    })
}

#[tokio::test]
async fn cli_plugin_validates_config_and_requires_engine_dependency() {
    let plugin = CliPlugin::new();
    assert_eq!(plugin.name(), "elfin-cli");
    assert!(plugin
        .inject()
        .0
        .iter()
        .any(|(k, _)| k.as_ref() == ENGINE_SERVICE_KEY));
    assert_eq!(plugin.provision(), vec![CLI_SERVICE_KEY]);

    let bad_cfg = json!({ "unknown_field": true });
    assert!(plugin.validate(bad_cfg).is_err());

    let app = App::new();
    let _ = app.plugin(Arc::new(CliPlugin::new()), json!({})).await;
    assert!(
        CliService::of(&app.root).is_err(),
        "cli@1 must not be provided without engine@1"
    );
    app.close().await;
}

#[tokio::test]
async fn cli_service_headless_scripted_cli_tui_and_json_modes() {
    for (mode_str, json_output, tty) in [
        ("cli", false, false),
        ("tui", false, true),
        ("headless", true, false),
    ] {
        let transport = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "pong", 11, 7,
        )]));
        let io = Arc::new(MockTerminalIo::new(tty, &[]));

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(transport)),
            mock_provider_cfg(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "default_model": "mock-chat", "approval_mode": "allow_all" }),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
            json!({
                "mode": mode_str,
                "model": "mock-chat",
                "json_output": json_output,
                "color": false
            }),
        )
        .await
        .unwrap();

        let cli = CliService::of(&app.root).unwrap();
        let summary = cli.run_scripted(&["ping".to_string()], false).await;
        assert_eq!(summary.status, Some(RunStatus::Completed));
        assert_eq!(summary.exit_code, 0);
        assert_eq!(summary.assistant_text, "pong");

        let out = io.out.lock().unwrap().clone();
        if json_output {
            let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
            assert!(!lines.is_empty(), "json mode should emit NDJSON lines");
            for line in lines {
                let parsed: Value = serde_json::from_str(line).expect("valid NDJSON line");
                assert_eq!(parsed["v"], 1);
            }
        } else {
            assert!(out.contains("pong"), "expected assistant output in {out}");
        }
        app.close().await;
    }
}

#[tokio::test]
async fn silent_background_poll_repaints_before_exit_and_preserves_the_final_answer() {
    let ws = std::env::temp_dir().join(format!("elfin_cli_poll_{}", std::process::id()));
    std::fs::create_dir_all(&ws).unwrap();
    #[cfg(windows)]
    let command = "ping -n 5 127.0.0.1 >nul";
    #[cfg(unix)]
    let command = "sleep 4";
    let transport = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_call_tape(
            "start",
            "proc_start",
            &json!({"command": command}).to_string(),
        ),
        openai_tool_call_tape(
            "wait",
            "proc_poll",
            &json!({
                "proc_id": "proc_1", "wait_for_exit": true, "wait_ms": 60_000
            })
            .to_string(),
        ),
        openai_text_tape("poll completed", 10, 5),
    ]));
    let io = Arc::new(MockTerminalIo::new(true, &[]));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.to_string_lossy(), "enable_shell": true
        }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "default_model": "mock-chat", "approval_mode": "allow_all"
        }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(CliPlugin::with_io(io.clone())),
        json!({
            "mode": "tui", "model": "mock-chat", "color": false
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    let summary = cli
        .run_scripted(&["wait for the process".to_owned()], false)
        .await;
    app.close().await;
    let _ = std::fs::remove_dir(&ws);

    let out = io.out.lock().unwrap().clone();
    assert_eq!(summary.assistant_text, "poll completed", "{out:?}");
    let (live, after) = out
        .split_once(") exited(0)")
        .unwrap_or_else(|| panic!("{out:?}"));
    assert!(
        live.contains(&format!("proc_1 (`{command}`) running")),
        "{live:?}"
    );
    assert!(
        live.matches("Check proc_1").count() >= 3 || live.matches("查询进程 proc_1").count() >= 3,
        "{live:?}"
    );
    assert!(
        live.contains("running 2s ago")
            || live.contains("running 3s ago")
            || live.contains("2s 前仍运行")
            || live.contains("3s 前仍运行"),
        "{live:?}"
    );
    assert!(after.contains("no new output"), "{after:?}");
    assert!(
        !after.contains("Check proc_1") && !after.contains("查询进程 proc_1"),
        "{after:?}"
    );
}

#[tokio::test]
async fn cli_service_interactive_repl_commands_and_approval_flow() {
    let ws = std::env::temp_dir().join(format!(
        "elfin_cli_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&ws).unwrap();
    let target_file = ws.join("note.txt");
    std::fs::write(&target_file, "before\n").unwrap();

    let read_args = json!({ "path": "note.txt" }).to_string();
    let edit_args = json!({
        "path": "note.txt",
        "old_text": "before",
        "new_text": "after"
    })
    .to_string();
    let transport = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_call_tape("tc-0", "read_file", &read_args),
        openai_tool_call_tape("tc-1", "edit_file", &edit_args),
        openai_text_tape("denied ok", 10, 5),
        openai_tool_call_tape("tc-2", "edit_file", &edit_args),
        openai_text_tape("approved ok", 10, 5),
    ]));

    let io = Arc::new(MockTerminalIo::new(
        true,
        &[
            "/help",
            "/help all",
            "/stats",
            "/model mock-chat",
            "/thinking",
            "/mode cli",
            "/mode tui",
            "/sessions",
            "try edit 1",
            "n",
            "try edit 2",
            "y",
            "/exit",
        ],
    ));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({ "workspace_root": ws.to_string_lossy(), "enable_shell": false }),
    )
    .await
    .unwrap();

    let io_for_approval: Arc<dyn TerminalIo> = Arc::clone(&io) as Arc<dyn TerminalIo>;
    app.plugin(
        Arc::new(ApprovalPlugin::new(Arc::new(
            TerminalApprovalProvider::new(io_for_approval),
        ))),
        Value::Null,
    )
    .await
    .unwrap();

    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat", "approval_mode": "fail_closed_writes" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
        json!({
            "mode": "tui",
            "model": "mock-chat",
            "color": false,
            "workspace_label": "."
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    let code = cli.run_interactive(false).await;
    assert_eq!(code, 0);

    let out = io.out.lock().unwrap().clone();
    assert!(out.contains("/help all"));
    assert!(out.contains("Slash commands:"));
    assert!(
        out.contains("Turns 0  ·  In 0  ·  Out 0") || out.contains("轮次 0  ·  输入 0  ·  输出 0")
    );
    assert!(out.contains("denied ok"));
    assert!(out.contains("approved ok"));

    let content = std::fs::read_to_string(&target_file).unwrap();
    assert_eq!(content, "after\n");

    app.close().await;
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn cli_service_settings_hot_updates_provider_and_persists_settings_json() {
    let dir = std::env::temp_dir().join(format!(
        "elfin_cli_settings_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let settings_path = dir.join("settings.json");

    let transport = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
        "hot settings ok",
        12,
        6,
    )]));
    let io = Arc::new(MockTerminalIo::new(
        true,
        &[
            "/settings base_url http://mock2.local/v1",
            "/settings api_key sk-test-secret-123456",
            "/settings model custom-flash",
            "/settings show",
            "hello",
            "/exit",
        ],
    ));

    let app = App::new();
    let provider_plugin = Arc::new(ProviderPlugin::with_transport(transport));
    let mut initial = mock_provider_cfg();
    initial["ca_cert_path"] = json!("host-transport.pem");
    let provider_fiber = app
        .plugin(Arc::clone(&provider_plugin) as Arc<dyn Plugin>, initial)
        .await
        .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat", "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(
            CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)
                .with_provider_config_updater(Some(elfin_cli::app::provider_settings_updater(
                    Arc::clone(&provider_fiber),
                ))),
        ),
        json!({
            "mode": "tui",
            "model": "mock-chat",
            "color": false,
            "settings_path": settings_path.to_string_lossy(),
            "provider": "deepseek",
            "base_url": "http://mock.local/v1"
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    let code = cli.run_interactive(false).await;
    assert_eq!(code, 0);
    assert_eq!(
        provider_fiber.config()["ca_cert_path"],
        "host-transport.pem"
    );

    let out = io.out.lock().unwrap().clone();
    assert!(
        !out.contains("sk-test-secret-123456"),
        "raw api_key must never appear in terminal output: {out}"
    );
    assert!(
        out.contains("****3456") && !out.contains("sk-te"),
        "redacted api_key expected in output without exposing prefix: {out}"
    );
    assert!(
        out.contains("hot settings ok"),
        "prompt after /settings must succeed: {out}"
    );

    let saved_raw = std::fs::read_to_string(&settings_path).expect("settings.json persisted");
    let saved_json: Value = serde_json::from_str(&saved_raw).expect("valid settings.json");
    assert_eq!(saved_json["base_url"], "http://mock2.local/v1");
    assert_eq!(saved_json["api_key"], "sk-test-secret-123456");
    assert_eq!(saved_json["model"], "custom-flash");

    let provider = provider_plugin.service().unwrap();
    let models = provider.list_models();
    let (_, custom) = models
        .iter()
        .find(|(alias, _)| alias == "custom-flash")
        .expect("custom-flash registered in live ProviderService");
    assert_eq!(custom.base_url, "http://mock2.local/v1");

    app.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_service_interrupt_watch_cancels_active_turn_and_keeps_repl_alive() {
    struct InterruptMockIo {
        inputs: Mutex<VecDeque<String>>,
        out: Mutex<String>,
        err: Mutex<String>,
        turn_idx: AtomicUsize,
    }

    impl InterruptMockIo {
        fn new(lines: &[&str]) -> Self {
            Self {
                inputs: Mutex::new(lines.iter().map(|s| format!("{s}\n")).collect()),
                out: Mutex::new(String::new()),
                err: Mutex::new(String::new()),
                turn_idx: AtomicUsize::new(0),
            }
        }
    }

    impl TerminalIo for InterruptMockIo {
        fn is_tty(&self) -> bool {
            true
        }
        fn write_out(&self, text: &str) {
            self.out.lock().unwrap().push_str(text);
        }
        fn write_err(&self, text: &str) {
            self.err.lock().unwrap().push_str(text);
        }
        fn flush(&self) {}
        fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            let next = Ok(self.inputs.lock().unwrap().pop_front());
            Box::pin(async move { next })
        }
        fn watch_interrupt(&self, cancel: CancelToken, _stop: Arc<AtomicBool>) -> BoxFuture<()> {
            let idx = self.turn_idx.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if idx == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                    cancel.cancel();
                }
            })
        }
    }

    struct SlowFirstTransport {
        inner: TapeReplayTransport,
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl HttpTransport for SlowFirstTransport {
        async fn send(&self, request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            self.inner.send(request).await
        }
    }

    let transport = Arc::new(SlowFirstTransport {
        inner: TapeReplayTransport::new(vec![openai_text_tape("second turn ok", 10, 4)]),
        calls: AtomicUsize::new(0),
    });
    let io = Arc::new(InterruptMockIo::new(&[
        "first slow prompt",
        "second prompt",
        "/exit",
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat", "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
        json!({ "mode": "tui", "model": "mock-chat", "color": false }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    let code = cli.run_interactive(false).await;
    assert_eq!(code, 0);

    let out = io.out.lock().unwrap().clone();
    assert!(
        out.contains("[cancelled]") || out.contains("■ 已停止"),
        "expected cancelled turn: {out}"
    );
    assert!(
        out.contains("second turn ok"),
        "expected REPL to stay alive after cancellation: {out}"
    );
    app.close().await;
}

#[tokio::test]
async fn cli_service_shift_tab_cycles_permission_mode_and_auto_approves() {
    struct CycleMockIo {
        outcomes: Mutex<VecDeque<PromptOutcome>>,
        out: Mutex<String>,
        err: Mutex<String>,
    }

    impl TerminalIo for CycleMockIo {
        fn is_tty(&self) -> bool {
            true
        }
        fn write_out(&self, text: &str) {
            self.out.lock().unwrap().push_str(text);
        }
        fn write_err(&self, text: &str) {
            self.err.lock().unwrap().push_str(text);
        }
        fn flush(&self) {}
        fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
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
            let next = self
                .outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(PromptOutcome::Eof);
            Box::pin(async move { Ok(next) })
        }
    }

    let io = Arc::new(CycleMockIo {
        outcomes: Mutex::new(VecDeque::from([
            PromptOutcome::CyclePermissionMode, // auto -> accept-edits
            PromptOutcome::CyclePermissionMode, // accept-edits -> bypass-permissions
            PromptOutcome::CyclePermissionMode, // bypass-permissions -> auto
            PromptOutcome::Submit("/permissions rules".to_string()),
            PromptOutcome::Submit("/permissions clear".to_string()),
            PromptOutcome::Submit("/permissions rules".to_string()),
            PromptOutcome::Submit("/permissions bypass".to_string()),
            PromptOutcome::Submit("/exit".to_string()),
        ])),
        out: Mutex::new(String::new()),
        err: Mutex::new(String::new()),
    });
    let transport = Arc::new(TapeReplayTransport::new(Vec::new()));
    let audit_path = std::env::temp_dir().join(format!(
        "elfin_cli_perm_audit_{}_{}.jsonl",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&audit_path);

    let app = App::new();
    corin::core::set_method_allow_list_for(
        &app,
        Some(elfin_permission::build_default_method_allow_list()),
    );
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    let perm_plugin = Arc::new(elfin_permission::PermissionPlugin::new());
    app.plugin(
        Arc::clone(&perm_plugin) as Arc<dyn Plugin>,
        json!({
            "mode": "auto",
            "audit_jsonl_path": audit_path.to_string_lossy(),
        }),
    )
    .await
    .unwrap();
    elfin_contracts::PermissionContractClient::new(&app.root)
        .grant_rule(elfin_ir::GrantRuleRequest {
            session_id: Some("default".to_string()),
            rule: elfin_ir::PermissionRule {
                id: "suggest.shell.prefix.cargo".to_string(),
                effect: elfin_ir::PermissionRuleEffect::Allow,
                scope: elfin_ir::PermissionScope::Session,
                tool_pattern: "shell".to_string(),
                path_glob: None,
                command_prefix: Some("cargo test".to_string()),
                source_pattern: None,
                domain_glob: None,
                reason: Some("session test rule".to_string()),
            },
        })
        .await
        .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat", "approval_mode": "fail_closed_writes" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
        json!({ "mode": "tui", "model": "mock-chat", "color": false }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    let code = cli.run_interactive(false).await;
    assert_eq!(code, 0);
    assert_eq!(perm_plugin.mode(), Some(PermissionMode::BypassPermissions));

    let out = io.out.lock().unwrap().clone();
    assert!(
        out.contains("approval auto") || out.contains("审批 auto"),
        "{out}"
    );
    assert!(out.contains("permission mode -> accept-edits"), "{out}");
    assert!(
        out.contains("permission mode -> bypass-permissions"),
        "{out}"
    );
    assert!(out.contains("permission mode -> auto"), "{out}");
    assert!(
        out.contains("suggest.shell.prefix.cargo") && out.contains("prefix=`cargo test`"),
        "expected /permissions rules to display active session rule: {out}"
    );
    assert!(
        out.contains("Audit log:") && out.contains("dropped=0, write_errors=0"),
        "expected /permissions rules to display audit status: {out}"
    );
    assert!(
        out.contains("cleared session permission rules for `default`"),
        "expected /permissions clear to revoke session rules: {out}"
    );
    assert!(
        out.contains("Active rules: none"),
        "expected cleared session rules to disappear: {out}"
    );
    app.close().await;
    let _ = std::fs::remove_file(&audit_path);
}

#[tokio::test]
async fn cli_service_default_unbounded_budget_completes_multi_turn_run() {
    let ws = std::env::temp_dir().join(format!(
        "elfin_cli_unbounded_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("note.txt"), "hello unbounded\n").unwrap();

    let read_args = json!({ "path": "note.txt" }).to_string();
    let transport = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_call_tape("tc-b1", "read_file", &read_args),
        openai_tool_call_tape("tc-b2", "read_file", &read_args),
        openai_text_tape("completed without budget stop", 15, 5),
    ]));
    let io = Arc::new(MockTerminalIo::new(true, &["inspect note", "/exit"]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({ "workspace_root": ws.to_string_lossy(), "enable_shell": false }),
    )
    .await
    .unwrap();
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({
            "default_model": "mock-chat",
            "approval_mode": "allow_all"
        }),
    )
    .await
    .unwrap();
    let engine = engine_plugin.service().unwrap();
    assert_eq!(engine.config().default_budget.max_turns, None);
    assert_eq!(engine.config().default_budget.max_tool_calls, None);

    app.plugin(
        Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
        json!({ "mode": "tui", "model": "mock-chat", "color": false }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    let code = cli.run_interactive(false).await;
    assert_eq!(code, 0);

    let out = io.out.lock().unwrap().clone();
    assert!(!out.contains("[budget checkpoint]"), "{out}");
    assert!(!out.contains("[budget exceeded"), "{out}");
    assert!(out.contains("completed without budget stop"), "{out}");

    app.close().await;
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn cli_json_mode_settings_commands_keep_stdout_pure_ndjson() {
    let io = Arc::new(MockTerminalIo::new(
        false,
        &[
            "/settings show",
            "/settings menu",
            "/settings setup",
            "/exit",
        ],
    ));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![]),
        ))),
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
            "mode": "headless",
            "json_output": true,
            "model": "mock-chat",
            "provider": "deepseek",
            "base_url": "https://user:secret@mock.local/v1?token=abc"
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);

    let stdout = io.out.lock().unwrap().clone();
    assert!(
        stdout.trim().is_empty(),
        "json mode stdout must not contain plain settings text: {stdout}"
    );
    let stderr = io.err.lock().unwrap().clone();
    assert!(stderr.contains("\"cli_settings\""), "{stderr}");
    assert!(stderr.contains("\"cli_error\""), "{stderr}");
    assert!(!stderr.contains("secret"), "{stderr}");
    assert!(!stderr.contains("token=abc"), "{stderr}");
    app.close().await;
}

#[tokio::test]
async fn cli_explicit_runtime_api_key_survives_model_switch_without_persisting() {
    struct HeaderCaptureTransport {
        seen_auth: Mutex<Vec<String>>,
    }
    #[async_trait::async_trait]
    impl HttpTransport for HeaderCaptureTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            self.seen_auth.lock().unwrap().push(auth);
            let body = format!(
                "data: {}\n\ndata: [DONE]\n\n",
                json!({
                    "id": "c1",
                    "choices": [{
                        "index": 0,
                        "delta": { "content": "ok" },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2 }
                })
            );
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_string(), "text/event-stream".to_string());
            Ok(HttpResponse {
                status: 200,
                headers,
                body: Box::pin(futures_util::stream::iter(vec![Ok(bytes::Bytes::from(
                    body,
                ))])),
            })
        }
    }

    let dir =
        std::env::temp_dir().join(format!("elfin_cli_runtime_key_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let settings_path = dir.join("settings.json");
    std::fs::write(
        &settings_path,
        r#"{"provider":"deepseek","api_key":"sk-saved-disk-key"}"#,
    )
    .unwrap();

    let transport = Arc::new(HeaderCaptureTransport {
        seen_auth: Mutex::new(Vec::new()),
    });
    let io = Arc::new(MockTerminalIo::new(
        false,
        &["/model deepseek-reasoner", "hello", "/exit"],
    ));

    let app = App::new();
    let provider_plugin = Arc::new(ProviderPlugin::with_transport(transport.clone()));
    let provider_fiber = app
        .plugin(
            Arc::clone(&provider_plugin) as Arc<dyn Plugin>,
            json!({
                "providers": {
                    "deepseek": {
                        "api": "openai-completions",
                        "base_url": "http://mock.local/v1",
                        "api_key": "sk-cli-only"
                    }
                },
                "models": {
                    "deepseek-flash": { "id": "deepseek-flash", "provider": "deepseek" },
                    "deepseek-reasoner": { "id": "deepseek-reasoner", "provider": "deepseek" }
                },
                "default_model": "deepseek-flash"
            }),
        )
        .await
        .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "deepseek-flash" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(
            CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)
                .with_runtime_api_key(Some("sk-cli-only".to_string()))
                .with_provider_config_updater(Some(elfin_cli::app::provider_settings_updater(
                    provider_fiber,
                ))),
        ),
        json!({
            "mode": "cli",
            "model": "deepseek-flash",
            "provider": "deepseek",
            "base_url": "http://mock.local/v1",
            "settings_path": settings_path.to_string_lossy(),
            "color": false
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);

    let auths = transport.seen_auth.lock().unwrap().clone();
    assert_eq!(auths, vec!["Bearer sk-cli-only"]);

    let disk_raw = std::fs::read_to_string(&settings_path).unwrap();
    assert!(!disk_raw.contains("sk-cli-only"), "{disk_raw}");
    assert!(disk_raw.contains("deepseek-reasoner"), "{disk_raw}");

    app.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn missing_runtime_key_blocks_requests_without_consuming_shell_attachment() {
    let io = Arc::new(MockTerminalIo::new(
        false,
        &[
            "!echo batch-one-attachment",
            "blocked-turn",
            "/settings api_key local-fixture",
            "after-repair",
            "/exit",
        ],
    ));
    let transport = Arc::new(TapeReplayTransport::new(vec![openai_text_tape("ok", 1, 1)]));
    let app = App::new();
    let fiber = app
        .plugin(
            Arc::new(ProviderPlugin::with_transport(transport.clone())),
            mock_provider_cfg(),
        )
        .await
        .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({"default_model":"mock-chat"}),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(CliPlugin::with_io(io.clone())
        .with_runtime_api_key(Some("${ELFIN_BATCH1_UNSET_E6D34F}".into()))
        .with_provider_config_updater(Some(elfin_cli::app::provider_settings_updater(fiber)))),
        json!({"mode":"cli","model":"mock-chat","provider":"deepseek","base_url":"http://mock.local/v1","color":false})).await.unwrap();
    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);
    let requests = transport.captured_requests();
    assert_eq!(requests.len(), 1);
    let body = &requests[0].2;
    assert!(
        body.contains("batch-one-attachment")
            && body.contains("after-repair")
            && !body.contains("blocked-turn"),
        "{body}"
    );
    assert!(io.err.lock().unwrap().contains("ELFIN_BATCH1_UNSET_E6D34F"));
    app.close().await;
}

#[tokio::test]
async fn cli_settings_persist_failure_rolls_back_provider_config() {
    check_settings_rollback(false).await;
}

#[cfg(windows)]
#[tokio::test]
async fn cli_settings_replace_failure_rolls_back_provider_config() {
    check_settings_rollback(true).await;
}

async fn check_settings_rollback(write_failure: bool) {
    let dir = std::env::temp_dir().join(format!(
        "elfin_cli_rollback_e2e_{}_{write_failure}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let blocker_dir = dir.join("settings.json");
    std::fs::create_dir_all(&dir).unwrap();
    // Allow the locked read but deny replacement of the destination on Windows.
    #[cfg(windows)]
    let held = if write_failure {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::write(&blocker_dir, "{}").unwrap();
        Some(
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&blocker_dir)
                .unwrap(),
        )
    } else {
        None
    };
    if !write_failure {
        std::fs::create_dir_all(&blocker_dir).unwrap();
    }

    let io = Arc::new(MockTerminalIo::new(
        false,
        &[
            "/model deepseek-reasoner",
            "/settings base_url https://user:secret@proxy.local/v1?token=1",
            "/reasoning high",
            "/reasoning",
            "/settings show",
            "/exit",
        ],
    ));

    let app = App::new();
    let provider_plugin = Arc::new(ProviderPlugin::with_transport(Arc::new(
        TapeReplayTransport::new(vec![]),
    )));
    let provider_fiber = app
        .plugin(
            Arc::clone(&provider_plugin) as Arc<dyn Plugin>,
            json!({
                "providers": {
                    "deepseek": {
                        "api": "openai-completions",
                        "base_url": "http://mock.local/v1",
                        "api_key": "sk-mock"
                    }
                },
                "models": {
                    "deepseek-flash": { "id": "deepseek-flash", "provider": "deepseek" }
                },
                "default_model": "deepseek-flash"
            }),
        )
        .await
        .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "deepseek-flash" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(
            CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)
                .with_runtime_api_key(Some("runtime-rollback-9988".to_string()))
                .with_provider_config_updater(Some(elfin_cli::app::provider_settings_updater(
                    provider_fiber,
                ))),
        ),
        json!({
            "mode": "cli",
            "model": "deepseek-flash",
            "provider": "deepseek",
            "base_url": "http://mock.local/v1",
            "settings_path": blocker_dir.to_string_lossy(),
            "color": false
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);

    let provider = provider_plugin.service().unwrap();
    let rolled_back = provider
        .resolve_model(&elfin_provider::ModelRef::Alias(
            "deepseek-flash".to_string(),
        ))
        .unwrap();
    assert_eq!(
        rolled_back.base_url, "http://mock.local/v1",
        "provider config must roll back on settings persistence failure"
    );
    let out = io.out.lock().unwrap().clone();
    assert!(
        out.contains("****9988") && out.contains("reasoning effort: default"),
        "{out}"
    );
    assert!(!out.contains("origin changed"), "{out}");
    let err = io.err.lock().unwrap().clone();
    let expected = if write_failure {
        "failed to replace settings"
    } else {
        "failed to read settings"
    };
    assert!(err.contains(expected), "{err}");
    #[cfg(windows)]
    drop(held);

    app.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_scripted_cancel_emits_run_cancelled_ndjson_event() {
    struct HangingTransport;
    #[async_trait::async_trait]
    impl HttpTransport for HangingTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: Box::pin(futures_util::stream::empty()),
            })
        }
    }

    let io = Arc::new(MockTerminalIo::new(false, &[]));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(HangingTransport))),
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
            "mode": "headless",
            "json_output": true,
            "model": "mock-chat"
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        cancel_bg.cancel();
    });

    let summary = cli
        .run_scripted_with_cancel(&["hello".to_string()], false, cancel)
        .await;
    assert_eq!(summary.exit_code, 130);
    assert_eq!(summary.status, Some(RunStatus::Cancelled));

    let stdout = io.out.lock().unwrap().clone();
    let mut saw_cancelled = false;
    for line in stdout.lines() {
        let v: Value = serde_json::from_str(line).expect("every stdout line must be valid JSON");
        if v.get("event")
            .and_then(|e| e.get("type"))
            .and_then(Value::as_str)
            == Some("run_cancelled")
        {
            saw_cancelled = true;
        }
    }
    assert!(saw_cancelled, "expected run_cancelled in NDJSON: {stdout}");
    app.close().await;
}

#[tokio::test]
async fn cli_settings_provider_switch_clears_credentials_and_redacts_base_url() {
    let dir = std::env::temp_dir().join(format!(
        "elfin_cli_provider_redact_e2e_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let settings_path = dir.join("settings.json");

    let io = Arc::new(MockTerminalIo::new(
        false,
        &[
            "/settings api_key sk-deepseek-secret",
            "/settings base_url https://user:pw@proxy.local/v1?token=abc",
            "/settings show",
            "/settings provider openai",
            "/settings show",
            "/exit",
        ],
    ));

    let app = App::new();
    let provider_plugin = Arc::new(ProviderPlugin::with_transport(Arc::new(
        TapeReplayTransport::new(vec![]),
    )));
    let provider_fiber = app
        .plugin(
            Arc::clone(&provider_plugin) as Arc<dyn Plugin>,
            json!({
                "providers": {
                    "deepseek": {
                        "api": "openai-completions",
                        "base_url": "http://mock.local/v1",
                        "api_key": "sk-mock"
                    }
                },
                "models": {
                    "deepseek-flash": { "id": "deepseek-flash", "provider": "deepseek" }
                },
                "default_model": "deepseek-flash"
            }),
        )
        .await
        .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "deepseek-flash" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(
            CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)
                .with_provider_config_updater(Some(elfin_cli::app::provider_settings_updater(
                    provider_fiber,
                ))),
        ),
        json!({
            "mode": "cli",
            "model": "deepseek-flash",
            "provider": "deepseek",
            "base_url": "http://mock.local/v1",
            "settings_path": settings_path.to_string_lossy(),
            "color": false
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);

    let out = io.out.lock().unwrap().clone();
    assert!(!out.contains("pw@"), "password leaked in output: {out}");
    assert!(!out.contains("token=abc"), "query leaked in output: {out}");
    assert!(
        out.contains("https://[REDACTED]@proxy.local/v1?[REDACTED]"),
        "{out}"
    );

    let saved: elfin_cli::CliSettings =
        serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(saved.provider.as_deref(), Some("openai"));
    assert_eq!(saved.api_key, None);
    assert_eq!(saved.api_key_env, None);
    assert_eq!(saved.model.as_deref(), Some("gpt-4o"));

    app.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_slash_switch_compact_shell_and_reasoning_work_end_to_end() {
    let dir = std::env::temp_dir().join(format!("elfin_cli_e_opt_2_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let io = Arc::new(MockTerminalIo::new(
        false,
        &[
            "/reasoning high",
            "/shell",
            "/compact",
            "/switch sess-b",
            "/exit",
        ],
    ));

    let app = App::new();
    let provider_plugin = Arc::new(ProviderPlugin::with_transport(Arc::new(
        TapeReplayTransport::new(vec![]),
    )));
    let provider_fiber = app
        .plugin(
            Arc::clone(&provider_plugin) as Arc<dyn Plugin>,
            mock_provider_cfg(),
        )
        .await
        .unwrap();
    let tools_plugin = Arc::new(ToolsPlugin::new());
    let tools_fiber = app
        .plugin(
            Arc::clone(&tools_plugin) as Arc<dyn Plugin>,
            json!({ "workspace_root": dir.to_string_lossy(), "enable_shell": false }),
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
        Arc::new(
            CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)
                .with_provider_config_updater(Some(elfin_cli::app::provider_settings_updater(
                    provider_fiber,
                )))
                .with_shell_toggle(shell_toggle_for(tools_fiber)),
        ),
        json!({
            "mode": "cli",
            "model": "mock-chat",
            "color": false
        }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);

    let out = io.out.lock().unwrap().clone();
    assert!(out.contains("reasoning effort -> high"), "{out}");
    assert!(out.contains("shell tool enabled"), "{out}");
    assert!(out.contains("is empty"), "{out}");
    assert!(out.contains("switched session -> `sess-b`"), "{out}");

    app.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

struct EngineTraceCollector(Arc<Mutex<Vec<TraceRecord>>>);

impl TraceSink for EngineTraceCollector {
    fn record(&self, record: TraceRecord) {
        self.0.lock().unwrap().push(record);
    }
}

struct EngineCallRecorder {
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

impl CallInterceptor for EngineCallRecorder {
    fn name(&self) -> &str {
        "engine-test-recorder"
    }

    fn before_call(
        &self,
        call: CallInvocation,
        args: Config,
        _cancel: CancelToken,
    ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
        let seen = Arc::clone(&self.seen);
        Box::pin(async move {
            seen.lock()
                .unwrap()
                .push((call.service.to_string(), call.method.to_string()));
            Ok(InterceptDecision::AllowWithArgs(args))
        })
    }
}

#[tokio::test]
async fn typed_client_governs_cli_run_stream_compact_and_pre_cancel() {
    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    assert!(app.set_trace_sink(Arc::new(EngineTraceCollector(Arc::clone(&traces)))));
    let intercepted = Arc::new(Mutex::new(Vec::new()));
    let _interceptor = app.add_call_interceptor(Arc::new(EngineCallRecorder {
        seen: Arc::clone(&intercepted),
    }));
    let authorized = Arc::new(Mutex::new(Vec::new()));
    let authorized_hook = Arc::clone(&authorized);
    app.set_call_auth_hook(Some(Arc::new(move |_caller, service, method| {
        authorized_hook
            .lock()
            .unwrap()
            .push((service.to_string(), method.to_string()));
        Ok(())
    })));

    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![openai_text_tape("typed pong", 3, 2)]),
        ))),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat", "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();
    let io = Arc::new(MockTerminalIo::new(false, &[]));
    app.plugin(
        Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
        json!({ "mode": "cli", "model": "mock-chat", "color": false }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    let summary = cli.run_scripted(&["typed ping".to_string()], false).await;
    assert_eq!(summary.status, Some(RunStatus::Completed), "{summary:?}");
    assert_eq!(summary.assistant_text, "typed pong");

    io.inputs
        .lock()
        .unwrap()
        .extend(["/compact\n".to_string(), "/exit\n".to_string()]);
    assert_eq!(cli.run_interactive(false).await, 0);
    assert!(io.out.lock().unwrap().contains("already compact"));

    for method in ["run_stream", "compact_session"] {
        assert!(
            intercepted
                .lock()
                .unwrap()
                .iter()
                .any(|(service, seen_method)| service == "engine@1" && seen_method == method),
            "CLI bypassed governed engine.{method}: {:?}",
            intercepted.lock().unwrap()
        );
        assert!(
            authorized
                .lock()
                .unwrap()
                .iter()
                .any(|(service, seen_method)| service == "engine@1" && seen_method == method),
            "auth hook did not observe CLI engine.{method}"
        );
        assert!(
            traces
                .lock()
                .unwrap()
                .iter()
                .any(|trace| trace.name.starts_with("engine")
                    && trace.name.ends_with(&format!(".{method}"))),
            "trace did not observe CLI engine.{method}: {:?}",
            traces.lock().unwrap()
        );
    }

    let err = EngineContractClient::new(&app.root)
        .with_options(CallOptions::new().with_cancel(CancelToken::already_cancelled()))
        .compact_session(elfin_ir::SessionRequest {
            session_id: "default".to_string(),
        })
        .await
        .unwrap_err();
    let payload = to_error_payload(err.as_ref());
    assert_eq!(payload.code, "host_cancel");
    assert_eq!(payload.category, "cancel");
    assert_eq!(payload.certainty, "not_executed");

    let err = EngineContractClient::new(&app.root)
        .with_options(CallOptions::new().with_cancel(CancelToken::already_cancelled()))
        .run_stream(elfin_ir::RunRequest::user_text(
            "default",
            "must not execute",
        ))
        .err()
        .expect("pre-cancelled run_stream must be rejected before startup");
    let payload = to_error_payload(err.as_ref());
    assert_eq!(payload.code, "host_cancel");
    assert_eq!(payload.category, "cancel");
    assert_eq!(payload.certainty, "not_executed");

    app.close().await;
}

#[tokio::test]
async fn recoverable_micro_compact_spills_to_session_and_recovers_via_read_artifact_under_rbac() {
    let dir = std::env::temp_dir().join(format!(
        "elfin_phase3_artifact_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sess_dir = dir.join("sessions");

    let app = App::new();
    corin::core::set_method_allow_list_for(
        &app,
        Some(elfin_permission::build_default_method_allow_list()),
    );
    app.plugin(
        Arc::new(elfin_session::SessionPlugin::new()),
        json!({
            "data_dir": sess_dir.to_string_lossy(),
            "fsync": false
        }),
    )
    .await
    .expect("mount session@1");
    app.plugin(
        Arc::new(elfin_context::ContextPlugin::new()),
        json!({
            "soft_prune_tokens": 200,
            "hard_compact_tokens": 50_000,
            "keep_recent_tool_results": 1,
            "keep_recent_messages": 4,
            "folded_result_min_bytes": 256,
            "auto_summarize": false
        }),
    )
    .await
    .expect("mount context@1");
    app.plugin(
        Arc::new(elfin_tools::ToolsPlugin::new()),
        json!({
            "workspace_root": dir.to_string_lossy(),
            "enable_write": false,
            "enable_shell": false
        }),
    )
    .await
    .expect("mount tools@1");

    // 1. tools@1::list exposes read_artifact automatically when session@1 is mounted.
    let tools = elfin_contracts::ToolsContractClient::new(&app.root)
        .list()
        .await
        .expect("tools list");
    assert!(
        tools
            .iter()
            .any(|t| t.definition.name == "read_artifact" && t.read_only && t.parallel_safe),
        "expected read_only parallel_safe read_artifact tool"
    );

    // 2. context@1::prepare folds the old ToolResult, spills it to session@1::put_artifact
    //    under L1 MethodAllowList, and embeds `-> artifact: art_<16hex>` in the marker.
    let original_payload = "SENSITIVE_DIAGNOSTIC_LOG_LINE_".repeat(30);
    let make_asst_tc = |id: &str, name: &str, args: serde_json::Value, ts: u64| {
        elfin_ir::Message::Assistant(elfin_ir::AssistantMessage {
            content: vec![elfin_ir::ContentBlock::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: args,
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: false,
            }],
            api: elfin_ir::Api::OpenAiCompletions,
            provider: "mock".to_string(),
            model: "mock-chat".to_string(),
            response_id: None,
            usage: elfin_ir::Usage::default(),
            stop_reason: elfin_ir::StopReason::ToolUse,
            error_message: None,
            timestamp: ts,
        })
    };
    let msgs = vec![
        elfin_ir::Message::user_text("inspect logs"),
        make_asst_tc("tc_1", "read_file", json!({"path": "a.log"}), 1),
        elfin_ir::Message::ToolResult(elfin_ir::ToolResultMessage {
            check: None,
            error_kind: None,
            tool_call_id: "tc_1".to_string(),
            tool_name: "read_file".to_string(),
            content: vec![elfin_ir::UserContent::text(original_payload.clone())],
            context_blocks: Vec::new(),
            skill: None,
            file_reads: Vec::new(),
            is_error: false,
            timestamp: 1,
        }),
        make_asst_tc("tc_2", "read_file", json!({"path": "b.log"}), 2),
        elfin_ir::Message::ToolResult(elfin_ir::ToolResultMessage {
            check: None,
            error_kind: None,
            tool_call_id: "tc_2".to_string(),
            tool_name: "read_file".to_string(),
            content: vec![elfin_ir::UserContent::text("RECENT_LOG_".repeat(30))],
            context_blocks: Vec::new(),
            skill: None,
            file_reads: Vec::new(),
            is_error: false,
            timestamp: 2,
        }),
    ];

    let prep = elfin_contracts::ContextContractClient::new(&app.root)
        .prepare(elfin_ir::ContextPrepareRequest {
            session_id: "e2e-art-sess".to_string(),
            run_id: "r1".to_string(),
            turn: 1,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: None,
            messages: msgs.clone(),
            compaction_checkpoint: None,
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .expect("context prepare");
    let folded_text = match &prep.context.messages[2] {
        elfin_ir::Message::ToolResult(tr) => match &tr.content[0] {
            elfin_ir::UserContent::Text { text } => text.clone(),
            other => panic!("expected text, got {other:?}"),
        },
        other => panic!("expected ToolResult, got {other:?}"),
    };
    let expected_id = elfin_ir::compute_artifact_id("read_file", &original_payload);
    assert!(
        folded_text.contains(&format!("-> artifact: {expected_id}")),
        "folded marker must contain artifact pointer `{expected_id}`, got: {folded_text}"
    );

    // 3. Subsequent turn with saved checkpoint produces byte-identical frozen prefix!
    let mut msgs_turn2 = msgs;
    msgs_turn2.push(elfin_ir::Message::user_text("read the artifact"));
    let prep2 = elfin_contracts::ContextContractClient::new(&app.root)
        .prepare(elfin_ir::ContextPrepareRequest {
            session_id: "e2e-art-sess".to_string(),
            run_id: "r1".to_string(),
            turn: 2,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: None,
            messages: msgs_turn2,
            compaction_checkpoint: prep.new_checkpoint.clone(),
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .expect("context prepare turn 2");
    assert_eq!(
        prep2.context.messages[..prep.context.messages.len()],
        prep.context.messages[..],
        "folded artifact pointer prefix must stay byte-identical across turns"
    );

    // 4. tools@1::execute("read_artifact") recovers the exact original payload under L1 RBAC!
    let out = elfin_contracts::ToolsContractClient::new(&app.root)
        .execute(elfin_ir::ToolExecutionRequest {
            scope: None,
            tool_call_id: "tc_read_art".to_string(),
            name: "read_artifact".to_string(),
            arguments: json!({ "artifact_id": expected_id }),
            timeout_ms: None,
            session_id: Some("e2e-art-sess".to_string()),
            run_id: Some("r1".to_string()),
        })
        .await
        .expect("read_artifact execute");
    assert!(!out.is_error, "read_artifact returned error: {out:?}");
    let recovered = match &out.content[0] {
        elfin_ir::UserContent::Text { text } => text.as_str(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(recovered, original_payload);

    app.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn composite_tools_plugin_exposes_and_executes_read_artifact_under_l1_rbac() {
    let dir = std::env::temp_dir().join(format!(
        "elfin_phase3_composite_art_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sess_dir = dir.join("sessions");

    let app = App::new();
    corin::core::set_method_allow_list_for(
        &app,
        Some(elfin_permission::build_default_method_allow_list()),
    );
    app.plugin(
        Arc::new(elfin_session::SessionPlugin::new()),
        json!({
            "data_dir": sess_dir.to_string_lossy(),
            "fsync": false
        }),
    )
    .await
    .expect("mount session@1");

    // Pre-constructed local ToolsService (exactly as cli/src/app.rs builds for MCP + local).
    let local = Arc::new(
        elfin_tools::ToolsService::new(elfin_tools::ToolsPluginConfig {
            workspace_root: Some(dir.to_string_lossy().into_owned()),
            enable_write: false,
            enable_shell: false,
            ..Default::default()
        })
        .expect("init local tools"),
    );
    app.plugin(
        Arc::new(elfin_tools::CompositeToolsPlugin::new(vec![]).with_local_service(local)),
        json!(null),
    )
    .await
    .expect("mount composite tools@1");

    let put = elfin_contracts::SessionContractClient::new(&app.root)
        .put_artifact(elfin_ir::SessionPutArtifactRequest {
            session_id: "comp-art-sess".to_string(),
            tool_name: "read_file".to_string(),
            content: "composite-artifact-body".to_string(),
        })
        .await
        .expect("put_artifact");

    let tools = elfin_contracts::ToolsContractClient::new(&app.root)
        .list()
        .await
        .expect("composite tools list");
    assert!(
        tools.iter().any(|t| t.definition.name == "read_artifact"),
        "CompositeToolsPlugin must expose read_artifact when session@1 is mounted"
    );

    let out = elfin_contracts::ToolsContractClient::new(&app.root)
        .execute(elfin_ir::ToolExecutionRequest {
            scope: None,
            tool_call_id: "tc_comp_art".to_string(),
            name: "read_artifact".to_string(),
            arguments: json!({ "artifact_id": put.artifact_id }),
            timeout_ms: None,
            session_id: Some("comp-art-sess".to_string()),
            run_id: Some("r1".to_string()),
        })
        .await
        .expect("composite read_artifact execute");
    assert!(!out.is_error, "read_artifact failed: {out:?}");
    let recovered = match &out.content[0] {
        elfin_ir::UserContent::Text { text } => text.as_str(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(recovered, "composite-artifact-body");

    app.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_tui_new_clears_screen_redraws_banner_and_isolates_context() {
    let transport = Arc::new(TapeReplayTransport::new(vec![
        openai_text_tape("first session reply", 10, 5),
        openai_text_tape("second session reply", 8, 4),
    ]));
    let io = Arc::new(MockTerminalIo::new(
        true,
        &["remember alpha", "/new fresh-2", "fresh prompt", "/exit"],
    ));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        mock_provider_cfg(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "mock-chat", "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
        json!({ "mode": "tui", "model": "mock-chat", "color": false }),
    )
    .await
    .unwrap();

    let cli = CliService::of(&app.root).unwrap();
    assert_eq!(cli.run_interactive(false).await, 0);

    let out = io.out.lock().unwrap().clone();
    assert!(
        out.contains("\x1b[2J\x1b[H"),
        "/new in TUI mode must clear the viewport and redraw banner: {out}"
    );
    assert!(
        out.matches("Elfin  v").count() >= 2
            && (out.contains("new session -> `fresh-2` (fresh context)")
                || out.contains("已新建会话 fresh-2")),
        "refreshed TUI banner and notice for fresh-2 expected: {out}"
    );

    let engine = elfin_contracts::EngineContractClient::new(&app.root);
    let old_sess = engine
        .get_session(elfin_ir::SessionRequest {
            session_id: "default".to_string(),
        })
        .await
        .unwrap();
    let new_sess = engine
        .get_session(elfin_ir::SessionRequest {
            session_id: "fresh-2".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(old_sess.messages.len(), 2);
    assert_eq!(new_sess.messages.len(), 2);

    app.close().await;
}
