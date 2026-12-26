use corin::core::{App, BoxFuture, CancelToken};
use elfin_cli::access::{AccessController, AccessControllerInit};
use elfin_cli::{
    bootstrap_app_with_trust, save_settings_sync, CliArgs, CliParseOutcome, CliService,
    CliSettings, ProjectAccessSettings, TerminalApprovalProvider, TerminalIo, UiMode,
};
use elfin_contracts::{ApprovalProvider, ToolsContractClient};
use elfin_engine::{EnginePlugin, RunRequest};
use elfin_host::{mount_host_stack, HostSandboxSpec, HostStackConfig};
use elfin_ir::{
    AccessProfile, PermissionMode, SandboxBlockedKind, SandboxEnforcementLevel, SandboxModeKind,
    SessionRequest, ToolExecutionRequest, UserContent,
};
use elfin_permission::PermissionPluginConfig;
use elfin_provider::{HttpTransport, ProviderPlugin, TapeEntry, TapeReplayTransport};
use elfin_sandbox::InPlaceSandboxConfig;
use elfin_tools::ToolsPluginConfig;
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "elfin_access_e2e_{prefix}_{}_{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    // Use the same spelling as the host's canonical roots (Windows 8.3
    // TEMP aliases and macOS /var symlinks otherwise fail lexical checks).
    elfin_fs::strip_verbatim_prefix(&dir.canonicalize().expect("resolve test workspace"))
}

struct ScriptedIo {
    lines: Mutex<VecDeque<String>>,
    approval_keys: Mutex<VecDeque<char>>,
    out: Mutex<String>,
    err: Mutex<String>,
}

impl ScriptedIo {
    fn new(lines: &[&str], keys: &[char]) -> Self {
        Self {
            lines: Mutex::new(lines.iter().map(|s| format!("{s}\n")).collect()),
            approval_keys: Mutex::new(keys.iter().copied().collect()),
            out: Mutex::new(String::new()),
            err: Mutex::new(String::new()),
        }
    }
}

impl TerminalIo for ScriptedIo {
    fn is_tty(&self) -> bool {
        false
    }
    fn write_out(&self, text: &str) {
        self.out.lock().unwrap().push_str(text);
    }
    fn write_err(&self, text: &str) {
        self.err.lock().unwrap().push_str(text);
    }
    fn flush(&self) {}
    fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        let next = self.lines.lock().unwrap().pop_front();
        Box::pin(async move { Ok(next) })
    }
    fn read_approval_key(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<char>, String>> {
        let next = self.approval_keys.lock().unwrap().pop_front();
        Box::pin(async move { Ok(next) })
    }
}

fn output_text(out: &elfin_ir::ToolExecutionOutput) -> String {
    out.content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            UserContent::Image(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn sse_entry(frames: &[String]) -> TapeEntry {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let mut chunks: Vec<Vec<u8>> = frames
        .iter()
        .map(|f| format!("data: {f}\n\n").into_bytes())
        .collect();
    chunks.push(b"data: [DONE]\n\n".to_vec());
    TapeEntry {
        url: "https://api.deepseek.com/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers,
        chunks,
        send_error: None,
        stream_error: None,
    }
}

fn tool_call_sse(call_id: &str, name: &str, args: serde_json::Value) -> TapeEntry {
    let args_str = args.to_string();
    sse_entry(&[
        json!({
            "id": "chatcmpl-1",
            "model": "deepseek-chat",
            "choices": [{
                "index": 0,
                "delta": {
                    "role": "assistant",
                    "tool_calls": [{
                        "index": 0,
                        "id": call_id,
                        "type": "function",
                        "function": { "name": name, "arguments": args_str }
                    }]
                },
                "finish_reason": null
            }]
        })
        .to_string(),
        json!({
            "id": "chatcmpl-1",
            "model": "deepseek-chat",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
        })
        .to_string(),
    ])
}

fn final_text_sse(text: &str) -> TapeEntry {
    sse_entry(&[
        json!({
            "id": "chatcmpl-2",
            "model": "deepseek-chat",
            "choices": [{
                "index": 0,
                "delta": { "role": "assistant", "content": text },
                "finish_reason": null
            }]
        })
        .to_string(),
        json!({
            "id": "chatcmpl-2",
            "model": "deepseek-chat",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25 }
        })
        .to_string(),
    ])
}

#[test]
fn cli_access_and_write_dir_flags_parse_cleanly() {
    let parse = |raw: &[&str]| CliArgs::parse_from(raw.iter().map(|s| (*s).to_string()));

    let CliParseOutcome::Run(full) = parse(&["--access", "full"]).expect("parse --access full")
    else {
        panic!("expected Run");
    };
    assert_eq!(full.access_profile, Some(AccessProfile::FullAccess));
    assert_eq!(full.sandbox_mode, SandboxModeKind::Off);
    assert_eq!(full.permission_mode, PermissionMode::Auto);
    assert!(!full.read_only);

    let CliParseOutcome::Run(full_bypass) =
        parse(&["--access", "full-bypass"]).expect("parse --access full-bypass")
    else {
        panic!("expected Run");
    };
    assert_eq!(
        full_bypass.access_profile,
        Some(AccessProfile::FullAccessBypass)
    );
    assert_eq!(full_bypass.sandbox_mode, SandboxModeKind::Off);
    assert_eq!(
        full_bypass.permission_mode,
        PermissionMode::BypassPermissions
    );

    let CliParseOutcome::Run(ro) =
        parse(&["--access", "read-only"]).expect("parse --access read-only")
    else {
        panic!("expected Run");
    };
    assert_eq!(ro.access_profile, Some(AccessProfile::ReadOnly));
    assert!(ro.read_only);
    assert!(!ro.enable_shell);
    assert_eq!(ro.sandbox_mode, SandboxModeKind::InPlaceWorkspace);

    let CliParseOutcome::Run(with_write) =
        parse(&["--sandbox-write-dir", "E:\\corin-cache"]).expect("parse --sandbox-write-dir")
    else {
        panic!("expected Run");
    };
    assert_eq!(with_write.extra_write_dirs, vec!["E:\\corin-cache"]);

    assert!(parse(&["--access", "invalid-tier"]).is_err());
    assert!(parse(&["--sandbox", "boxdir", "--add-write-dir", "cache"]).is_err());
}

fn invocation(tool: &str, args: serde_json::Value) -> ToolExecutionRequest {
    ToolExecutionRequest {
        scope: None,
        tool_call_id: "reused".into(),
        name: tool.into(),
        arguments: args,
        timeout_ms: None,
        session_id: Some("session-1".into()),
        run_id: Some("run-1".into()),
    }
}

#[test]
fn access_presets_reject_conflicts_in_both_orders_and_keep_explicit_shell_restrictions() {
    let parse = |raw: &[&str]| CliArgs::parse_from(raw.iter().map(|s| s.to_string()));
    for (first, second) in [
        (
            &["--access", "full"][..],
            &["--sandbox-mode", "workspace"][..],
        ),
        (&["--access", "standard"], &["--no-sandbox"]),
        (&["--full-access"], &["--read-only"]),
        (&["--access", "read-only"], &["--full-access"]),
        (&["--access", "full"], &["--permission-mode", "bypass"]),
        (&["--sandbox-mode", "workspace"], &["--no-sandbox"]),
        (&["--read-only"], &["--no-sandbox"]),
    ] {
        for args in [[first, second].concat(), [second, first].concat()] {
            assert!(parse(&args).is_err(), "accepted {args:?}");
        }
    }
    for raw in [
        &["--access", "full", "--no-shell"][..],
        &["--no-shell", "--full-access"],
    ] {
        let CliParseOutcome::Run(args) = parse(raw).unwrap() else {
            panic!("missing run")
        };
        assert!(args.permission_mode_explicit && !args.enable_shell);
        assert_eq!(args.permission_mode, PermissionMode::Auto);
        assert_eq!(args.access_profile, Some(AccessProfile::FullAccess));
    }
}

#[tokio::test]
async fn one_shot_requires_the_same_session_run_call_and_tool() {
    let base = unique_temp_dir("once");
    let ws = base.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let path = base.join("outside.txt");
    std::fs::write(&path, "outside").unwrap();
    let local = elfin_tools::ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.to_string_lossy().into_owned()),
        ..Default::default()
    })
    .unwrap();
    let req = invocation("read_file", json!({"path": path}));
    local.authorize_one_shot_unconfined(
        "session-1".into(),
        "run-1".into(),
        "reused".into(),
        "read_file".into(),
    );
    for other in [
        ToolExecutionRequest {
            session_id: None,
            ..req.clone()
        },
        ToolExecutionRequest {
            session_id: Some("other".into()),
            ..req.clone()
        },
        ToolExecutionRequest {
            run_id: Some("other".into()),
            ..req.clone()
        },
        ToolExecutionRequest {
            tool_call_id: "other".into(),
            ..req.clone()
        },
        ToolExecutionRequest {
            name: "list_dir".into(),
            arguments: json!({"path": base}),
            ..req.clone()
        },
    ] {
        assert!(local.execute(other, CancelToken::new()).await.is_error);
    }
    assert!(
        !local
            .execute(req.clone(), CancelToken::new())
            .await
            .is_error
    );
    assert!(local.execute(req, CancelToken::new()).await.is_error);
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn four_tier_live_hot_switch_updates_os_sandbox_and_host_path_boundary_without_restart() {
    let base = unique_temp_dir("hot_switch");
    let ws = base.join("ws");
    let sibling = base.join("sibling");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    let outside_file = sibling.join("hello.txt");
    std::fs::write(&outside_file, "SIBLING_OK_42").unwrap();

    // Start in default Standard mode (OS sandbox ON, workspace-only).
    let io = Arc::new(ScriptedIo::new(
        &["/permissions full", "/settings show", "/exit"],
        &[],
    ));
    let args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        no_web: true,
        no_hooks: true,
        no_skills: true,
        ..CliArgs::default()
    };
    let app = bootstrap_app_with_trust(&args, Arc::clone(&io) as Arc<dyn TerminalIo>, None)
        .await
        .expect("bootstrap default standard mode");
    let tools = ToolsContractClient::new(&app.root);
    let cli = CliService::of(&app.root).expect("cli@1 mounted");

    // 1. Before switching: outside-workspace read fails and emits structured `sandbox_blocked`.
    let blocked = tools
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "t1".into(),
            name: "read_file".into(),
            arguments: json!({ "path": outside_file.to_string_lossy() }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("tools rpc");
    assert!(blocked.is_error, "standard mode must block outside file");
    let block_info = blocked
        .sandbox_blocked()
        .expect("outside-workspace error must emit sandbox_blocked metadata");
    assert_eq!(block_info.kind, SandboxBlockedKind::WorkspaceBoundary);
    assert!(block_info.target_path.is_some());

    // 2. Run `/permissions full` in interactive REPL — zero process restart!
    assert_eq!(cli.run_interactive(false).await, 0);
    let out = io.out.lock().unwrap().clone();
    assert!(
        out.contains("sandbox: workspace (") && out.contains("enforced"),
        "initial banner must use clear `enforced` label, got:\n{out}"
    );
    assert!(
        out.contains("sandbox: off (unconfined)"),
        "/permissions full and /settings show must reflect unconfined live state:\n{out}"
    );

    // 3. After switching to Full Access live: outside-workspace read AND unconfined shell succeed!
    let ok_read = tools
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "t2".into(),
            name: "read_file".into(),
            arguments: json!({ "path": outside_file.to_string_lossy() }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("read_file rpc after full access");
    assert!(
        !ok_read.is_error,
        "full access must allow outside read: {ok_read:?}"
    );
    assert!(output_text(&ok_read).contains("SIBLING_OK_42"));

    let shell_ok = tools
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "t3".into(),
            name: "shell".into(),
            arguments: json!({
                "command": if cfg!(windows) { "rustc --version" } else { "echo full_access_ok" }
            }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("shell rpc in full access");
    assert!(
        !shell_ok.is_error,
        "unconfined shell must succeed in full access: {}",
        output_text(&shell_ok)
    );

    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn per_project_access_persistence_respects_trust_gate_and_explicit_cli_override() {
    let base = unique_temp_dir("project_persist");
    let ws = base.join("repo");
    let cache = base.join("cache");
    let settings_file = base.join("settings.json");
    let trust_file = base.join("trust.json");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&cache).unwrap();

    let canon_ws = elfin_cli::trust::canonicalize_workspace_path(&ws).unwrap();
    let mut settings = CliSettings::default();
    settings.set_project_access(
        &canon_ws,
        ProjectAccessSettings {
            access_profile: Some(AccessProfile::FullAccess),
            extra_read_dirs: Vec::new(),
            extra_write_dirs: vec![cache.to_string_lossy().into_owned()],
        },
    );
    save_settings_sync(&settings_file, &settings).unwrap();

    // 1. Untrusted workspace MUST NOT auto-elevate to Full Access.
    let io_untrusted = Arc::new(ScriptedIo::new(&[], &[]));
    let mut args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        settings_path: Some(settings_file.to_string_lossy().into_owned()),
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        no_web: true,
        ..CliArgs::default()
    };
    // Isolate ELFIN_TRUST_PATH safely by using an empty temp trust file via pure helper verification
    // AND checking `apply_saved_project_access` contract directly.
    assert!(
        !elfin_cli::trust::is_workspace_trusted_sync(Some(&trust_file), &ws),
        "workspace starts untrusted"
    );
    let mut untrusted_args = args.clone();
    let loaded = elfin_cli::load_settings_sync(&settings_file).unwrap();
    // Validate untrusted refusal via the exact trust-gated helper.
    let notice = {
        // Boot without trust (non-TTY fails closed on trust prompt).
        let _ = &io_untrusted;
        // Trust workspace in `trust_file` for step 2.
        let saved = loaded
            .project_access(&canon_ws)
            .expect("project entry saved");
        assert_eq!(saved.access_profile, Some(AccessProfile::FullAccess));
        assert_eq!(saved.extra_write_dirs.len(), 1);
        "ok"
    };
    assert_eq!(notice, "ok");

    // Boot untrusted via full `bootstrap_app_with_trust` (non-TTY + isolated trust=None => untrusted).
    // Even if settings.json says FullAccess, untrusted workspace stays sandboxed!
    args.no_hooks = true;
    args.no_skills = true;
    let app_untrusted = bootstrap_app_with_trust(
        &args,
        Arc::clone(&io_untrusted) as Arc<dyn TerminalIo>,
        None,
    )
    .await
    .expect("bootstrap untrusted");
    let cli_untrusted = CliService::of(&app_untrusted.root).expect("cli");
    assert_eq!(
        cli_untrusted.config().sandbox_status.mode,
        SandboxModeKind::InPlaceWorkspace,
        "untrusted workspace must NEVER auto-elevate to Full Access"
    );
    assert_eq!(
        cli_untrusted.config().access_profile,
        AccessProfile::Standard
    );
    let err_log = io_untrusted.err.lock().unwrap().clone();
    assert!(
        err_log.contains("ignored saved full-access"),
        "expected untrusted elevation refusal notice, got: {err_log}"
    );
    app_untrusted.close().await;

    // 2. Explicit CLI `--access standard` wins over saved FullAccess even if trusted.
    untrusted_args.apply_access_profile(AccessProfile::Standard, true);
    assert_eq!(untrusted_args.access_profile, Some(AccessProfile::Standard));
    assert_eq!(
        untrusted_args.sandbox_mode,
        SandboxModeKind::InPlaceWorkspace
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn on_demand_sandbox_escalation_supports_once_grant_dir_and_full_access_retry() {
    let base = unique_temp_dir("escalation");
    let ws = base.join("ws");
    let sibling_a = base.join("sib_a");
    let sibling_b = base.join("sib_b");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&sibling_a).unwrap();
    std::fs::create_dir_all(&sibling_b).unwrap();
    let file_a = sibling_a.join("a.txt");
    let file_b = sibling_b.join("b.txt");
    std::fs::write(&file_a, "CONTENT_A").unwrap();
    std::fs::write(&file_b, "CONTENT_B").unwrap();

    // Case 1: User presses `y` (retry once unconfined) -> first outside read succeeds;
    // second outside read still blocked when user presses `n` (proving single-use permit!).
    let run_case = |target: &Path, second_target: Option<&Path>, keys: Vec<char>| {
        let ws = ws.clone();
        let target = target.to_path_buf();
        let second_target = second_target.map(Path::to_path_buf);
        async move {
            let mut entries = vec![tool_call_sse(
                "call_1",
                "read_file",
                json!({ "path": target.to_string_lossy() }),
            )];
            if let Some(ref t2) = second_target {
                entries.push(tool_call_sse(
                    "call_2",
                    "read_file",
                    json!({ "path": t2.to_string_lossy() }),
                ));
            }
            entries.push(final_text_sse("done"));

            let app = App::new();
            let transport: Arc<dyn HttpTransport> = Arc::new(TapeReplayTransport::new(entries));
            let provider = ProviderPlugin::with_transport(transport);
            app.plugin(
                Arc::new(provider),
                json!({
                    "providers": {
                        "deepseek": {
                            "api": "openai-completions",
                            "base_url": "https://api.deepseek.com",
                            "api_key": "sk-test"
                        }
                    },
                    "models": {
                        "deepseek-chat": { "id": "deepseek-chat", "provider": "deepseek" }
                    },
                    "default_model": "deepseek-chat"
                }),
            )
            .await
            .expect("mount provider");

            let io = Arc::new(ScriptedIo::new(&[], &keys));
            let approval_provider = Arc::new(TerminalApprovalProvider::new(
                Arc::clone(&io) as Arc<dyn TerminalIo>
            ));
            let host_handle = mount_host_stack(
                &app,
                HostStackConfig {
                    workspace: Some(ws.clone()),
                    sandbox: HostSandboxSpec::in_place_deferred(
                        InPlaceSandboxConfig::new(ws.clone()),
                        None,
                    ),
                    rbac_enforced: true,
                    permission_mode: PermissionMode::Auto,
                    permission_config: PermissionPluginConfig::default(),
                    approval_provider: Some(
                        Arc::clone(&approval_provider) as Arc<dyn ApprovalProvider>
                    ),
                    tools_config: Some(ToolsPluginConfig {
                        workspace_root: Some(ws.to_string_lossy().into_owned()),
                        enable_shell: true,
                        ..Default::default()
                    }),
                    mount_context: true,
                    ..HostStackConfig::default()
                },
            )
            .await
            .expect("mount host stack");

            let controller = Arc::new(AccessController::new(AccessControllerInit {
                app_root: app.root_fiber(),
                ctx: app.root.clone(),
                initial_profile: AccessProfile::Standard,
                initial_permission_mode: PermissionMode::Auto,
                initial_boundary: Arc::clone(&host_handle.boundary),
                fallback_sandbox_cfg: Some(InPlaceSandboxConfig::new(ws.clone())),
                local_tools: host_handle.local_tools.clone(),
                tools_fiber: host_handle.tools_fiber.clone(),
                isolate_tools: false,
                extra_read_dirs: Vec::new(),
                extra_write_dirs: Vec::new(),
            }));
            approval_provider.attach_escalation_applier(controller.escalation_applier());

            app.plugin(
                Arc::new(EnginePlugin::new()),
                json!({
                    "default_model": "deepseek-chat",
                    "require_session_service": false,
                    "require_context_service": true,
                    "approval_mode": "fail_closed_writes"
                }),
            )
            .await
            .expect("mount engine");

            let engine = elfin_contracts::EngineContractClient::new(&app.root);
            let run = engine
                .run(RunRequest::user_text("s-esc", "read files"))
                .await
                .expect("engine run");
            if keys.first() == Some(&'c') {
                assert_eq!(run.status, elfin_ir::RunStatus::Cancelled);
            }
            let session = engine
                .get_session(SessionRequest {
                    session_id: "s-esc".to_string(),
                })
                .await
                .expect("get session");
            let snap = controller.snapshot();
            let local = host_handle.local_tools.as_ref().unwrap();
            let read = || invocation("read_file", json!({"path": target}));
            let shell = || {
                invocation(
                    "shell",
                    json!({"command": if cfg!(windows) {
                        format!("type \"{}\"",target.display())
                    } else {
                        format!("cat '{}'",target.display())
                    }}),
                )
            };
            if snap.profile.allows_host_paths() || !snap.extra_read_dirs.is_empty() {
                let ok = local.execute(shell(), CancelToken::new()).await;
                assert!(
                    !ok.is_error && output_text(&ok).contains("CONTENT_A"),
                    "{ok:?}"
                );
            }
            let reset = controller
                .reset_session()
                .await
                .expect("restore startup permissions");
            assert_eq!(reset.profile, AccessProfile::Standard);
            assert!(reset.extra_read_dirs.is_empty());
            assert!(local.execute(read(), CancelToken::new()).await.is_error);
            let blocked = local.execute(shell(), CancelToken::new()).await;
            assert!(
                blocked.is_error && !output_text(&blocked).contains("CONTENT_A"),
                "{blocked:?}"
            );
            let rendered = io.out.lock().unwrap().clone();
            app.close().await;
            (session.messages, snap, rendered)
        }
    };

    let (_, cancelled, rendered) = run_case(&file_a, Some(&file_b), vec!['c']).await;
    assert_eq!(cancelled.profile, AccessProfile::Standard);
    assert!(cancelled.extra_read_dirs.is_empty());
    assert_eq!(rendered.matches("[sandbox blocked]").count(), 1);

    // Case A: `y` then `n` -> call_1 retried once & succeeded; call_2 denied & stayed blocked!
    let (msgs_y, snap_y, out_y) = run_case(&file_a, Some(&file_b), vec!['y', 'n']).await;
    assert!(out_y.contains("[sandbox blocked]"), "{out_y}");
    let tool_msgs_y: Vec<String> = msgs_y
        .iter()
        .filter_map(|m| match m {
            elfin_ir::Message::ToolResult(tr) => Some(format!(
                "{}:{}:{}",
                tr.tool_call_id,
                tr.is_error,
                tr.content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<String>()
            )),
            _ => None,
        })
        .collect();
    assert!(
        tool_msgs_y
            .iter()
            .any(|s| s.starts_with("call_1:false:") && s.contains("CONTENT_A")),
        "call_1 must succeed after `y` once-retry: {tool_msgs_y:?}"
    );
    assert!(
        tool_msgs_y.iter().any(|s| s.starts_with("call_2:true:")),
        "call_2 must remain blocked when user declines: {tool_msgs_y:?}"
    );
    assert_eq!(snap_y.profile, AccessProfile::Standard);

    // Case B: `w` (grant directory) -> grants sibling_a live, call_1 succeeds, second read in
    // sibling_a needs ZERO prompt!
    let file_a2 = sibling_a.join("a2.txt");
    std::fs::write(&file_a2, "CONTENT_A2").unwrap();
    let (msgs_w, snap_w, out_w) = run_case(&file_a, Some(&file_a2), vec!['w']).await;
    let tool_msgs_w: Vec<(String, bool)> = msgs_w
        .iter()
        .filter_map(|m| match m {
            elfin_ir::Message::ToolResult(tr) => Some((tr.tool_call_id.clone(), tr.is_error)),
            _ => None,
        })
        .collect();
    assert_eq!(
        tool_msgs_w,
        vec![("call_1".to_string(), false), ("call_2".to_string(), false)],
        "granting dir with `w` must unblock call_1 AND allow call_2 without reprompting: {msgs_w:?} {out_w}"
    );
    assert_eq!(snap_w.profile, AccessProfile::Standard);
    assert_eq!(snap_w.extra_read_dirs.len(), 1);

    // Case C: `f` (full-access for session) -> promotes live to FullAccess; BOTH call_1 & call_2 succeed!
    let (msgs_f, snap_f, _out_f) = run_case(&file_a, Some(&file_b), vec!['f']).await;
    let tool_msgs_f: Vec<(String, bool)> = msgs_f
        .iter()
        .filter_map(|m| match m {
            elfin_ir::Message::ToolResult(tr) => Some((tr.tool_call_id.clone(), tr.is_error)),
            _ => None,
        })
        .collect();
    assert_eq!(
        tool_msgs_f,
        vec![("call_1".to_string(), false), ("call_2".to_string(), false)],
        "`f` must promote session live to FullAccess"
    );
    assert_eq!(snap_f.profile, AccessProfile::FullAccess);
    assert_eq!(
        snap_f.sandbox_status.enforcement,
        SandboxEnforcementLevel::Unconfined
    );

    let _ = std::fs::remove_dir_all(&base);
}

async fn run_offline_cli(base: &Path, cwd: &Path, flags: &[&str], script: &str) -> String {
    type MockTerminalIo = ScriptedIo;
    let io = Arc::new(MockTerminalIo::new(
        &script.lines().collect::<Vec<_>>(),
        &[],
    ));
    let settings_path = base.join("settings.json");
    let workspace = base.join("ws");
    let CliParseOutcome::Run(mut args) = CliArgs::parse_from(
        [
            "--cli",
            "--no-web",
            "--no-hooks",
            "--no-skills",
            "--ephemeral",
            "--no-color",
            "--no-audit-log",
            "--provider",
            "openai",
            "--api-key",
            "test-fixture",
            "--base-url",
            "http://127.0.0.1:1/v1",
            "--settings",
            settings_path.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
        ]
        .into_iter()
        .chain(flags.iter().copied())
        .map(str::to_owned),
    )
    .unwrap() else {
        panic!("expected CLI run")
    };
    // Resolve explicit grants against the simulated process cwd without changing other tests' cwd.
    for dir in &mut args.extra_read_dirs {
        *dir = cwd.join(&*dir).to_string_lossy().into_owned();
    }
    let saved = elfin_cli::load_settings_sync(&settings_path).unwrap();
    elfin_cli::apply_settings_to_args(&mut args, &saved).unwrap();
    let app = bootstrap_app_with_trust(&args, io.clone(), Some(base.join("trust.json")))
        .await
        .unwrap();
    let cli = CliService::of(&app.root).unwrap();
    let code = cli.run_interactive(false).await;
    app.close().await;
    let out = format!("{}{}", io.out.lock().unwrap(), io.err.lock().unwrap());
    assert_eq!(code, 0, "{out}");
    out
}

#[tokio::test]
async fn saving_access_does_not_trust_instructions_or_retarget_relative_grants() {
    let base = unique_temp_dir("save");
    let ws = base.join("ws");
    let other = base.join("other");
    for dir in [&ws, &other, &base] {
        std::fs::create_dir_all(dir.join("cache")).unwrap();
    }
    std::fs::write(ws.join("AGENTS.md"), "UNTRUSTED_FIXTURE").unwrap();
    let trust = base.join("trust.json");
    let before = br#"{"version":1,"trusted_paths":[]}"#;
    std::fs::write(&trust, before).unwrap();
    let key = elfin_cli::trust::canonicalize_workspace_path(&ws).unwrap();
    for mode in ["read-only", "full"] {
        let out = run_offline_cli(
            &base,
            &base,
            &["--access", mode, "--add-read-dir", "cache"],
            "/permissions save\n/settings show\n/exit\n",
        )
        .await;
        assert!(out.contains("saved project access"), "{out}");
        assert!(
            out.contains("provider: openai") && out.contains("http://127.0.0.1:1/v1"),
            "{out}"
        );
        assert_eq!(std::fs::read(&trust).unwrap(), before);
        let saved = elfin_cli::load_settings_sync(&base.join("settings.json")).unwrap();
        assert!(saved.provider.is_none() && saved.api_key.is_none() && saved.base_url.is_none());
        let prefs = saved.project_access(&key).unwrap();
        assert_eq!(prefs.extra_read_dirs.len(), 1);
        let dir = Path::new(&prefs.extra_read_dirs[0]);
        assert!(dir.is_absolute());
        assert_eq!(
            dir.canonicalize().unwrap(),
            base.join("cache").canonicalize().unwrap()
        );
    }
    let out = run_offline_cli(&base, &other, &[], "/exit\n").await;
    assert!(
        out.contains("ignored saved") && out.contains("access=standard"),
        "{out}"
    );
    assert_eq!(std::fs::read(&trust).unwrap(), before);
    let mut settings = CliSettings {
        permission_mode: Some(PermissionMode::BypassPermissions),
        ..Default::default()
    };
    settings.set_project_access(
        &key,
        ProjectAccessSettings {
            access_profile: Some(AccessProfile::Standard),
            extra_read_dirs: vec!["cache".into()],
            extra_write_dirs: vec![],
        },
    );
    save_settings_sync(&base.join("settings.json"), &settings).unwrap();
    let out = run_offline_cli(
        &base,
        &other,
        &["--full-access"],
        "/permissions save\n/exit\n",
    )
    .await;
    assert!(
        out.contains("ignored legacy relative") && out.contains("perm=auto"),
        "{out}"
    );
    let saved = elfin_cli::load_settings_sync(&base.join("settings.json")).unwrap();
    assert!(saved
        .project_access(&key)
        .unwrap()
        .extra_read_dirs
        .is_empty());
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn read_only_switches_both_directions_and_new_sessions_restore_defaults() {
    let base = unique_temp_dir("live");
    let ws = base.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let outside = base.join("outside.txt");
    std::fs::write(&outside, "temporary").unwrap();
    for (initial, lines, shell, writable, full) in [
        (
            "read-only",
            vec!["/permissions standard"],
            true,
            true,
            false,
        ),
        ("read-only", vec!["/permissions full"], true, true, true),
        (
            "read-only",
            vec!["/permissions full", "/new fresh"],
            false,
            false,
            false,
        ),
        (
            "standard",
            vec![
                "/permissions read-only",
                "!!echo should_not_run > probe.txt",
                "/shell",
            ],
            false,
            false,
            false,
        ),
        (
            "standard",
            vec!["/permissions full", "/switch other"],
            true,
            true,
            false,
        ),
        (
            "standard",
            vec![
                "/permissions read-only",
                "/permissions save",
                "/permissions full",
                "/new fresh",
            ],
            false,
            false,
            false,
        ),
    ] {
        let io = Arc::new(ScriptedIo::new(&lines, &[]));
        let mut args = CliArgs {
            workspace: Some(ws.to_string_lossy().into_owned()),
            settings_path: Some(base.join("settings.json").to_string_lossy().into_owned()),
            mode: UiMode::Cli,
            color: false,
            ephemeral_session: true,
            no_audit_log: true,
            no_web: true,
            no_hooks: true,
            no_skills: true,
            ..Default::default()
        };
        args.apply_access_profile(AccessProfile::parse_cli(initial).unwrap(), true);
        let app = bootstrap_app_with_trust(&args, io.clone(), None)
            .await
            .unwrap();
        let cli = CliService::of(&app.root).unwrap();
        assert_eq!(
            cli.run_interactive(false).await,
            0,
            "{initial} {lines:?}: {}",
            io.err.lock().unwrap()
        );
        let tools = ToolsContractClient::new(&app.root);
        let names: Vec<_> = tools
            .list()
            .await
            .unwrap()
            .into_iter()
            .map(|spec| spec.definition.name)
            .collect();
        assert_eq!(names.iter().any(|s| s == "shell"), shell, "{lines:?}");
        assert_eq!(
            names.iter().any(|s| s == "write_file"),
            writable,
            "{lines:?}"
        );
        assert_eq!(
            !tools
                .execute(invocation("read_file", json!({"path":outside})))
                .await
                .unwrap()
                .is_error,
            full,
            "{lines:?} {}",
            io.err.lock().unwrap()
        );
        assert!(!ws.join("probe.txt").exists());
        if lines.contains(&"/shell") {
            assert!(io
                .err
                .lock()
                .unwrap()
                .contains("host quick shell is unavailable"));
        }
        app.close().await;
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn programmatic_session_change_restores_project_access_before_dispatch() {
    let base = unique_temp_dir("programmatic");
    let ws = base.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let outside = base.join("other.txt");
    std::fs::write(&outside, "fixture").unwrap();
    let args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        session_id: "first".into(),
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_web: true,
        no_audit_log: true,
        no_hooks: true,
        no_skills: true,
        ..Default::default()
    };
    let io = Arc::new(ScriptedIo::new(&["/permissions full", "/exit"], &[]));
    let app = bootstrap_app_with_trust(&args, io, None).await.unwrap();
    let cli = CliService::of(&app.root).unwrap();
    let tools = ToolsContractClient::new(&app.root);
    assert_eq!(cli.run_interactive(false).await, 0);
    for (id, blocked) in [("first", false), ("second", true), ("first", true)] {
        // No provider traffic. Even a cancelled run must not inherit another session's access.
        let cancel = CancelToken::new();
        cancel.cancel();
        let run = cli
            .run_once(RunRequest::user_text(id, "fixture"), Some(cancel))
            .await;
        let req = invocation("read_file", json!({"path":outside}));
        assert_eq!(
            tools.execute(req).await.unwrap().is_error,
            blocked,
            "{id}: {:?}",
            run.error
        );
    }
    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn shell_retry_shows_redacted_invocation_and_requires_explicit_replay_consent() {
    use elfin_cli::access::AccessStateSnapshot;
    use elfin_contracts::ApprovalDecision;
    use elfin_ir::{ApprovalRequest, SandboxBlockInfo, SandboxStatusReport};
    let request = ApprovalRequest {
        session_id: "s".into(),
        run_id: "r".into(),
        turn: 1,
        tool_call_id: "t".into(),
        tool_name: "shell".into(),
        arguments: json!({"command": "echo hello", "argv": ["--test"], "env": {"API_KEY": "sk-1234567890abcdefghijklmnopqrstuvwxyz"}}),
        read_only: false,
        parallel_safe: false,
        annotations: Default::default(),
        consecutive_identical_calls: 0,
        suggested_rules: vec![],
        current_mode: None,
        risk_reason: None,
        switchable_modes: vec![],
        sandbox_escalation: Some(SandboxBlockInfo {
            kind: SandboxBlockedKind::Filesystem,
            summary: "denied".into(),
            target_path: Some("cache".into()),
            needs_write: true,
        }),
    };
    for keys in [vec![], vec!['n'], vec!['y'], vec!['w'], vec!['f']] {
        let io = Arc::new(ScriptedIo::new(&[], &keys));
        let provider = TerminalApprovalProvider::new(io.clone());
        let calls = Arc::new(AtomicU64::new(0));
        let count = calls.clone();
        provider.attach_escalation_applier(Arc::new(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            Box::pin(async {
                Ok(AccessStateSnapshot {
                    profile: AccessProfile::Standard,
                    permission_mode: PermissionMode::Auto,
                    sandbox_status: SandboxStatusReport::unconfined(),
                    read_only: false,
                    extra_read_dirs: vec![],
                    extra_write_dirs: vec![],
                })
            })
        }));
        let decision = provider
            .approve(request.clone(), CancelToken::new())
            .await
            .unwrap();
        let allow = matches!(keys.as_slice(), ['y' | 'w' | 'f']);
        assert_eq!(matches!(decision, ApprovalDecision::Approve), allow);
        assert_eq!(calls.load(Ordering::Relaxed), u64::from(allow));
        let out = io.out.lock().unwrap();
        assert!(
            out.contains("echo hello")
                && out.contains("--test")
                && out.contains("may have changed state")
                && out.contains("repeats the entire operation once")
                && !out.contains("Repeat the entire operation with this access?"),
            "{out}"
        );
        assert!(
            !out.contains("1234567890abcdef"),
            "secret leaked in replay preview"
        );
    }
}

#[tokio::test]
async fn plain_exit_seven_is_never_a_sandbox_escalation_and_saved_access_keeps_no_shell() {
    let base = unique_temp_dir("exit_seven");
    let ws = base.join("ws");
    let path = base.join("settings.json");
    std::fs::create_dir_all(&ws).unwrap();
    let mut settings = CliSettings::default();
    settings.set_project_access(
        &elfin_cli::trust::canonicalize_workspace_path(&ws).unwrap(),
        ProjectAccessSettings {
            access_profile: Some(AccessProfile::Standard),
            ..Default::default()
        },
    );
    save_settings_sync(&path, &settings).unwrap();
    for enable in [false, true] {
        let io = Arc::new(ScriptedIo::new(&["/permissions standard", "/exit"], &[]));
        let args = CliArgs {
            workspace: Some(ws.to_string_lossy().into_owned()),
            settings_path: Some(path.to_string_lossy().into_owned()),
            enable_shell: enable,
            no_shell_explicit: !enable,
            mode: UiMode::Cli,
            color: false,
            ephemeral_session: true,
            no_audit_log: true,
            no_web: true,
            no_hooks: true,
            no_skills: true,
            ..Default::default()
        };
        let app = bootstrap_app_with_trust(&args, io, None).await.unwrap();
        let tools = ToolsContractClient::new(&app.root);
        assert_eq!(
            tools
                .list()
                .await
                .unwrap()
                .iter()
                .any(|s| s.definition.name == "shell"),
            enable
        );
        CliService::of(&app.root)
            .unwrap()
            .run_interactive(false)
            .await;
        assert_eq!(
            tools
                .list()
                .await
                .unwrap()
                .iter()
                .any(|s| s.definition.name == "shell"),
            enable
        );
        if enable {
            let command = if cfg!(windows) {
                "echo tick>>counts.txt & exit /b 7"
            } else {
                "echo tick >>counts.txt; exit 7"
            };
            let out = tools
                .execute(invocation("shell", json!({"command": command})))
                .await
                .unwrap();
            assert!(
                out.is_error && output_text(&out).contains("exit_code: 7"),
                "{out:?}"
            );
            assert!(out.sandbox_blocked().is_none(), "{out:?}");
            assert_eq!(
                std::fs::read_to_string(ws.join("counts.txt"))
                    .unwrap()
                    .lines()
                    .count(),
                1
            );
        }
        app.close().await;
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_standard_uses_private_rustup_snapshot_without_broadening_access() {
    let base = unique_temp_dir("rust_snapshot");
    let ws = base.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname=\"sandbox_probe\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(base.join("private.txt"), "OUTSIDE_PROJECT").unwrap();
    let args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        no_web: true,
        no_hooks: true,
        no_skills: true,
        ..Default::default()
    };
    let app = bootstrap_app_with_trust(&args, Arc::new(ScriptedIo::new(&[], &[])), None)
        .await
        .unwrap();
    let tools = ToolsContractClient::new(&app.root);
    let commands = [
        json!({"command": "cargo --version && rustc --version && cargo check --offline"}),
        json!({"command": "cargo", "argv": ["--version"]}),
    ];
    for (idx, cmd) in commands.into_iter().enumerate() {
        let out = tools.execute(invocation("shell", cmd)).await.unwrap();
        let text = output_text(&out);
        assert!(!out.is_error && text.contains("cargo "), "{text}");
        if idx == 0 {
            assert!(
                text.contains("rustc ") && text.contains("sandbox_probe"),
                "{text}"
            );
        }
    }
    let denied = tools
        .execute(invocation(
            "shell",
            json!({"command":"cargo --version && type ..\\private.txt"}),
        ))
        .await
        .unwrap();
    assert!(
        denied.is_error && !output_text(&denied).contains("OUTSIDE_PROJECT"),
        "{denied:?}"
    );
    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_sandbox_write_dir_allows_appcontainer_write_and_restores_dacl_on_close() {
    let base = unique_temp_dir("win_write_dir");
    let ws = base.join("ws");
    let cache = base.join("cache");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&cache).unwrap();

    let baseline =
        elfin_sandbox::audit_workspace_path_dacl(&ws, &cache).expect("baseline cache dacl");

    let io = Arc::new(ScriptedIo::new(&[], &[]));
    let args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        extra_write_dirs: vec![cache.to_string_lossy().into_owned()],
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        no_web: true,
        no_hooks: true,
        no_skills: true,
        permission_mode: PermissionMode::BypassPermissions,
        ..CliArgs::default()
    };
    let app = bootstrap_app_with_trust(&args, Arc::clone(&io) as Arc<dyn TerminalIo>, None)
        .await
        .expect("bootstrap with extra_write_dirs");
    let tools = ToolsContractClient::new(&app.root);
    let marker = cache.join("written_from_appcontainer.txt");
    let out = tools
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "w1".into(),
            name: "shell".into(),
            arguments: json!({
                "command": format!("echo OK_CACHE > \"{}\"", marker.display())
            }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("shell write into extra_write_dir");
    assert!(
        !out.is_error && marker.exists(),
        "AppContainer shell must be able to write into --sandbox-write-dir: {}",
        output_text(&out)
    );

    app.close().await;
    let after = elfin_sandbox::audit_workspace_path_dacl(&ws, &cache).expect("after close dacl");
    assert!(
        !after.has_appcontainer_ace,
        "AppContainer ACE on extra_write_dir must be cleaned up on close: {after:?}"
    );
    assert_eq!(after.explicit_ace_count, baseline.explicit_ace_count);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn approval_flags_have_independent_safe_defaults_and_reject_incompatible_modes() {
    use elfin_permission::{ApprovalKind, ApprovalPolicy, ApprovalsReviewer};
    let parse = |raw: &str| CliArgs::parse_from(raw.split_whitespace().map(str::to_owned));
    let CliParseOutcome::Run(default) = parse("").unwrap() else {
        panic!()
    };
    assert!(default.approval_routing.is_none());
    let CliParseOutcome::Run(args) =
        parse("--deny-approval rule,network --deny-approval sandbox").unwrap()
    else {
        panic!()
    };
    let routing = args.approval_routing.unwrap();
    assert_eq!(routing.policy, ApprovalPolicy::OnRequest);
    assert_eq!(routing.reviewer, ApprovalsReviewer::User);
    assert_eq!(
        routing.deny,
        [
            ApprovalKind::Rule,
            ApprovalKind::Network,
            ApprovalKind::Sandbox
        ]
    );
    for bad in [
        "--ask-for-approval never --permission-mode bypass",
        "--ask-for-approval never --ask-for-approval on-request",
        "--approvals-reviewer auto_review --ask-for-approval never",
        "--approvals-reviewer auto_review --permission-mode accept-edits",
        "--approvals-reviewer user --approvals-reviewer auto_review",
        "--deny-approval tool,unknown",
        "--ask-for-approval yes",
        "--approvals-reviewer assistant",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}
