use corin::core::{App, BoxFuture, CancelToken};
use elfin_cli::config::{resolve_ui_mode, validate_cli_config};
use elfin_cli::render::{HeaderState, Renderer};
use elfin_cli::{
    bootstrap_app, cli_help_text, CliArgs, CliParseOutcome, CliPluginConfig, CliService,
    ProviderPreset, ResolvedUiMode, TerminalIo, UiMode,
};
use elfin_contracts::ToolsContractClient;
use elfin_ir::{
    SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode, SandboxStatusReport,
    ToolExecutionRequest,
};
use elfin_sandbox::{
    cleanup_workspace_acls, InPlaceSandboxConfig, ToolBoundary, DEFAULT_INPLACE_MAX_PROCESSES,
    DEFAULT_INPLACE_MEMORY_LIMIT_BYTES,
};
use elfin_tools::{ToolsPlugin, ToolsPluginConfig};
use serde_json::json;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("elfin_sbx_cli_{tag}_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp workspace");
    dir
}

struct ScriptedIo {
    lines: Mutex<VecDeque<String>>,
    out: Mutex<String>,
    err: Mutex<String>,
}

impl ScriptedIo {
    fn new(lines: &[&str]) -> Self {
        Self {
            lines: Mutex::new(lines.iter().map(|s| format!("{s}\n")).collect()),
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
        self.out.lock().expect("lock").push_str(text);
    }

    fn write_err(&self, text: &str) {
        self.err.lock().expect("lock").push_str(text);
    }

    fn flush(&self) {}

    fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        let next = self.lines.lock().expect("lock").pop_front();
        Box::pin(async move { Ok(next) })
    }
}

fn parse(args: &[&str]) -> Result<CliParseOutcome, String> {
    CliArgs::parse_from(args.iter().map(|s| (*s).to_string()))
}

#[test]
fn sandbox_cli_never_downgrades_to_local_execution() {
    assert!(matches!(
        parse(&["--init-sandbox", "new"]),
        Ok(CliParseOutcome::InitSandbox(_))
    ));
    let CliParseOutcome::Run(args) = parse(&["--sandbox", "project"]).unwrap() else {
        panic!("expected Run outcome")
    };
    assert!(args.isolate_tools && args.to_plugin_config().sandboxed);
    assert_eq!(args.sandbox_mode, SandboxModeKind::OfflineSnapshot);
    assert_eq!(
        args.workspace.map(PathBuf::from),
        Some(std::path::Path::new("project").join("work"))
    );
    for input in [
        &["--init-sandbox", "new", "prompt"][..],
        &["--workspace", ".", "--sandbox", "project"],
        &["--sandbox", "project", "--workspace", "."],
        &["--sandbox", "project", "--no-tools"],
        &["--sandbox", "project", "--sandbox", "project"],
    ] {
        assert!(parse(input).is_err(), "{input:?}");
    }
}

#[test]
fn parse_cli_args_presets_and_validation() {
    assert_eq!(CliArgs::default().workspace, Some(".".to_string()));
    assert!(CliArgs::default().enable_shell);
    assert_eq!(
        CliArgs::default().permission_mode,
        elfin_ir::PermissionMode::Auto
    );

    let CliParseOutcome::Run(bypass_args) =
        parse(&["--dangerously-skip-permissions"]).expect("parse bypass")
    else {
        panic!("expected Run outcome");
    };
    assert_eq!(
        bypass_args.permission_mode,
        elfin_ir::PermissionMode::BypassPermissions
    );

    let CliParseOutcome::Run(edits_args) =
        parse(&["--permission-mode", "accept-edits"]).expect("parse accept-edits")
    else {
        panic!("expected Run outcome");
    };
    assert_eq!(
        edits_args.permission_mode,
        elfin_ir::PermissionMode::AcceptEdits
    );

    let CliParseOutcome::Run(args) = parse(&[
        "--provider",
        "openai",
        "--tui",
        "--workspace",
        ".",
        "--isolate-tools",
        "-p",
        "hello",
    ])
    .expect("parse valid args") else {
        panic!("expected Run outcome");
    };
    assert_eq!(args.provider, ProviderPreset::OpenAi);
    assert_eq!(args.model, "gpt-4o");
    assert_eq!(args.mode, UiMode::Tui);
    assert!(args.isolate_tools);
    assert_eq!(args.prompts, vec!["hello"]);

    let CliParseOutcome::Run(no_tools) = parse(&["--no-tools"]).expect("parse --no-tools") else {
        panic!("expected Run outcome");
    };
    assert!(no_tools.workspace.is_none());
    assert_eq!(no_tools.sandbox_mode, SandboxModeKind::Off);
    assert_eq!(
        no_tools.system_prompt,
        "You are elfin, a concise, helpful AI assistant."
    );

    assert!(parse(&["--isolate-tools", "--no-tools"]).is_err());
    assert!(parse(&["--repair-session"]).is_err());
}

#[test]
fn ui_mode_resolution_respects_tty_and_json() {
    assert_eq!(
        resolve_ui_mode(UiMode::Auto, true, false, false),
        ResolvedUiMode::Tui
    );
    assert_eq!(
        resolve_ui_mode(UiMode::Auto, false, false, false),
        ResolvedUiMode::Cli
    );
    assert_eq!(
        resolve_ui_mode(UiMode::Auto, true, true, false),
        ResolvedUiMode::Cli
    );
    assert_eq!(
        resolve_ui_mode(UiMode::Tui, true, true, true),
        ResolvedUiMode::Json
    );
}

#[test]
fn config_validation_rejects_empty_session_or_model() {
    let bad_sid = CliPluginConfig {
        session_id: "   ".to_string(),
        ..CliPluginConfig::default()
    };
    assert!(validate_cli_config(&bad_sid).is_err());

    let bad_model = CliPluginConfig {
        model: Some(" ".to_string()),
        ..CliPluginConfig::default()
    };
    assert!(validate_cli_config(&bad_model).is_err());
    assert!(validate_cli_config(&CliPluginConfig::default()).is_ok());
}

#[test]
fn default_cli_args_enable_in_place_workspace_sandbox() {
    let args = CliArgs::default();
    assert_eq!(args.sandbox_mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(args.sandbox_network, SandboxNetworkMode::Disabled);
    assert_eq!(
        args.sandbox_memory_bytes,
        DEFAULT_INPLACE_MEMORY_LIMIT_BYTES
    );
    assert_eq!(args.sandbox_memory_bytes, 6 * 1024 * 1024 * 1024);
    assert_eq!(args.sandbox_max_procs, DEFAULT_INPLACE_MAX_PROCESSES);
    assert_eq!(args.sandbox_max_procs, 128);

    let CliParseOutcome::Run(empty_parsed) = parse(&[]).expect("parse empty") else {
        panic!("expected Run");
    };
    assert_eq!(empty_parsed.sandbox_mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(empty_parsed.sandbox_network, SandboxNetworkMode::Disabled);

    assert!(parse(&["--no-tools", "--sandbox-mode", "workspace"]).is_err());
}

#[test]
fn phase3a_sandbox_flags_and_mcp_repin_parse_and_validate() {
    let CliParseOutcome::Run(no_sbx) = parse(&["--no-sandbox"]).expect("parse --no-sandbox") else {
        panic!("expected Run");
    };
    assert_eq!(no_sbx.sandbox_mode, SandboxModeKind::Off);

    let CliParseOutcome::Run(mode_off) =
        parse(&["--sandbox-mode", "off"]).expect("parse --sandbox-mode off")
    else {
        panic!("expected Run");
    };
    assert_eq!(mode_off.sandbox_mode, SandboxModeKind::Off);

    let CliParseOutcome::Run(custom) = parse(&[
        "--sandbox-mode",
        "workspace",
        "--sandbox-allow-network",
        "--sandbox-memory-mb",
        "2048",
        "--sandbox-max-procs",
        "64",
    ])
    .expect("parse custom in-place sandbox flags") else {
        panic!("expected Run");
    };
    assert_eq!(custom.sandbox_mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(custom.sandbox_network, SandboxNetworkMode::HostUnrestricted);
    assert_eq!(custom.sandbox_memory_bytes, 2048 * 1024 * 1024);
    assert_eq!(custom.sandbox_max_procs, 64);

    let repin = parse(&["--mcp-repin", "my-srv"]).expect("parse --mcp-repin");
    assert_eq!(
        repin,
        CliParseOutcome::McpRepin {
            server: "my-srv".to_string()
        }
    );

    // Offline sandbox subcommands remain intact.
    assert!(matches!(
        parse(&["--sandbox-status", "my-box"]),
        Ok(CliParseOutcome::SandboxCommand(_))
    ));
    assert!(matches!(
        parse(&["--sandbox-diff", "my-box"]),
        Ok(CliParseOutcome::SandboxCommand(_))
    ));

    // Invalid flag values & conflicting standalone flags must fail closed.
    for invalid in [
        &["--sandbox-mode", "offline"][..],
        &["--sandbox-mode", "invalid"],
        &["--sandbox-memory-mb", "0"],
        &["--sandbox-memory-mb", "abc"],
        &["--sandbox-max-procs", "0"],
        &["--sandbox-max-procs", "xyz"],
        &["--mcp-repin"],
        &["--mcp-repin", "   "],
        &["--mcp-repin", "--no-sandbox"],
        &["--mcp-repin", "my-srv", "--no-sandbox"],
        &["--no-sandbox", "--mcp-repin", "my-srv"],
    ] {
        assert!(parse(invalid).is_err(), "expected error for {invalid:?}");
    }

    let help = cli_help_text();
    for flag in [
        "--sandbox-mode",
        "--no-sandbox",
        "--sandbox-allow-network",
        "--sandbox-memory-mb",
        "--sandbox-max-procs",
        "--mcp-repin",
    ] {
        assert!(help.contains(flag), "--help missing `{flag}`");
    }
}

#[test]
fn offline_sandbox_rejects_in_place_overrides() {
    for conflicting in [
        &["--sandbox", "boxdir", "--no-sandbox"][..],
        &["--sandbox", "boxdir", "--sandbox-mode", "off"],
        &["--sandbox", "boxdir", "--sandbox-mode", "workspace"],
        &["--sandbox", "boxdir", "--sandbox-allow-network"],
        &["--sandbox", "boxdir", "--sandbox-memory-mb", "1024"],
        &["--sandbox", "boxdir", "--sandbox-max-procs", "64"],
    ] {
        let err = parse(conflicting).expect_err(&format!("must reject {conflicting:?}"));
        assert!(
            err.contains("immutable"),
            "error should explain offline sandbox is immutable for {conflicting:?}: {err}"
        );
    }
}

#[test]
fn startup_banner_displays_honest_sandbox_badge_in_cli_and_tui_modes() {
    let reports = [
        SandboxStatusReport {
            mode: SandboxModeKind::InPlaceWorkspace,
            backend: "windows-appcontainer".to_string(),
            enforcement: SandboxEnforcementLevel::Full,
            network_isolated: true,
            sensitive_paths_masked: true,
            memory_limit_bytes: Some(DEFAULT_INPLACE_MEMORY_LIMIT_BYTES as u64),
            max_processes: Some(DEFAULT_INPLACE_MAX_PROCESSES),
            gaps: Vec::new(),
        },
        SandboxStatusReport {
            mode: SandboxModeKind::InPlaceWorkspace,
            backend: "windows-appcontainer".to_string(),
            enforcement: SandboxEnforcementLevel::Partial,
            network_isolated: false,
            sensitive_paths_masked: true,
            memory_limit_bytes: Some(DEFAULT_INPLACE_MEMORY_LIMIT_BYTES as u64),
            max_processes: Some(DEFAULT_INPLACE_MAX_PROCESSES),
            gaps: vec!["network_unrestricted".to_string()],
        },
        SandboxStatusReport::unconfined(),
    ];

    for report in &reports {
        let badge = report.summary_badge();
        for ui_mode in [ResolvedUiMode::Cli, ResolvedUiMode::Tui] {
            let io = Arc::new(ScriptedIo::new(&[]));
            let renderer = Renderer::new(
                Arc::clone(&io) as Arc<dyn TerminalIo>,
                ui_mode,
                false,
                false,
                false,
            );
            let header = HeaderState {
                model: "deepseek-chat".to_string(),
                session_id: "s-sbx".to_string(),
                mode: ui_mode,
                workspace: Some("/work/repo".to_string()),
                isolated_tools: false,
                read_only: false,
                permission_mode: Some(elfin_ir::PermissionMode::Auto),
                sandbox_status: report.clone(),
                ca_cert: None,
                total_turns: 0,
                total_in: 0,
                total_out: 0,
                total_cache_read: 0,
            };
            renderer.render_banner(&header);
            let out = io.out.lock().expect("lock").clone();
            assert!(
                out.contains(&badge),
                "banner ({ui_mode}) must contain `{badge}`, got:\n{out}"
            );
        }
    }
}

#[tokio::test]
async fn bootstrap_and_settings_show_surface_real_sandbox_posture() {
    let ws = unique_temp_dir("posture");
    let io_full = Arc::new(ScriptedIo::new(&["/settings show", "/exit"]));
    let args_full = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        ..CliArgs::default()
    };

    let app_full = bootstrap_app(&args_full, Arc::clone(&io_full) as Arc<dyn TerminalIo>)
        .await
        .expect("bootstrap default in-place sandbox");
    let cli_full = CliService::of(&app_full.root).expect("cli@1 mounted");
    let full_status = cli_full.config().sandbox_status.clone();
    assert_eq!(full_status.mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(full_status.enforcement, SandboxEnforcementLevel::Full);
    assert!(full_status.network_isolated);
    assert!(full_status.sensitive_paths_masked);
    assert!(full_status.gaps.is_empty());

    assert_eq!(cli_full.run_interactive(false).await, 0);
    let out_full = io_full.out.lock().expect("lock").clone();
    assert!(
        out_full.contains(&full_status.summary_badge()),
        "CLI banner + /settings show must contain full badge `{}`, got:\n{out_full}",
        full_status.summary_badge()
    );
    app_full.close().await;

    // --sandbox-allow-network must report Partial enforcement honestly with gap.
    let io_partial = Arc::new(ScriptedIo::new(&["/settings show", "/exit"]));
    let args_partial = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        sandbox_network: SandboxNetworkMode::HostUnrestricted,
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        ..CliArgs::default()
    };
    let app_partial = bootstrap_app(
        &args_partial,
        Arc::clone(&io_partial) as Arc<dyn TerminalIo>,
    )
    .await
    .expect("bootstrap partial network sandbox");
    let cli_partial = CliService::of(&app_partial.root).expect("cli@1 mounted");
    let partial_status = cli_partial.config().sandbox_status.clone();
    assert_eq!(partial_status.mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(partial_status.enforcement, SandboxEnforcementLevel::Partial);
    assert!(!partial_status.network_isolated);
    assert!(partial_status
        .gaps
        .iter()
        .any(|g| g.contains("network_unrestricted")));

    assert_eq!(cli_partial.run_interactive(false).await, 0);
    let out_partial = io_partial.out.lock().expect("lock").clone();
    assert!(
        out_partial.contains("network_unrestricted"),
        "partial sandbox output must surface gap honestly:\n{out_partial}"
    );
    app_partial.close().await;

    // --no-sandbox opts out explicitly and reports Unconfined honestly.
    let io_off = Arc::new(ScriptedIo::new(&["/settings show", "/exit"]));
    let args_off = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        sandbox_mode: SandboxModeKind::Off,
        json_output: true,
        mode: UiMode::Headless,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        ..CliArgs::default()
    };
    let app_off = bootstrap_app(&args_off, Arc::clone(&io_off) as Arc<dyn TerminalIo>)
        .await
        .expect("bootstrap unconfined");
    let cli_off = CliService::of(&app_off.root).expect("cli@1 mounted");
    assert_eq!(
        cli_off.config().sandbox_status,
        SandboxStatusReport::unconfined()
    );
    assert_eq!(cli_off.run_interactive(false).await, 0);
    let err_json = io_off.err.lock().expect("lock").clone();
    let parsed: serde_json::Value =
        serde_json::from_str(err_json.trim()).expect("valid cli_settings json");
    assert_eq!(parsed["sandbox_badge"], "sandbox: off (unconfined)");
    assert_eq!(parsed["sandbox_status"]["enforcement"], "unconfined");
    app_off.close().await;

    let _ = cleanup_workspace_acls(&ws);
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn in_place_tools_shell_blocks_dot_env_and_allows_env_example_at_os_kernel_layer() {
    let ws = unique_temp_dir("kernel_dotenv");
    std::fs::write(ws.join(".env"), "SUPER_SECRET=top-secret-value-42\n").expect("write .env");
    std::fs::write(ws.join(".env.example"), "EXAMPLE_KEY=hello-template\n")
        .expect("write .env.example");

    let cfg = InPlaceSandboxConfig::new(ws.clone());
    let boundary = ToolBoundary::open_in_place(cfg)
        .await
        .expect("open in-place workspace sandbox");
    let report = boundary.status_report();
    assert_eq!(report.mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(report.enforcement, SandboxEnforcementLevel::Full);
    assert!(report.sensitive_paths_masked);
    let shell_sbx = boundary
        .shell_sandbox()
        .expect("in-place boundary must supply ShellExecutionBoundary");

    let app = App::new();
    let tools_cfg = ToolsPluginConfig {
        workspace_root: Some(ws.to_string_lossy().into_owned()),
        enable_shell: true,
        ..Default::default()
    };
    app.plugin(
        Arc::new(ToolsPlugin::new().with_shell_sandbox(shell_sbx)),
        serde_json::to_value(tools_cfg).expect("serialize tools cfg"),
    )
    .await
    .expect("mount tools@1 with shell sandbox");

    let client = ToolsContractClient::new(&app.root);
    let output_text = |out: &elfin_ir::ToolExecutionOutput| -> String {
        out.content
            .iter()
            .filter_map(|part| match part {
                elfin_ir::UserContent::Text { text } => Some(text.as_str()),
                elfin_ir::UserContent::Image(_) => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let (read_env_cmd, read_example_cmd) = if cfg!(windows) {
        ("cmd /c type .env", "cmd /c type .env.example")
    } else {
        ("cat .env", "cat .env.example")
    };

    // 1. Reading `.env` via shell child process MUST fail at OS kernel layer and leak nothing.
    let secret_out = client
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "call_env_secret".to_string(),
            name: "shell".to_string(),
            arguments: json!({ "command": read_env_cmd }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("shell rpc succeeds");
    let secret_text = output_text(&secret_out);
    assert!(
        !secret_text.contains("top-secret-value-42"),
        "OS sandbox must prevent shell from reading `.env`, got: {secret_text}"
    );
    let secret_exit = secret_out
        .metadata
        .as_ref()
        .and_then(|d| d.get("exit_code"))
        .and_then(|v| v.as_i64());
    assert!(
        secret_out.is_error || secret_exit.is_some_and(|code| code != 0),
        "reading `.env` must fail at OS kernel layer (is_error={}, exit_code={secret_exit:?}, text={secret_text})",
        secret_out.is_error
    );

    // 2. Reading `.env.example` MUST succeed cleanly inside the same sandbox.
    let example_out = client
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "call_env_example".to_string(),
            name: "shell".to_string(),
            arguments: json!({ "command": read_example_cmd }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("shell rpc succeeds");
    let example_text = output_text(&example_out);
    assert!(
        !example_out.is_error && example_text.contains("hello-template"),
        "OS sandbox must allow reading `.env.example`, got is_error={}, text={example_text}",
        example_out.is_error
    );

    app.close().await;
    let _ = cleanup_workspace_acls(&ws);
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn h1_bypass_permission_mode_still_enforces_default_in_place_os_sandbox() {
    let parent = unique_temp_dir("h1_bypass");
    let ws = parent.join("ws");
    let outside = parent.join("outside");
    std::fs::create_dir_all(&ws).expect("create ws");
    std::fs::create_dir_all(&outside).expect("create outside");
    std::fs::write(ws.join(".env"), "BYPASS_SECRET=must-not-leak-99\n").expect("write .env");
    std::fs::write(ws.join(".env.example"), "EXAMPLE=ok-bypass-template\n")
        .expect("write .env.example");
    let outside_secret = outside.join("secret.txt");
    std::fs::write(&outside_secret, "OUTSIDE_SECRET_99\n").expect("write outside secret");

    let io = Arc::new(ScriptedIo::new(&[]));
    let args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        permission_mode: elfin_ir::PermissionMode::BypassPermissions,
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        ..CliArgs::default()
    };
    let app = bootstrap_app(&args, Arc::clone(&io) as Arc<dyn TerminalIo>)
        .await
        .expect("bootstrap bypass + default in-place OS sandbox");
    let cli = CliService::of(&app.root).expect("cli@1 mounted");
    assert_eq!(
        cli.config().sandbox_status.mode,
        SandboxModeKind::InPlaceWorkspace
    );
    assert_eq!(
        cli.config().sandbox_status.enforcement,
        SandboxEnforcementLevel::Full
    );

    let client = ToolsContractClient::new(&app.root);
    let output_text = |out: &elfin_ir::ToolExecutionOutput| -> String {
        out.content
            .iter()
            .filter_map(|part| match part {
                elfin_ir::UserContent::Text { text } => Some(text.as_str()),
                elfin_ir::UserContent::Image(_) => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let (direct_env_cmd, obfuscated_env_cmd, read_outside_cmd, read_example_cmd) = if cfg!(windows)
    {
        (
            "type .env".to_string(),
            "set p=.e&& call type %p%nv".to_string(),
            format!("type \"{}\"", outside_secret.display()),
            "type .env.example".to_string(),
        )
    } else {
        (
            "cat .env".to_string(),
            "f='.e''nv'; cat \"$f\"".to_string(),
            format!("cat '{}'", outside_secret.display()),
            "cat .env.example".to_string(),
        )
    };

    // 1a. Direct `.env` command is blocked at L2 `permission.hard_deny` even in bypass mode.
    let direct_err = client
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "h1_env_direct".to_string(),
            name: "shell".to_string(),
            arguments: json!({ "command": direct_env_cmd }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect_err("direct `.env` command must be blocked by permission.hard_deny");
    assert!(
        direct_err.to_string().contains("permission.hard_deny")
            || direct_err.to_string().contains("hard-deny"),
        "expected hard_deny, got: {direct_err}"
    );

    // 1b. Obfuscated `.env` command that bypasses lexical string scanning MUST STILL be blocked
    // at the OS kernel layer by the default in-place OS sandbox (H1 defense-in-depth)!
    let env_out = client
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "h1_env_obfuscated".to_string(),
            name: "shell".to_string(),
            arguments: json!({ "command": obfuscated_env_cmd }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("obfuscated shell rpc reaches OS sandbox");
    let env_text = output_text(&env_out);
    assert!(
        env_out.is_error,
        "H1 OS kernel sandbox must block obfuscated .env read even in bypass mode: {env_text}"
    );
    assert!(!env_text.contains("must-not-leak-99"), "{env_text}");
    assert!(
        env_text.contains("blocked by OS sandbox"),
        "expected backend-aware OS sandbox denial hint, got: {env_text}"
    );

    let outside_out = client
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "h1_outside".to_string(),
            name: "shell".to_string(),
            arguments: json!({ "command": read_outside_cmd }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("shell rpc");
    let outside_text = output_text(&outside_out);
    assert!(
        outside_out.is_error,
        "H1 bypass must block outside secret: {outside_text}"
    );
    assert!(
        !outside_text.contains("OUTSIDE_SECRET_99"),
        "{outside_text}"
    );

    let example_out = client
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "h1_example".to_string(),
            name: "shell".to_string(),
            arguments: json!({ "command": read_example_cmd }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        })
        .await
        .expect("shell rpc");
    let example_text = output_text(&example_out);
    assert!(
        !example_out.is_error && example_text.contains("ok-bypass-template"),
        "H1 bypass must allow .env.example: {example_text}"
    );

    app.close().await;
    let _ = cleanup_workspace_acls(&ws);
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn mcp_repin_cli_binary_clears_only_target_server_in_default_pin_store() {
    let dir = unique_temp_dir("mcp_repin_bin");
    let pins_path = dir.join("mcp_pins.json");
    let seeded = json!({
        "servers": {
            "my-srv": {
                "search": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "fetch": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            },
            "keep-srv": {
                "ping": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            }
        }
    });
    std::fs::write(
        &pins_path,
        serde_json::to_string_pretty(&seeded).expect("serialize pin store"),
    )
    .expect("write pin store");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elfin"))
        .arg("--mcp-repin")
        .arg("my-srv")
        .env("ELFIN_MCP_PINS_PATH", &pins_path)
        .output()
        .expect("run elfin --mcp-repin");
    assert!(
        output.status.success(),
        "elfin --mcp-repin failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Cleared 2 pinned tool schema(s)") && stdout.contains("my-srv"),
        "unexpected stdout: {stdout}"
    );

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pins_path).expect("read pins"))
            .expect("parse pins");
    assert!(after["servers"].get("my-srv").is_none());
    assert_eq!(
        after["servers"]["keep-srv"]["ping"].as_str(),
        Some("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
    );

    let _ = std::fs::remove_dir_all(&dir);
}
