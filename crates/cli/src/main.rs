#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use corin::core::run_blocking_io;
use corin::core::CancelToken;
use elfin_cli::editor::sanitize_terminal_text;
use elfin_cli::{
    apply_settings_to_args, bootstrap_app_with_cancel, default_home_elfin_dir,
    default_settings_path, has_configured_api_key, load_settings_sync, required_api_key_env,
    restore_terminal_state, validate_host_state_path_outside_workspace, CliArgs, CliParseOutcome,
    CliService, StdTerminalIo, TerminalIo,
};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StartupRunMode {
    Tui,
    Line,
    Scripted,
}

impl StartupRunMode {
    fn resolve(args: &CliArgs, stdin_tty: bool, stdout_tty: bool) -> Self {
        if !stdin_tty
            || args.json_output
            || !args.prompts.is_empty()
            || args.repair_session
            || args.import_legacy_session.is_some()
        {
            Self::Scripted
        } else if !stdout_tty || args.mode == elfin_cli::UiMode::Cli {
            Self::Line
        } else {
            Self::Tui
        }
    }
}

const STDIN_LIMIT: usize = 512 * 1024;

fn read_piped_stdin_bounded(reader: impl Read, limit: usize) -> Result<Option<String>, String> {
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read stdin: {e}"))?;
    if bytes.len() > limit {
        return Err(format!(
            "stdin exceeds {} KiB limit; input was not sent",
            limit / 1024
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| "stdin must be UTF-8".to_owned())?;
    Ok((!text.trim().is_empty()).then_some(text))
}

fn merge_piped_stdin_into_prompts(prompts: &mut Vec<String>, piped: String) {
    if let Some(first) = prompts.first_mut() {
        first.push_str("\n\n--- stdin ---\n");
        first.push_str(&piped);
    } else {
        prompts.push(piped);
    }
}

fn implicit_home_workspace(args: &CliArgs, cwd: &Path, home: &Path) -> bool {
    if args.workspace_explicit || args.workspace.as_deref() != Some(".") || !home.is_absolute() {
        return false;
    }
    let normalize = |path: &Path| {
        let path = elfin_fs::strip_verbatim_prefix(path);
        #[cfg(windows)]
        let path = PathBuf::from(path.to_string_lossy().to_lowercase());
        path
    };
    normalize(cwd) == normalize(home)
}

/// Derive a safe absolute base directory for default sessions and audit logs without ever falling
/// back to a relative CWD `.elfin/` directory inside an untrusted workspace.
fn resolve_default_state_base_dir(
    settings_path: Option<&Path>,
    home_elfin_dir: Option<&Path>,
) -> Option<PathBuf> {
    settings_path
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
        .map(Path::to_path_buf)
        .or_else(|| {
            home_elfin_dir
                .filter(|p| p.is_absolute())
                .map(Path::to_path_buf)
        })
}

/// Armed fatal termination signal listener (`SIGTERM` / `SIGHUP` on Unix).
///
/// Constructed BEFORE `bootstrap_app_with_cancel` so raw-mode startup prompts (`[trust?]`) are
/// guaranteed to restore terminal state cleanly if terminated externally.
struct FatalSignalListener {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sighup: Option<tokio::signal::unix::Signal>,
}

impl FatalSignalListener {
    fn arm() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Self {
                sigterm: signal(SignalKind::terminate()).ok(),
                sighup: signal(SignalKind::hangup()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            let term_fut = async {
                if let Some(s) = self.sigterm.as_mut() {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let hup_fut = async {
                if let Some(s) = self.sighup.as_mut() {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = term_fut => {}
                _ = hup_fut => {}
            }
        }
        #[cfg(not(unix))]
        {
            std::future::pending::<()>().await;
        }
    }
}

/// Armed persistent `SIGINT` / console `Ctrl+C` listener.
///
/// Cancel-safe across `tokio::select!` iterations: in scripted mode it aborts the run with exit
/// 130; in interactive mode it cancels only the active cooked prompt (`/settings`, `!cmd`) or
/// turn instead of killing the entire REPL.
struct CtrlCListener {
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
    #[cfg(windows)]
    ctrl_c: Option<tokio::signal::windows::CtrlC>,
}

impl CtrlCListener {
    fn arm() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Self {
                sigint: signal(SignalKind::interrupt()).ok(),
            }
        }
        #[cfg(windows)]
        {
            Self {
                ctrl_c: tokio::signal::windows::ctrl_c().ok(),
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self {}
        }
    }

    async fn recv(&mut self) -> bool {
        #[cfg(unix)]
        {
            if let Some(s) = self.sigint.as_mut() {
                return s.recv().await.is_some();
            }
            std::future::pending::<bool>().await
        }
        #[cfg(windows)]
        {
            if let Some(s) = self.ctrl_c.as_mut() {
                return s.recv().await.is_some();
            }
            std::future::pending::<bool>().await
        }
        #[cfg(not(any(unix, windows)))]
        {
            tokio::signal::ctrl_c().await.is_ok()
        }
    }
}

fn main() -> ExitCode {
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal_state();
        prev_hook(info);
    }));

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to initialize async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let code = rt.block_on(async_main());
    if code == ExitCode::from(130) {
        // A blocked OS pipe read cannot be interrupted by dropping its async waiter.
        rt.shutdown_timeout(std::time::Duration::from_millis(100));
    }
    restore_terminal_state();
    code
}

async fn async_main() -> ExitCode {
    #[cfg(feature = "driver-experiment")]
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--experimental-driver")])
    {
        let cancel = CancelToken::new();
        let mut signals = CtrlCListener::arm();
        let run = elfin_host::driver_eval::cli_fixture(cancel.clone());
        tokio::pin!(run);
        let result = tokio::select! {
            r=&mut run=>r,
            got=signals.recv()=>{
                if got {cancel.cancel();}
                run.await
            }
        };
        let status = match result {
            Ok(report) => {
                println!("{report}");
                if report["sample"]["delivered"] == true
                    && report["sample"]["outcome"]["state"] == "Completed"
                {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(e) => {
                eprintln!("driver fixture failed: {e}");
                ExitCode::FAILURE
            }
        };
        return if cancel.is_cancelled() {
            ExitCode::from(130)
        } else {
            status
        };
    }
    if let Some(bridge_res) =
        elfin_cli::sandbox::try_parse_internal_proxy_bridge_os(std::env::args_os().skip(1))
    {
        return match bridge_res {
            Ok(CliParseOutcome::InternalProxyBridge {
                unix_socket,
                program,
                args,
            }) => {
                match elfin_cli::sandbox::run_internal_proxy_bridge(&unix_socket, &program, &args)
                    .await
                {
                    Ok(code) => ExitCode::from(code),
                    Err(err) => {
                        eprintln!("error: {}", sanitize_terminal_text(&err));
                        ExitCode::FAILURE
                    }
                }
            }
            Err(err) => {
                eprintln!("error: {}", sanitize_terminal_text(&err));
                ExitCode::from(2)
            }
            _ => ExitCode::from(2),
        };
    }

    let mut args = match CliArgs::parse_from(std::env::args().skip(1)) {
        Ok(CliParseOutcome::Help(text)) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Ok(CliParseOutcome::Version(ver)) => {
            println!("{ver}");
            return ExitCode::SUCCESS;
        }
        Ok(CliParseOutcome::InitSandbox(root)) => {
            return match run_blocking_io(CancelToken::new(), move |_| {
                elfin_cli::sandbox::initialize(Path::new(&root))
            })
            .await
            {
                Ok(Ok(path)) => {
                    println!(
                        "Offline workspace ready at {}",
                        sanitize_terminal_text(&path.display().to_string())
                    );
                    ExitCode::SUCCESS
                }
                Ok(Err(err)) => {
                    eprintln!(
                        "Sandbox initialization failed: {}",
                        sanitize_terminal_text(&err)
                    );
                    ExitCode::FAILURE
                }
                Err(err) => {
                    eprintln!(
                        "Sandbox initialization failed: {}",
                        sanitize_terminal_text(&format!("{err:?}"))
                    );
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliParseOutcome::EnableSandboxLoopback { workspace }) => {
            return match elfin_cli::sandbox::run_enable_loopback(&workspace).await {
                Ok(msg) => {
                    println!("{}", sanitize_terminal_text(&msg));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!(
                        "Sandbox loopback setup failed: {}",
                        sanitize_terminal_text(&err)
                    );
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliParseOutcome::CleanupSandboxAcls { workspace }) => {
            return match elfin_cli::sandbox::run_cleanup_acls(&workspace).await {
                Ok(msg) => {
                    println!("{}", sanitize_terminal_text(&msg));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!(
                        "Sandbox ACL cleanup failed: {}",
                        sanitize_terminal_text(&err)
                    );
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliParseOutcome::InternalProxyBridge { .. }) => {
            debug_assert!(
                false,
                "--internal-proxy-bridge is intercepted via args_os()"
            );
            return ExitCode::from(2);
        }
        Ok(CliParseOutcome::McpRepin { server }) => {
            let Some(pins_path) = elfin_cli::default_mcp_pins_path() else {
                eprintln!(
                    "MCP repin failed: cannot resolve default pin store path (set HOME/USERPROFILE or ELFIN_MCP_PINS_PATH)"
                );
                return ExitCode::FAILURE;
            };
            let pins_for_io = pins_path.clone();
            let server_for_io = server.clone();
            return match run_blocking_io(CancelToken::new(), move |_| {
                elfin_tools::repin_mcp_server_on_disk(&pins_for_io, &server_for_io)
            })
            .await
            {
                Ok(Ok(removed)) => {
                    println!(
                        "Cleared {removed} pinned tool schema(s) for MCP server `{}` in {}",
                        sanitize_terminal_text(&server),
                        sanitize_terminal_text(&pins_path.display().to_string())
                    );
                    ExitCode::SUCCESS
                }
                Ok(Err(err)) => {
                    eprintln!(
                        "MCP repin failed: {}",
                        sanitize_terminal_text(&err.to_string())
                    );
                    ExitCode::FAILURE
                }
                Err(err) => {
                    eprintln!(
                        "MCP repin failed: {}",
                        sanitize_terminal_text(&format!("{err:?}"))
                    );
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliParseOutcome::SandboxCommand(command)) => {
            return match elfin_cli::sandbox::admin::execute(command).await {
                Ok(value) => {
                    println!(
                        "{}",
                        elfin_cli::sandbox_command::format_output(
                            &value,
                            std::io::stdout().is_terminal()
                        )
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!(
                        "Sandbox command failed: {}",
                        sanitize_terminal_text(&err.to_string())
                    );
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliParseOutcome::Run(args)) => *args,
        Err(err) => {
            eprintln!("error: {}", sanitize_terminal_text(&err));
            eprintln!("Run `elfin --help` for usage.");
            return ExitCode::from(2);
        }
    };

    if let (Ok(cwd), Some(home)) = (std::env::current_dir(), elfin_fs::user_home_dir()) {
        if implicit_home_workspace(&args, &cwd, &home) {
            args.workspace = None;
            args.home_chat = true;
            args.sandbox_mode = elfin_ir::SandboxModeKind::Off;
            if !args.system_explicit {
                args.system_prompt = "You are elfin, a concise, helpful AI assistant.".into();
            }
            if !args.json_output {
                eprintln!("Home directory chat mode (no workspace). Enter a project directory or pass --workspace <dir> to enable workspace tools.");
            }
        }
    }
    let explicit_settings = args.settings_path.is_some();
    let mut settings_path = args
        .settings_path
        .clone()
        .map(PathBuf::from)
        .or_else(default_settings_path);
    if let (Some(sp), Some(ws)) = (settings_path.as_ref(), args.workspace.as_deref()) {
        if let Err(err) =
            validate_host_state_path_outside_workspace("settings_path", sp, Some(Path::new(ws)))
        {
            if explicit_settings {
                eprintln!("settings error: {}", sanitize_terminal_text(&err));
                return ExitCode::from(2);
            }
            eprintln!(
                "settings warning: {} (skipping workspace-contained settings.json)",
                sanitize_terminal_text(&err)
            );
            settings_path = None;
        }
    }
    if let Some(sp) = settings_path.as_ref() {
        let sp_load = sp.clone();
        match run_blocking_io(CancelToken::new(), move |_| load_settings_sync(&sp_load)).await {
            Ok(Ok(loaded)) => {
                if let Err(err) = apply_settings_to_args(&mut args, &loaded) {
                    eprintln!(
                        "settings error ({}): {}",
                        sanitize_terminal_text(&sp.display().to_string()),
                        sanitize_terminal_text(&err)
                    );
                    return ExitCode::from(2);
                }
            }
            Ok(Err(err)) => {
                eprintln!("settings error: {}", sanitize_terminal_text(&err));
                return ExitCode::from(2);
            }
            Err(err) => {
                eprintln!(
                    "settings error: {}",
                    sanitize_terminal_text(&format!("{err:?}"))
                );
                return ExitCode::from(2);
            }
        }
        args.settings_path = Some(sp.to_string_lossy().to_string());
    } else {
        args.settings_path = None;
    }

    let io: Arc<dyn TerminalIo> = Arc::new(StdTerminalIo::default());
    let stdin_tty = std::io::stdin().is_terminal();
    let stdout_tty = std::io::stdout().is_terminal();
    let mode = StartupRunMode::resolve(&args, stdin_tty, stdout_tty);
    let is_scripted = mode == StartupRunMode::Scripted;
    args.interactive_startup = Some(!is_scripted);
    if !stdout_tty {
        args.color = false;
    }
    if mode != StartupRunMode::Tui && !args.json_output {
        args.mode = elfin_cli::UiMode::Cli;
    }
    if is_scripted && args.resume && !args.session_id_explicit && !args.continue_latest {
        eprintln!(
            "error: --resume requires --session-id, --resume=<id> or --continue in scripted mode"
        );
        return ExitCode::from(2);
    }
    let mut fatal_signals = FatalSignalListener::arm();
    let mut ctrl_c = CtrlCListener::arm();
    let mut stdin_only = false;
    if !stdin_tty {
        let cancel = CancelToken::new();
        let input = tokio::select! {
            res = run_blocking_io(cancel.clone(), |_| read_piped_stdin_bounded(std::io::stdin().lock(), STDIN_LIMIT)) =>
                res.map_err(|e| format!("read stdin: {e}")).and_then(|v| v),
            _ = fatal_signals.recv() => { cancel.cancel(); return ExitCode::from(130); }
            _ = ctrl_c.recv() => { cancel.cancel(); return ExitCode::from(130); }
        };
        match input {
            Ok(Some(text)) => {
                stdin_only = args.prompts.is_empty();
                merge_piped_stdin_into_prompts(&mut args.prompts, text);
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("error: {}", sanitize_terminal_text(&e));
                return ExitCode::from(2);
            }
        }
    }
    let maintenance_only = (args.import_legacy_session.is_some() || args.repair_session)
        && args.prompts.is_empty()
        && !args.resume;
    if is_scripted
        && !maintenance_only
        && !args.resume
        && args.prompts.iter().all(|p| p.trim().is_empty())
    {
        eprintln!("error: no input; supply -p <prompt> or pipe text into stdin");
        return ExitCode::from(2);
    }
    // Like Claude Code / Codex / pi, bare `elfin` starts a fresh session by default instead of
    // silently piling onto a static `default` session. `-c` continues the latest session,
    // `-r`/`--resume` opens the session picker (or resumes `--resume=<id>`), and `--session-id`
    // pins an explicit session ID.
    if !args.session_id_explicit
        && !args.continue_latest
        && !args.resume
        && !args.repair_session
        && args.import_legacy_session.is_none()
    {
        args.session_id = elfin_cli::session_ux::generate_fresh_session_id();
    }
    if args.resume && !args.session_id_explicit && !args.continue_latest && !is_scripted {
        args.resume_picker = true;
    }
    let home_elfin_dir = default_home_elfin_dir();
    let state_base_dir =
        resolve_default_state_base_dir(settings_path.as_deref(), home_elfin_dir.as_deref());

    if (!is_scripted || args.continue_latest || args.resume)
        && args.session_dir.is_none()
        && !args.ephemeral_session
    {
        if let Some(base) = state_base_dir.as_ref() {
            let default_sessions_dir = base.join("sessions");
            args.session_dir = Some(default_sessions_dir.to_string_lossy().to_string());
        }
    }
    if !args.no_audit_log && !args.ephemeral_session && args.audit_log_path.is_none() {
        if let Some(base) = state_base_dir.as_ref() {
            let default_audit_path = base.join("audit").join("permission.jsonl");
            args.audit_log_path = Some(default_audit_path.to_string_lossy().to_string());
        }
    }
    if is_scripted && !maintenance_only && !has_configured_api_key(&args) {
        if let Some(env_var) = required_api_key_env(&args) {
            let settings_label = settings_path
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| {
                    if home_elfin_dir.is_some() {
                        "<settings unavailable for this workspace>".into()
                    } else {
                        "<ephemeral: no HOME/USERPROFILE>".into()
                    }
                });
            io.write_err_sanitized(&format!(
                "Missing {env_var} environment variable or saved api_key in `{settings_label}`.\n\
                 Set $env:{env_var} = \"sk-...\" or run interactive `elfin` and use `/settings setup`.\n"
            ));
            io.flush();
            return ExitCode::from(2);
        }
    }

    let boot_cancel = CancelToken::new();
    let boot_fut = bootstrap_app_with_cancel(&args, Arc::clone(&io), boot_cancel.clone());
    tokio::pin!(boot_fut);
    let boot_result = tokio::select! {
        res = &mut boot_fut => Some(res),
        _ = fatal_signals.recv() => None,
        _ = ctrl_c.recv() => None,
    };
    let app = match boot_result {
        Some(Ok(app)) => app,
        Some(Err(err)) => {
            io.write_err_sanitized(&format!("startup error: {err}\n"));
            io.flush();
            return ExitCode::from(1);
        }
        None => {
            boot_cancel.cancel();
            // The mount has its own grace period. Never drop a closing App.
            if let Ok(app) = boot_fut.await {
                app.close().await;
            }
            restore_terminal_state();
            return ExitCode::from(130);
        }
    };

    let cli = match CliService::of(&app.root) {
        Ok(svc) => svc,
        Err(err) => {
            io.write_err_sanitized(&format!("resolve cli@1 failed: {err}\n"));
            io.flush();
            app.close().await;
            return ExitCode::from(1);
        }
    };

    let exit_code = if is_scripted {
        let prompts = args.prompts.clone();
        let resume = args.resume;
        let cancel = CancelToken::new();
        let run_fut =
            cli.run_scripted_with_stdin_flag(&prompts, resume, cancel.clone(), stdin_only);
        tokio::pin!(run_fut);
        tokio::select! {
            summary = &mut run_fut => summary.exit_code,
            _ = fatal_signals.recv() => {
                // The call token follows the actual run, including a session chosen by --continue.
                cancel.cancel();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(3), &mut run_fut).await;
                restore_terminal_state();
                130
            }
            _ = ctrl_c.recv() => {
                cancel.cancel();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(3), &mut run_fut).await;
                restore_terminal_state();
                130
            }
        }
    } else {
        let fatal_cancel = CancelToken::new();
        let (sigint_tx, sigint_rx) = tokio::sync::watch::channel(0u64);
        let run_fut =
            cli.run_interactive_with_signals(args.resume, fatal_cancel.clone(), Some(sigint_rx));
        tokio::pin!(run_fut);
        loop {
            tokio::select! {
                code = &mut run_fut => break code,
                _ = fatal_signals.recv() => {
                    fatal_cancel.cancel();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), &mut run_fut).await;
                    restore_terminal_state();
                    break 130;
                }
                got = ctrl_c.recv() => {
                    if got {
                        let next = sigint_tx.borrow().wrapping_add(1);
                        let _ = sigint_tx.send(next);
                    }
                }
            }
        }
    };

    restore_terminal_state();
    app.close().await;
    ExitCode::from(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_mode_matrix_and_exact_home_match() {
        use StartupRunMode::*;
        let args = CliArgs::default();
        assert_eq!(StartupRunMode::resolve(&args, true, true), Tui);
        assert_eq!(StartupRunMode::resolve(&args, true, false), Line);
        for stdout in [false, true] {
            assert_eq!(StartupRunMode::resolve(&args, false, stdout), Scripted);
            assert_eq!(
                StartupRunMode::resolve(
                    &CliArgs {
                        json_output: true,
                        ..args.clone()
                    },
                    true,
                    stdout
                ),
                Scripted
            );
            assert_eq!(
                StartupRunMode::resolve(
                    &CliArgs {
                        prompts: vec!["p".into()],
                        ..args.clone()
                    },
                    true,
                    stdout
                ),
                Scripted
            );
        }
        let home = std::env::temp_dir();
        assert!(implicit_home_workspace(&args, &home, &home));
        assert!(!implicit_home_workspace(
            &args,
            &home.join("project"),
            &home
        ));
        assert!(!implicit_home_workspace(
            &CliArgs {
                workspace_explicit: true,
                ..args
            },
            &home,
            &home
        ));
    }

    #[test]
    fn bounded_pipe_preserves_utf8_whitespace_and_exact_byte_limit() {
        let text = "   a\n  中\r\n";
        let piped = read_piped_stdin_bounded(text.as_bytes(), text.len())
            .unwrap()
            .unwrap();
        assert_eq!(piped, text);
        let mut prompts = vec!["review".into(), "next".into()];
        merge_piped_stdin_into_prompts(&mut prompts, piped);
        assert_eq!(
            prompts,
            [format!("review\n\n--- stdin ---\n{text}"), "next".into()]
        );
        assert!(read_piped_stdin_bounded(text.as_bytes(), text.len() - 1).is_err());
        assert!(read_piped_stdin_bounded(&[0xff][..], STDIN_LIMIT).is_err());
        assert_eq!(
            read_piped_stdin_bounded(&b" \t\r\n"[..], STDIN_LIMIT).unwrap(),
            None
        );
    }

    #[test]
    fn resolve_default_state_base_dir_never_falls_back_to_relative_cwd() {
        assert_eq!(resolve_default_state_base_dir(None, None), None);
        assert_eq!(
            resolve_default_state_base_dir(Some(Path::new(".elfin/settings.json")), None),
            None
        );
        assert_eq!(
            resolve_default_state_base_dir(None, Some(Path::new(".elfin"))),
            None
        );

        let abs = std::env::temp_dir().join("elfin_home_test");
        let abs_settings = abs.join("settings.json");
        assert_eq!(
            resolve_default_state_base_dir(Some(&abs_settings), None),
            Some(abs.clone())
        );
        assert_eq!(resolve_default_state_base_dir(None, Some(&abs)), Some(abs));
    }
}
