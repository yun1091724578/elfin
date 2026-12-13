#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use corin::core::run_blocking_io;
use corin::core::CancelToken;
use elfin_cli::{
    apply_settings_to_args, bootstrap_app, default_home_elfin_dir, default_settings_path,
    has_configured_api_key, load_settings_sync, required_api_key_env, restore_terminal_state,
    CliArgs, CliParseOutcome, CliService, StdTerminalIo, TerminalIo,
};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

fn is_dangerous_loader_env_var(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_") || upper.starts_with("DYLD_")
}

/// Strip dynamic-linker injection variables (`LD_*` / `DYLD_*`) early while the process is still
/// single-threaded before Tokio spawns worker threads or child processes.
fn scrub_loader_env_vars() {
    let keys: Vec<std::ffi::OsString> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let lossy = k.to_string_lossy();
            is_dangerous_loader_env_var(&lossy).then_some(k)
        })
        .collect();
    for key in keys {
        std::env::remove_var(key);
    }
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

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        let term_fut = async {
            if let Some(s) = sigterm.as_mut() {
                let _ = s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let hup_fut = async {
            if let Some(s) = sighup.as_mut() {
                let _ = s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term_fut => {}
            _ = hup_fut => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn main() -> ExitCode {
    scrub_loader_env_vars();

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
    restore_terminal_state();
    code
}

async fn async_main() -> ExitCode {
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
            return match elfin_cli::sandbox::initialize(Path::new(&root)) {
                Ok(path) => {
                    println!("Offline workspace ready at {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Sandbox initialization failed: {err}");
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
                    eprintln!("Sandbox command failed: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliParseOutcome::Run(args)) => *args,
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!("Run `elfin --help` for usage.");
            return ExitCode::from(2);
        }
    };

    let settings_path = args
        .settings_path
        .clone()
        .map(PathBuf::from)
        .or_else(default_settings_path);
    if let Some(sp) = settings_path.as_ref() {
        let sp_load = sp.clone();
        match run_blocking_io(CancelToken::new(), move |_| load_settings_sync(&sp_load)).await {
            Ok(Ok(loaded)) => {
                if let Err(err) = apply_settings_to_args(&mut args, &loaded) {
                    eprintln!("settings error ({}): {err}", sp.display());
                    return ExitCode::from(2);
                }
            }
            Ok(Err(err)) => {
                eprintln!("settings error: {err}");
                return ExitCode::from(2);
            }
            Err(err) => {
                eprintln!("settings error: {err:?}");
                return ExitCode::from(2);
            }
        }
        args.settings_path = Some(sp.to_string_lossy().to_string());
    } else {
        args.settings_path = None;
    }

    let io: Arc<dyn TerminalIo> = Arc::new(StdTerminalIo::default());
    let is_scripted = !args.prompts.is_empty()
        || args.json_output
        || !io.is_tty()
        || (args.resume && !io.is_tty());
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
    if is_scripted && !has_configured_api_key(&args) {
        if let Some(env_var) = required_api_key_env(&args) {
            let settings_label = settings_path
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<ephemeral: no HOME/USERPROFILE>".to_string());
            eprintln!(
                "Missing {env_var} environment variable or saved api_key in `{settings_label}`."
            );
            eprintln!("Set $env:{env_var} = \"sk-...\" or run interactive `elfin` and use `/settings setup`.");
            return ExitCode::from(2);
        }
    }

    let app = match bootstrap_app(&args, Arc::clone(&io)).await {
        Ok(app) => app,
        Err(err) => {
            eprintln!("startup error: {err}");
            return ExitCode::from(1);
        }
    };

    let cli = match CliService::of(&app.root) {
        Ok(svc) => svc,
        Err(err) => {
            eprintln!("resolve cli@1 failed: {err}");
            app.close().await;
            return ExitCode::from(1);
        }
    };

    let exit_code = if !args.prompts.is_empty() || (args.resume && !io.is_tty()) {
        let prompts = args.prompts.clone();
        let resume = args.resume;
        let cancel = CancelToken::new();
        let run_fut = cli.run_scripted_with_cancel(&prompts, resume, cancel.clone());
        tokio::pin!(run_fut);
        tokio::select! {
            summary = &mut run_fut => summary.exit_code,
            _ = wait_shutdown_signal() => {
                // The call token follows the actual run, including a session chosen by --continue.
                cancel.cancel();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(3), &mut run_fut).await;
                restore_terminal_state();
                130
            }
        }
    } else {
        let cancel = CancelToken::new();
        let run_fut = cli.run_interactive_with_cancel(args.resume, cancel.clone());
        tokio::pin!(run_fut);
        tokio::select! {
            code = &mut run_fut => code,
            _ = wait_shutdown_signal() => {
                cancel.cancel();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(3), &mut run_fut).await;
                restore_terminal_state();
                130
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
    fn dangerous_loader_env_var_matches_ld_and_dyld_case_insensitively() {
        assert!(is_dangerous_loader_env_var("LD_PRELOAD"));
        assert!(is_dangerous_loader_env_var("LD_LIBRARY_PATH"));
        assert!(is_dangerous_loader_env_var("ld_audit"));
        assert!(is_dangerous_loader_env_var("DYLD_INSERT_LIBRARIES"));
        assert!(is_dangerous_loader_env_var("dyld_framework_path"));
        assert!(!is_dangerous_loader_env_var("PATH"));
        assert!(!is_dangerous_loader_env_var("ELFIN_SETTINGS_PATH"));
        assert!(!is_dangerous_loader_env_var("OLD_VALUE"));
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
