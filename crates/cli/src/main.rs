#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use corin::core::run_blocking_io;
use corin::core::CancelToken;
use elfin_cli::{
    apply_settings_to_args, bootstrap_app, default_settings_path, has_configured_api_key,
    load_settings_sync, required_api_key_env, CliArgs, CliParseOutcome, CliService, StdTerminalIo,
    TerminalIo,
};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[tokio::main]
async fn main() -> ExitCode {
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
            return match elfin_cli::sandbox::initialize(std::path::Path::new(&root)) {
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
        .unwrap_or_else(default_settings_path);
    let sp_load = settings_path.clone();
    match run_blocking_io(CancelToken::new(), move |_| load_settings_sync(&sp_load)).await {
        Ok(Ok(loaded)) => {
            if let Err(err) = apply_settings_to_args(&mut args, &loaded) {
                eprintln!("settings error ({}): {err}", settings_path.display());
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
    args.settings_path = Some(settings_path.to_string_lossy().to_string());

    let io: Arc<dyn TerminalIo> = Arc::new(StdTerminalIo::default());
    let is_scripted = !args.prompts.is_empty()
        || args.json_output
        || !io.is_tty()
        || (args.resume && !io.is_tty());
    if (!is_scripted || args.continue_latest || args.resume)
        && args.session_dir.is_none()
        && !args.ephemeral_session
    {
        let default_sessions_dir = settings_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new(".elfin"))
            .join("sessions");
        args.session_dir = Some(default_sessions_dir.to_string_lossy().to_string());
    }
    if !args.no_audit_log && !args.ephemeral_session && args.audit_log_path.is_none() {
        let default_audit_path = settings_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new(".elfin"))
            .join("audit")
            .join("permission.jsonl");
        args.audit_log_path = Some(default_audit_path.to_string_lossy().to_string());
    }
    if is_scripted && !has_configured_api_key(&args) {
        if let Some(env_var) = required_api_key_env(&args) {
            eprintln!(
                "Missing {env_var} environment variable or saved api_key in `{}`.",
                settings_path.display()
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
            _ = tokio::signal::ctrl_c() => {
                // The call token follows the actual run, including a session chosen by --continue.
                cancel.cancel();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(3), &mut run_fut).await;
                130
            }
        }
    } else {
        cli.run_interactive(args.resume).await
    };

    app.close().await;
    ExitCode::from(exit_code)
}
