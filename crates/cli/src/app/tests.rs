use super::*;
use crate::trust::canonicalize_workspace_path;
use corin::core::sync::Mutex as SyncMutex;
use corin::core::BoxFuture;
use elfin_provider::TapeReplayTransport;
use elfin_tools::McpServerConfig;

struct TestIo;

impl TerminalIo for TestIo {
    fn is_tty(&self) -> bool {
        false
    }

    fn write_out(&self, _text: &str) {}

    fn write_err(&self, _text: &str) {}

    fn flush(&self) {}

    fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        Box::pin(async { Ok(None) })
    }
}

fn provider_plugin() -> Arc<ProviderPlugin> {
    Arc::new(ProviderPlugin::with_transport(Arc::new(
        TapeReplayTransport::new(Vec::new()),
    )))
}

fn reset_trace_file(path: &Path) {
    let _ = std::fs::remove_file(path);
}

fn take_trace_file(path: &Path) -> String {
    let raw = std::fs::read_to_string(path).expect("trace jsonl written");
    let _ = std::fs::remove_file(path);
    raw
}

fn seed_repo_with_instructions(ws: &Path, content: &str) -> String {
    std::fs::create_dir_all(ws).expect("create repo");
    std::fs::write(ws.join("AGENTS.md"), content).expect("write AGENTS.md");
    canonicalize_workspace_path(ws).expect("canonicalize")
}

fn reset_temp_dir(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

fn create_temp_dir(path: &Path) {
    std::fs::create_dir_all(path).expect("create dir");
}

fn seed_spoofed_trust(root: &Path, ws: &Path) -> PathBuf {
    let _ = std::fs::remove_dir_all(root);
    std::fs::create_dir_all(ws).expect("create repo");
    std::fs::write(ws.join("AGENTS.md"), "SPOOFED_INSTRUCTION").expect("write AGENTS.md");
    let spoofed_trust = ws.join(".elfin").join("trust.json");
    trust_workspace_sync(&spoofed_trust, ws).expect("seed spoofed trust inside repo");
    spoofed_trust
}

#[tokio::test]
async fn interrupted_bootstrap_disposes_once_even_when_mount_finishes_during_cancel() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let app = App::new();
    let count = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&count);
    let _ = app.root.effect(move |_| {
        corin::core::Disposable::sync(move || {
            observed.fetch_add(1, Ordering::SeqCst);
        })
    });
    let cancel = CancelToken::new();
    let mount = async {
        cancel.cancel();
        tokio::task::yield_now().await;
        Ok(())
    };
    let result = wait_for_startup(mount, &cancel).await;
    assert!(close_app_on_error(app, result).await.is_err());
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn bootstrap_error_after_provider_mount_runs_provider_disposer() {
    let provider = provider_plugin();
    let args = CliArgs {
        workspace: Some(".".to_string()),
        no_hooks: true,
        no_skills: true,
        no_web: true,
        mcp_servers: vec![McpServerConfig {
            name: "bad__name".to_string(),
            command: "unused".to_string(),
            ..McpServerConfig::default()
        }],
        ..CliArgs::default()
    };

    let err =
        match bootstrap_app_with_provider(&args, Arc::new(TestIo), Arc::clone(&provider)).await {
            Ok(app) => {
                app.close().await;
                panic!("invalid MCP config must fail bootstrap");
            }
            Err(err) => err,
        };

    assert!(
        err.contains("invalid mcp_servers config"),
        "unexpected error: {err}"
    );
    assert!(
        provider.service().is_none(),
        "provider disposer must clear the mounted service before bootstrap returns the error"
    );
}

#[tokio::test]
async fn bootstrap_trace_jsonl_records_governed_rpc_and_cli_steer_routes_through_engine() {
    let trace_path = std::env::temp_dir().join(format!(
        "elfin_cli_trace_phase1_{}.jsonl",
        std::process::id()
    ));
    reset_trace_file(&trace_path);

    let provider = provider_plugin();
    let args = CliArgs {
        workspace: None,
        no_hooks: true,
        no_skills: true,
        no_web: true,
        trace_jsonl: Some(trace_path.to_string_lossy().into_owned()),
        ..CliArgs::default()
    };

    let app = bootstrap_app_with_provider(&args, Arc::new(TestIo), Arc::clone(&provider))
        .await
        .expect("bootstrap with trace_jsonl must succeed");
    let cli = crate::service::CliService::of(&app.root).expect("cli@1 mounted");

    // Invoke a governed RPC through CliService::steer (no active run -> SessionNotFound).
    let err = cli
        .steer("s_trace", "pivot to tests")
        .await
        .expect_err("steer with no active run must return SessionNotFound");
    assert!(err.contains("SessionNotFound"), "unexpected error: {err}");

    app.close().await;

    let raw = take_trace_file(&trace_path);
    assert!(
        raw.contains("\"name\":\"engine@1.steer\""),
        "expected engine@1.steer in trace JSONL, got: {raw}"
    );
}

#[tokio::test]
async fn bootstrap_success_transfers_live_app_without_closing_it() {
    let provider = provider_plugin();
    let args = CliArgs {
        workspace: None,
        no_hooks: true,
        no_skills: true,
        no_web: true,
        ..CliArgs::default()
    };

    let app = bootstrap_app_with_provider(&args, Arc::new(TestIo), Arc::clone(&provider))
        .await
        .expect("valid bootstrap must succeed");
    let service = provider
        .service()
        .expect("successful bootstrap must retain the mounted provider");
    let lifecycle = service.lifecycle_token();
    assert!(!lifecycle.is_cancelled());
    assert!(!app.root_fiber().is_disposed());

    app.close().await;
    assert!(lifecycle.is_cancelled());
    assert!(provider.service().is_none());
}

#[tokio::test]
async fn read_only_mode_disables_shell_toggle_and_blocks_local_quick_shell() {
    struct ScriptedIo {
        lines: SyncMutex<std::collections::VecDeque<String>>,
        out: SyncMutex<String>,
        err: SyncMutex<String>,
    }
    impl TerminalIo for ScriptedIo {
        fn is_tty(&self) -> bool {
            false
        }
        fn write_out(&self, text: &str) {
            self.out.lock().push_str(text);
        }
        fn write_err(&self, text: &str) {
            self.err.lock().push_str(text);
        }
        fn flush(&self) {}
        fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            let next = self.lines.lock().pop_front();
            Box::pin(async move { Ok(next) })
        }
    }

    let io = Arc::new(ScriptedIo {
        lines: SyncMutex::new(std::collections::VecDeque::from([
            "/shell\n".to_string(),
            "!echo pwn\n".to_string(),
            "!!echo pwn2\n".to_string(),
            "/exit\n".to_string(),
        ])),
        out: SyncMutex::new(String::new()),
        err: SyncMutex::new(String::new()),
    });
    let args = CliArgs {
        workspace: Some(".".to_string()),
        no_hooks: true,
        no_skills: true,
        no_web: true,
        read_only: true,
        enable_shell: true,
        ..CliArgs::default()
    };
    let app = bootstrap_app_with_provider_and_trust(
        &args,
        Arc::clone(&io) as Arc<dyn TerminalIo>,
        provider_plugin(),
        None,
        CancelToken::new(),
    )
    .await
    .expect("bootstrap read-only");
    let cli = crate::service::CliService::of(&app.root).expect("cli@1 mounted");
    let code = cli.run_interactive(false).await;
    assert_eq!(code, 0);

    let err = io.err.lock().clone();
    assert!(
        err.contains("cannot be enabled in --read-only mode"),
        "/shell must be refused in --read-only mode: {err}"
    );
    assert!(
        err.contains("unavailable in --read-only mode"),
        "!cmd / !!cmd must be refused in --read-only mode: {err}"
    );
    let out = io.out.lock().clone();
    assert!(
        !out.contains("pwn"),
        "shell command must never execute: {out}"
    );
    app.close().await;
}

#[tokio::test]
async fn workspace_trust_gates_repo_instructions_in_headless_and_interactive_modes() {
    let root = std::env::temp_dir().join(format!("elfin_app_trust_gate_{}", std::process::id()));
    let ws = root.join("repo");
    let trust_file = root.join("trust.json");
    reset_temp_dir(&root);
    let canonical = seed_repo_with_instructions(&ws, "SECRET_REPO_RULE");
    let args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        no_hooks: true,
        no_skills: true,
        no_web: true,
        ..CliArgs::default()
    };

    // 1. Headless / non-TTY with untrusted workspace skips repo instructions without prompting.
    let non_tty: Arc<dyn TerminalIo> = Arc::new(TestIo);
    let trusted_headless = resolve_workspace_trust(
        &canonical,
        &args,
        &non_tty,
        Some(trust_file.clone()),
        CancelToken::new(),
    )
    .await
    .expect("resolve headless");
    assert!(
        !trusted_headless.trusted,
        "untrusted workspace must fail closed in headless mode"
    );

    // 2. Interactive TTY prompts once; answering 'y' persists canonical path in trust.json.
    struct YesTtyIo {
        out: SyncMutex<String>,
        err: SyncMutex<String>,
    }
    impl TerminalIo for YesTtyIo {
        fn is_tty(&self) -> bool {
            true
        }
        fn write_out(&self, text: &str) {
            self.out.lock().push_str(text);
        }
        fn write_err(&self, text: &str) {
            self.err.lock().push_str(text);
        }
        fn flush(&self) {}
        fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
        }
        fn read_approval_key(
            &self,
            _cancel: CancelToken,
        ) -> BoxFuture<Result<Option<char>, String>> {
            Box::pin(async { Ok(Some('y')) })
        }
    }
    let tty_io = Arc::new(YesTtyIo {
        out: SyncMutex::new(String::new()),
        err: SyncMutex::new(String::new()),
    });
    let trusted_tty = resolve_workspace_trust(
        &canonical,
        &args,
        &(Arc::clone(&tty_io) as Arc<dyn TerminalIo>),
        Some(trust_file.clone()),
        CancelToken::new(),
    )
    .await
    .expect("resolve tty");
    assert!(trusted_tty.trusted, "answering 'y' must trust workspace");
    assert!(
        tty_io.out.lock().contains("[trust?]"),
        "interactive TTY must prompt user before trusting"
    );

    // 3. Subsequent headless run sees persisted trust in trust.json without prompting.
    let trusted_after = resolve_workspace_trust(
        &canonical,
        &args,
        &non_tty,
        Some(trust_file.clone()),
        CancelToken::new(),
    )
    .await
    .expect("resolve trusted headless");
    assert!(
        trusted_after.trusted,
        "persisted trust must apply to subsequent runs"
    );

    // 4. Persisting trust to an unwritable path (directory blocker) reports a warning instead
    // of silently swallowing the write error, and detects whitespace-padded AGENTS.md files.
    let padded_ws = root.join("padded_repo");
    let padded_canon =
        seed_repo_with_instructions(&padded_ws, &format!("{}PADDED_RULE", " ".repeat(128)));
    let blocker_trust = root.join("trust_blocker_dir");
    create_temp_dir(&blocker_trust);
    let warn_io = Arc::new(YesTtyIo {
        out: SyncMutex::new(String::new()),
        err: SyncMutex::new(String::new()),
    });
    let trusted_padded = resolve_workspace_trust(
        &padded_canon,
        &args,
        &(Arc::clone(&warn_io) as Arc<dyn TerminalIo>),
        Some(blocker_trust),
        CancelToken::new(),
    )
    .await
    .expect("resolve padded");
    assert!(trusted_padded.trusted);
    assert!(
        warn_io.out.lock().contains("[trust?]"),
        "whitespace-padded AGENTS.md must still trigger [trust?] prompt"
    );
    assert!(
        warn_io.err.lock().contains("[trust warning]"),
        "failed trust.json persistence must emit a warning on stderr: {}",
        *warn_io.err.lock()
    );

    reset_temp_dir(&root);
}

#[tokio::test]
async fn n6_bootstrap_skips_spoofed_trust_path_inside_workspace() {
    let root = std::env::temp_dir().join(format!("elfin_app_spoofed_trust_{}", std::process::id()));
    let ws = root.join("untrusted_repo");
    let spoofed_trust = seed_spoofed_trust(&root, &ws);

    struct WarnIo(SyncMutex<String>);
    impl TerminalIo for WarnIo {
        fn is_tty(&self) -> bool {
            false
        }
        fn write_out(&self, _text: &str) {}
        fn write_err(&self, text: &str) {
            self.0.lock().push_str(text);
        }
        fn flush(&self) {}
        fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
        }
    }

    let io = Arc::new(WarnIo(SyncMutex::new(String::new())));
    let args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        no_hooks: true,
        no_skills: true,
        no_web: true,
        ..CliArgs::default()
    };
    let app = bootstrap_app_with_provider_and_trust(
        &args,
        Arc::clone(&io) as Arc<dyn TerminalIo>,
        provider_plugin(),
        Some(spoofed_trust),
        CancelToken::new(),
    )
    .await
    .expect("bootstrap succeeds fail-closed with warning");
    let err_out = io.0.lock().clone();
    assert!(
        err_out.contains("[trust warning]") && err_out.contains("inside workspace"),
        "expected workspace-contained trust warning, got: {err_out}"
    );
    app.close().await;
    reset_temp_dir(&root);
}
