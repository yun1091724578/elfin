use super::*;
use crate::{CliArgs, CliService, TerminalIo, UiMode};
use corin::core::{App, CallInterceptor, CallInvocation, Config, ErrorPayload, InterceptDecision};
use elfin_contracts::ToolsContractClient;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;

mod remote;

#[derive(Default)]
struct Io {
    lines: SyncMutex<VecDeque<String>>,
    menu: SyncMutex<VecDeque<usize>>,
    output: SyncMutex<String>,
    errors: SyncMutex<String>,
}

impl TerminalIo for Io {
    fn is_tty(&self) -> bool {
        false
    }
    fn write_out(&self, text: &str) {
        self.output.lock().push_str(text);
    }
    fn write_err(&self, text: &str) {
        self.errors.lock().push_str(text);
    }
    fn flush(&self) {}
    fn select_menu(
        &self,
        _: &str,
        _: &[String],
        _: CancelToken,
    ) -> BoxFuture<Result<Option<usize>, String>> {
        Box::pin(std::future::ready(Ok(self.menu.lock().pop_front())))
    }
    fn read_line(&self, _: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        Box::pin(std::future::ready(Ok(self.lines.lock().pop_front())))
    }
}

struct Fixture {
    app: App,
    io: Arc<Io>,
    ctrl: Arc<AccessController>,
    base: PathBuf,
}

impl Fixture {
    async fn new(initial: AccessProfile) -> Self {
        Self::mount(initial, false).await
    }

    async fn mount(initial: AccessProfile, web: bool) -> Self {
        Self::mount_with(initial, web, |_| {}).await
    }

    async fn mount_with(
        initial: AccessProfile,
        web: bool,
        configure: impl FnOnce(&mut CliArgs),
    ) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().join(format!(
            "elfin_commit_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = base.join("ws");
        let ws = run_blocking_io(CancelToken::new(), move |_| {
            std::fs::create_dir_all(&ws).unwrap();
            ws
        })
        .await
        .unwrap();
        let mut args = CliArgs {
            workspace: Some(ws.to_string_lossy().into_owned()),
            mode: UiMode::Cli,
            color: false,
            no_web: !web,
            no_hooks: true,
            no_skills: true,
            no_audit_log: true,
            ephemeral_session: true,
            settings_path: Some(base.join("settings.json").to_string_lossy().into_owned()),
            ..Default::default()
        };
        args.apply_access_profile(initial, true);
        configure(&mut args);
        let io = Arc::new(Io::default());
        let app = crate::app::bootstrap_app_with_trust(&args, io.clone(), None)
            .await
            .unwrap();
        let ctrl = CliService::of(&app.root)
            .unwrap()
            .access_controller
            .clone()
            .unwrap();
        Self {
            app,
            io,
            ctrl,
            base,
        }
    }

    async fn run(&self, lines: &[&str]) -> u8 {
        self.io
            .lines
            .lock()
            .extend(lines.iter().map(|s| format!("{s}\n")));
        CliService::of(&self.app.root)
            .unwrap()
            .run_interactive(false)
            .await
    }

    async fn close(self) {
        self.app.close().await;
        run_blocking_io(CancelToken::new(), move |_| {
            std::fs::remove_dir_all(self.base)
        })
        .await
        .unwrap()
        .unwrap();
    }

    fn inject(&self, method: &'static str, hits: &[usize]) -> Arc<Fault> {
        self.inject_at(method, hits, 1)
    }

    fn inject_at(&self, method: &'static str, hits: &[usize], hold_at: usize) -> Arc<Fault> {
        let fault = Arc::new(Fault {
            method,
            hold_at,
            calls: AtomicUsize::new(0),
            reject: hits.to_vec(),
            reached: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        });
        let _ = self.app.add_call_interceptor(fault.clone());
        fault
    }
}

// Exercise the managed call path without test flags in production services.
// An empty rejection list holds the selected RPC until the test releases it.
struct Fault {
    method: &'static str,
    hold_at: usize,
    calls: AtomicUsize,
    reject: Vec<usize>,
    reached: Arc<Notify>,
    release: Arc<Notify>,
}

impl CallInterceptor for Fault {
    fn name(&self) -> &str {
        "access-fault"
    }
    // Hold the call after AccessGate has recorded it as active.
    fn phase(&self) -> corin::core::InterceptPhase {
        corin::core::InterceptPhase::Verify
    }
    fn before_call(
        &self,
        call: CallInvocation,
        _: Config,
        _: CancelToken,
    ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
        let target = if self.method == "list" {
            elfin_ir::TOOLS_SERVICE_KEY
        } else {
            elfin_ir::PERMISSION_SERVICE_KEY
        };
        if call.service.as_ref() == target && call.method.as_ref() == self.method {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.reject.contains(&n) {
                return Box::pin(async {
                    Ok(InterceptDecision::Deny(ErrorPayload::new(
                        "fixture rejected update",
                    )))
                });
            }
            if self.reject.is_empty() && n == self.hold_at {
                let release = self.release.clone();
                self.reached.notify_one();
                return Box::pin(async move {
                    release.notified().await;
                    Ok(InterceptDecision::Allow)
                });
            }
        }
        Box::pin(async { Ok(InterceptDecision::Allow) })
    }
}

#[tokio::test]
async fn failed_permission_rpc_rolls_back_engine_files_and_shell_without_success_output() {
    let f = Fixture::new(AccessProfile::ReadOnly).await;
    let fault = f.inject("set_mode", &[1]);
    assert_eq!(
        f.run(&["/permissions full-bypass", "/settings show", "/exit"])
            .await,
        0
    );
    assert_eq!(fault.calls.load(Ordering::SeqCst), 2);
    assert!(f.io.errors.lock().contains("failed switching access tier"));
    assert!(!f.io.output.lock().contains("access ->"));
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().profile,
        AccessProfile::ReadOnly
    );
    let local = f.ctrl.local_tools.as_ref().unwrap();
    assert!(!local.sandbox().host_full_access());
    assert!(!local.config().enable_write && !local.config().enable_shell);
    assert!(local.shell_sandbox().is_some());
    assert!(
        f.ctrl
            .engine
            .as_ref()
            .unwrap()
            .1
            .service()
            .unwrap()
            .config()
            .read_only_mode
    );
    f.close().await;
}

#[tokio::test]
async fn dropped_request_during_commit_restores_before_allowing_dispatch() {
    let f = Fixture::new(AccessProfile::ReadOnly).await;
    let fault = f.inject("set_mode", &[]);
    let mut request = Box::pin(f.ctrl.set_profile(AccessProfile::FullAccessBypass));
    tokio::select! {
        result = &mut request => panic!("early commit: {result:?}"),
        _ = fault.reached.notified() => {}
    }
    let tools = ToolsContractClient::new(&f.app.root);
    assert!(
        tools.list().await.is_err(),
        "dispatch observed a partial transition"
    );
    let permission = PermissionContractClient::new(&f.app.root);
    assert!(
        permission.get_mode().await.is_err(),
        "uncommitted permission mode was readable during the transition"
    );
    assert_eq!(f.ctrl.snapshot().profile, AccessProfile::ReadOnly);
    drop(request);
    fault.release.notify_one();
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().profile,
        AccessProfile::ReadOnly
    );
    assert_eq!(permission.get_mode().await.unwrap(), PermissionMode::Auto);
    assert!(tools
        .list()
        .await
        .unwrap()
        .iter()
        .all(|s| s.definition.name != "write_file"));
    f.close().await;
}

#[tokio::test]
async fn failed_rollback_latches_the_access_gate_closed() {
    let f = Fixture::new(AccessProfile::Standard).await;
    f.inject("set_mode", &[1, 2]);
    let err = f
        .ctrl
        .set_profile(AccessProfile::FullAccessBypass)
        .await
        .unwrap_err();
    assert!(
        err.contains("rollback failed") && err.contains("restart required"),
        "{err}"
    );
    assert!(!f
        .ctrl
        .local_tools
        .as_ref()
        .unwrap()
        .sandbox()
        .host_full_access());
    assert!(f.ctrl.set_profile(AccessProfile::FullAccess).await.is_err());
    assert!(f.ctrl.enter_session("other").await.is_err());
    assert!(ToolsContractClient::new(&f.app.root).list().await.is_err());
    assert!(PermissionContractClient::new(&f.app.root)
        .get_mode()
        .await
        .is_err());
    f.close().await;
}

#[tokio::test]
async fn rollback_failure_is_reported_once_before_the_repl_exits() {
    // The tier command adds context to its error. Settings prints the raw error.
    for (command, context) in [
        ("/permissions full-bypass", "failed switching access tier"),
        ("/settings perm bypass", "access state unconfirmed"),
    ] {
        let f = Fixture::new(AccessProfile::Standard).await;
        let fault = f.inject("set_mode", &[1, 2]);
        let code = f.run(&[command, "/shell", "/exit"]).await;
        let errors = f.io.errors.lock().clone();
        let output = f.io.output.lock().clone();
        let pending = f.io.lines.lock().len();
        let frozen = f.ctrl.checked_snapshot().await.unwrap_err();
        f.close().await;

        assert_eq!(code, 1, "{command}");
        assert_eq!(fault.calls.load(Ordering::SeqCst), 2);
        assert_eq!(pending, 2, "read input after rollback failed");
        assert!(
            errors.contains(context) && errors.contains("fixture rejected update"),
            "{errors}"
        );
        assert_eq!(errors.matches(&frozen).count(), 1, "{errors}");
        assert_eq!(errors.matches("rollback failed").count(), 1, "{errors}");
        assert_eq!(errors.matches("restart required").count(), 1, "{errors}");
        assert!(
            !output.contains("access ->")
                && !output.contains("saved to")
                && !output.contains("shell tool")
        );
    }
}

#[tokio::test]
async fn settings_menu_stops_on_a_failed_rollback() {
    let f = Fixture::new(AccessProfile::Standard).await;
    f.inject("set_mode", &[1, 2]);
    // Permission mode, bypass, then a selection that must never be read.
    f.io.menu.lock().extend([6, 2, 0]);
    let code = f.run(&["/settings", "/exit"]).await;
    let errors = f.io.errors.lock().clone();
    let pending = f.io.menu.lock().len();
    f.close().await;
    assert_eq!(code, 1, "{errors}");
    assert_eq!(pending, 1);
    assert_eq!(errors.matches("rollback failed").count(), 1, "{errors}");
}

#[tokio::test]
async fn each_recoverable_permission_failure_is_reported_and_retry_is_allowed() {
    let f = Fixture::new(AccessProfile::Standard).await;
    f.inject("set_mode", &[1, 3]);
    assert_eq!(
        f.run(&[
            "/permissions bypass",
            "/permissions bypass",
            "/permissions bypass",
            "/exit"
        ])
        .await,
        0
    );
    let errors = f.io.errors.lock().clone();
    assert_eq!(
        errors.matches("failed switching permission mode").count(),
        2,
        "{errors}"
    );
    assert!(!errors.contains("restart required"));
    assert_eq!(f.io.output.lock().matches("permission mode ->").count(), 1);
    f.close().await;
}

#[tokio::test]
async fn failed_final_readback_restores_session_grants_and_profile_together() {
    let f = Fixture::new(AccessProfile::Standard).await;
    let dir = f.base.join("additional");
    let dir = run_blocking_io(CancelToken::new(), move |_| {
        std::fs::create_dir(&dir).unwrap();
        dir.canonicalize().unwrap()
    })
    .await
    .unwrap();
    f.ctrl.grant_extra_dir(dir.clone(), true).await.unwrap();
    f.ctrl
        .set_profile(AccessProfile::FullAccessBypass)
        .await
        .unwrap();
    let before = f.ctrl.snapshot();
    f.inject("get_mode", &[2]);
    assert!(f.ctrl.reset_session().await.is_err());
    assert_eq!(f.ctrl.checked_snapshot().await.unwrap(), before);
    let local = f.ctrl.local_tools.as_ref().unwrap();
    assert_eq!(local.sandbox().extra_write_roots(), &[dir]);
    assert!(local.shell_sandbox().is_none());
    f.ctrl.reset_session().await.unwrap();
    assert!(local.sandbox().extra_write_roots().is_empty());
    assert!(local.shell_sandbox().is_some());
    f.close().await;
}

#[tokio::test]
async fn failed_settings_save_rolls_back_the_live_mode() {
    let f = Fixture::new(AccessProfile::Standard).await;
    let parent = f.base.join("not-a-directory");
    let parent = run_blocking_io(CancelToken::new(), move |_| {
        std::fs::write(&parent, b"file").unwrap();
        parent
    })
    .await
    .unwrap();
    let save = Some((parent.join("settings.json"), crate::CliSettings::default()));
    assert!(f
        .ctrl
        .change_mode(Some(PermissionMode::BypassPermissions), save)
        .await
        .is_err());
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().permission_mode,
        PermissionMode::Auto
    );
    f.close().await;
}

#[tokio::test]
async fn unexpected_shell_state_cannot_be_reported_as_a_successful_transition() {
    let f = Fixture::new(AccessProfile::Standard).await;
    f.ctrl.local_tools.as_ref().unwrap().set_shell_sandbox(None);
    let error = f
        .ctrl
        .set_profile(AccessProfile::FullAccess)
        .await
        .unwrap_err();
    assert!(error.contains("shell sandbox"), "{error}");
    assert!(f.ctrl.checked_snapshot().await.is_err());
    f.close().await;
}

#[tokio::test]
async fn access_gate_verifies_only_scoped_calls_and_releases_cancelled_reads() {
    use corin::core::{to_error_payload, ArgsAccess, CallOptions, InterceptFilter, InterceptPhase};
    let f = Fixture::new(AccessProfile::Standard).await;
    let gate = &f.ctrl.gate;
    assert_eq!(
        gate.filter(),
        InterceptFilter::Services(&[
            "permission@1",
            "tools@1",
            "engine@1",
            "engine_control@1",
            "driver@1",
        ])
    );
    assert_eq!(gate.args_access(), ArgsAccess::None);
    assert_eq!(gate.phase(), InterceptPhase::Verify);

    let client = ToolsContractClient::new(&f.app.root);
    gate.begin().unwrap();
    let err = client.list().await.unwrap_err();
    assert_eq!(to_error_payload(err.as_ref()).code, "access.unavailable");
    gate.finish();
    client.list().await.unwrap();

    let fault = f.inject("list", &[]);
    let cancel = CancelToken::new();
    let pending = client.list_with(CallOptions::new().with_cancel(cancel.clone()));
    tokio::pin!(pending);
    tokio::select! {
        reply = &mut pending => panic!("unexpected reply: {reply:?}"),
        _ = fault.reached.notified() => {}
    }
    assert!(gate.begin().is_err());
    cancel.cancel();
    let err = pending.await.unwrap_err();
    assert_eq!(to_error_payload(err.as_ref()).code, "host_cancel");
    gate.begin().unwrap();
    gate.finish();
    f.close().await;
}

#[tokio::test]
async fn in_flight_tool_prevents_switch_until_corin_settles_it() {
    let f = Fixture::new(AccessProfile::Standard).await;
    let fault = f.inject("list", &[]);
    let client = ToolsContractClient::new(&f.app.root);
    let list = client.list();
    tokio::pin!(list);
    tokio::select! {
        result = &mut list => panic!("early reply: {result:?}"),
        _ = fault.reached.notified() => {}
    }
    let err = f
        .ctrl
        .set_profile(AccessProfile::FullAccess)
        .await
        .unwrap_err();
    assert!(err.contains("active tool calls"), "{err}");
    assert!(!f
        .ctrl
        .local_tools
        .as_ref()
        .unwrap()
        .sandbox()
        .host_full_access());
    fault.release.notify_one();
    list.await.unwrap();
    f.ctrl.set_profile(AccessProfile::FullAccess).await.unwrap();
    assert!(f
        .ctrl
        .local_tools
        .as_ref()
        .unwrap()
        .sandbox()
        .host_full_access());
    f.close().await;
}

#[tokio::test]
async fn raw_mode_changes_are_rejected_and_simultaneous_cycles_are_serialized() {
    let f = Fixture::new(AccessProfile::FullAccess).await;
    let permission = PermissionContractClient::new(&f.app.root);
    assert!(permission
        .set_mode(PermissionMode::BypassPermissions)
        .await
        .is_err());
    assert!(permission.cycle_mode().await.is_err());
    assert_eq!(permission.get_mode().await.unwrap(), PermissionMode::Auto);
    let (first, second) = tokio::join!(
        f.ctrl.change_mode(None, None),
        f.ctrl.change_mode(None, None)
    );
    assert_ne!(first.unwrap(), second.unwrap());
    assert_eq!(
        permission.get_mode().await.unwrap(),
        PermissionMode::BypassPermissions
    );
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().profile,
        AccessProfile::FullAccessBypass
    );
    f.close().await;
}

#[tokio::test]
async fn denied_settings_change_does_not_save_or_print_a_success_message() {
    let f = Fixture::new(AccessProfile::Standard).await;
    let fault = f.inject("set_mode", &[1]);
    assert_eq!(f.run(&["/settings perm bypass", "/exit"]).await, 0);
    assert_eq!(fault.calls.load(Ordering::SeqCst), 2);
    assert!(f.io.errors.lock().contains("fixture rejected update"));
    assert!(!f.io.output.lock().contains("saved to"));
    let path = f.base.join("settings.json");
    assert!(!run_blocking_io(CancelToken::new(), move |_| path.exists())
        .await
        .unwrap());
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().permission_mode,
        PermissionMode::Auto
    );
    f.close().await;
}

#[tokio::test]
async fn composite_rollback_restores_raw_configuration_including_omitted_defaults() {
    let f = Fixture::mount(AccessProfile::ReadOnly, true).await;
    let tools = f.ctrl.tools_fiber.as_ref().unwrap();
    let engine = &f.ctrl.engine.as_ref().unwrap().0;
    let original_tools = tools.config();
    let original_engine = engine.config();
    assert_eq!(tools.name(), "elfin-composite-tools");
    f.inject("set_mode", &[1]);
    assert!(f
        .ctrl
        .set_profile(AccessProfile::FullAccessBypass)
        .await
        .is_err());
    assert_eq!(tools.config(), original_tools);
    assert_eq!(engine.config(), original_engine);
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().profile,
        AccessProfile::ReadOnly
    );
    f.close().await;
}

#[tokio::test]
async fn project_save_advances_the_baseline_only_after_persistence() {
    let f = Fixture::new(AccessProfile::Standard).await;
    let ws = f.base.join("ws");
    f.ctrl.set_profile(AccessProfile::FullAccess).await.unwrap();
    assert!(f.ctrl.save_project(ws.clone(), ws.clone()).await.is_err());
    assert_eq!(
        f.ctrl.reset_session().await.unwrap().profile,
        AccessProfile::Standard
    );
    f.ctrl.set_profile(AccessProfile::FullAccess).await.unwrap();
    f.ctrl
        .save_project(ws, f.base.join("settings.json"))
        .await
        .unwrap();
    f.ctrl.set_profile(AccessProfile::Standard).await.unwrap();
    assert_eq!(
        f.ctrl.reset_session().await.unwrap().profile,
        AccessProfile::FullAccess
    );
    f.close().await;
}

#[tokio::test]
async fn read_only_round_trip_keeps_an_explicit_shell_toggle() {
    let f = Fixture::new(AccessProfile::Standard).await;
    assert!(!f.ctrl.toggle_shell().await.unwrap());
    f.ctrl.set_profile(AccessProfile::ReadOnly).await.unwrap();
    f.ctrl.set_profile(AccessProfile::Standard).await.unwrap();
    let local = f.ctrl.local_tools.as_ref().unwrap();
    assert!(!local.config().enable_shell);
    assert!(local.config().enable_write);
    f.ctrl.reset_session().await.unwrap();
    assert!(local.config().enable_shell);
    f.close().await;
}

fn shell_approval() -> elfin_ir::ApprovalRequest {
    elfin_ir::ApprovalRequest {
        session_id: "session".into(),
        run_id: "run".into(),
        turn: 1,
        tool_call_id: "call".into(),
        tool_name: "shell".into(),
        arguments: serde_json::json!({"command": "echo test"}),
        read_only: false,
        parallel_safe: false,
        annotations: Default::default(),
        consecutive_identical_calls: 0,
        suggested_rules: vec![],
        current_mode: Some(PermissionMode::Auto),
        risk_reason: None,
        switchable_modes: vec![PermissionMode::BypassPermissions],
        sandbox_escalation: None,
    }
}

#[tokio::test]
async fn sandbox_approval_and_repl_share_one_fatal_diagnostic() {
    let f = Fixture::new(AccessProfile::Standard).await;
    f.inject("get_mode", &[2, 3]); // Reject final verification and rollback verification.
    let mut req = shell_approval();
    req.sandbox_escalation = Some(elfin_ir::SandboxBlockInfo {
        kind: elfin_ir::SandboxBlockedKind::Filesystem,
        summary: "fixture".into(),
        target_path: Some(f.base.to_string_lossy().into_owned()),
        needs_write: false,
    });
    f.io.lines.lock().extend(["w".into(), "y".into()]);
    let response = elfin_contracts::ApprovalContractClient::new(&f.app.root)
        .decide(req)
        .await
        .unwrap();
    assert!(!response.approved);
    let reason = response.reason.unwrap();
    assert!(reason.contains("rollback failed"), "{reason}");
    assert_eq!(f.run(&["/exit"]).await, 1);
    let errors = f.io.errors.lock().clone();
    f.close().await;
    assert!(errors.contains("sandbox escalation error"), "{errors}");
    assert_eq!(errors.matches(&reason).count(), 1, "{errors}");
}

#[tokio::test]
async fn approval_cannot_switch_mode_and_explicit_change_rolls_back_on_failure() {
    let f = Fixture::new(AccessProfile::FullAccess).await;
    let fault = f.inject("set_mode", &[1]);
    let client = elfin_contracts::ApprovalContractClient::new(&f.app.root);
    let req = shell_approval();
    f.io.lines.lock().push_back("b".into());
    let refused = client.decide(req).await.unwrap();
    assert!(!refused.approved && refused.switch_mode.is_none());
    assert_eq!(fault.calls.load(Ordering::SeqCst), 0);
    let mode = Some(PermissionMode::BypassPermissions);
    let failed = f.ctrl.change_mode(mode, None).await.unwrap_err();
    assert!(failed.contains("fixture rejected update"));
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().permission_mode,
        PermissionMode::Auto
    );
    assert_eq!(fault.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        f.ctrl.change_mode(mode, None).await.unwrap(),
        PermissionMode::BypassPermissions
    );
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().profile,
        AccessProfile::FullAccessBypass
    );
    assert_eq!(fault.calls.load(Ordering::SeqCst), 3);
    f.close().await;
}

#[tokio::test]
async fn shell_and_approval_mode_share_the_session_baseline() {
    let f = Fixture::new(AccessProfile::FullAccess).await;
    assert_eq!(f.run(&["/shell", "/permissions bypass", "/exit"]).await, 0);
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().profile,
        AccessProfile::FullAccessBypass
    );
    assert!(!f.ctrl.local_tools.as_ref().unwrap().config().enable_shell);
    f.ctrl.reset_session().await.unwrap();
    assert!(f.ctrl.local_tools.as_ref().unwrap().config().enable_shell);
    assert_eq!(
        f.ctrl.checked_snapshot().await.unwrap().permission_mode,
        PermissionMode::Auto
    );
    f.close().await;
}

#[test]
fn interactive_defaults_preserve_explicit_boundaries_and_scripted_modes() {
    use crate::config::CliParseOutcome;
    let startup = |flags: &[&str], interactive: bool| {
        let CliParseOutcome::Run(mut args) =
            CliArgs::parse_from(flags.iter().map(|s| s.to_string())).unwrap()
        else {
            panic!("expected run")
        };
        args.settings_path = None;
        resolve_startup_access(*args, Some("."), false, interactive)
            .unwrap()
            .0
    };
    let default = startup(&[], true);
    assert_eq!(default.permission_mode, PermissionMode::BypassPermissions);
    assert_eq!(default.sandbox_mode, SandboxModeKind::Off);
    assert_eq!(
        default.access_profile,
        Some(AccessProfile::FullAccessBypass)
    );
    let auto = startup(&["--permission-mode", "auto"], true);
    assert_eq!(auto.permission_mode, PermissionMode::Auto);
    assert_eq!(auto.access_profile, Some(AccessProfile::FullAccess));
    assert!(!startup(&["--no-shell"], true).enable_shell);
    for flags in [
        &["--access", "standard"][..],
        &["--sandbox-mode", "workspace"],
        &["--sandbox-memory-mb", "4096"],
        &["--ask-for-approval", "never"],
        &["--isolate-tools"],
        &["--read-only"],
    ] {
        let args = startup(flags, true);
        assert_eq!(
            args.sandbox_mode,
            SandboxModeKind::InPlaceWorkspace,
            "{flags:?}"
        );
        assert_eq!(args.permission_mode, PermissionMode::Auto, "{flags:?}");
    }
    assert_eq!(
        startup(&[], false).access_profile,
        Some(AccessProfile::Standard)
    );
}
