//! Real unconfined T3 worker. Build `elfin-tools-worker` in the test profile's
//! target directory first (or set ELFIN_TOOLS_WORKER_BIN).
use super::*;
use corin::core::to_error_payload;
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolResultDetails, UserContent};
use serde_json::{json, Value};
use std::process::Command;
use std::time::Duration;
use tokio::time::timeout;

async fn execute(tools: &ToolsContractClient, name: &str, arguments: Value) -> ToolExecutionOutput {
    tools
        .execute(ToolExecutionRequest {
            scope: None,
            session_id: Some("r1".into()),
            run_id: Some("access".into()),
            tool_call_id: name.into(),
            name: name.into(),
            arguments,
            timeout_ms: Some(10_000),
        })
        .await
        .unwrap()
}

async fn assert_posture(f: &Fixture, profile: AccessProfile) {
    let read_only = profile.is_read_only();
    let state = f.ctrl.checked_snapshot().await.unwrap();
    assert_eq!(state.profile, profile);
    assert_eq!(state.read_only, read_only);
    assert_eq!(state.sandbox_status.mode, SandboxModeKind::Off);
    assert_eq!(state.permission_mode, profile.permission_mode());
    assert_eq!(
        PermissionContractClient::new(&f.app.root)
            .get_mode()
            .await
            .unwrap(),
        profile.permission_mode()
    );
    let (fiber, engine) = f.ctrl.engine.as_ref().unwrap();
    assert_eq!(fiber.resolved()["read_only_mode"], read_only);
    assert_eq!(engine.service().unwrap().config().read_only_mode, read_only);
    let cfg = f.ctrl.tools_fiber.as_ref().unwrap().resolved();
    assert_eq!(cfg["enable_write"], !read_only);
    assert_eq!(cfg["enable_shell"], !read_only);
    assert_eq!(cfg["host_full_access"], profile.allows_host_paths());
    let catalog = ToolsContractClient::new(&f.app.root).list().await.unwrap();
    assert!(catalog.iter().any(|s| s.definition.name == "read_file"));
    for name in ["write_file", "shell", "proc_start"] {
        assert_eq!(
            catalog.iter().any(|s| s.definition.name == name),
            !read_only,
            "{name} in {profile:?}"
        );
    }
}

async fn kill_worker(pid: u32) {
    let output = run_blocking_io(CancelToken::new(), move |_| {
        #[cfg(windows)]
        let result = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("Stop-Process -Id {pid} -Force -ErrorAction Stop"),
            ])
            .output();
        #[cfg(not(windows))]
        let result = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .output();
        result
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "kill worker {pid}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn exercise_worker(f: &Fixture) {
    let worker = f.ctrl.remote_tools.as_ref().unwrap();
    let tools = ToolsContractClient::new(&f.app.root);
    assert_posture(f, AccessProfile::ReadOnly).await;
    let pid = worker.worker_pid().unwrap();
    f.ctrl.set_profile(AccessProfile::FullAccess).await.unwrap();
    assert_posture(f, AccessProfile::FullAccess).await;
    let file = f.base.join("ws").join("r1.txt");
    let write = |content: &str| json!({"path": "r1.txt", "content": content});
    let out = execute(&tools, "write_file", write("before")).await;
    assert!(!out.is_error, "{out:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"before");

    let command = if cfg!(windows) {
        "ping -n 60 127.0.0.1 >nul"
    } else {
        "sleep 60"
    };
    let start = execute(&tools, "proc_start", json!({"command": command})).await;
    let Some(ToolResultDetails::BackgroundProcess {
        proc_id,
        running: true,
        ..
    }) = ToolResultDetails::from_metadata(start.metadata.as_ref())
    else {
        panic!("proc_start: {start:?}")
    };
    let args = json!({"proc_id": proc_id});
    let poll = execute(&tools, "proc_poll", args.clone()).await;
    assert!(
        matches!(
            ToolResultDetails::from_metadata(poll.metadata.as_ref()),
            Some(ToolResultDetails::BackgroundProcess { running: true, .. })
        ),
        "{poll:?}"
    );

    // Reset is the real transaction back to our read-only, sandbox-off baseline.
    // set_profile(ReadOnly) would request a different, fixed OS launcher.
    let err = f.ctrl.reset_session().await.unwrap_err();
    assert!(err.contains("stop active background processes"), "{err}");
    assert_posture(f, AccessProfile::FullAccess).await;
    let kill = execute(&tools, "proc_kill", args).await;
    assert!(
        matches!(
            ToolResultDetails::from_metadata(kill.metadata.as_ref()),
            Some(ToolResultDetails::BackgroundProcess {
                killed: true,
                was_running: Some(true),
                ..
            })
        ),
        "{kill:?}"
    );
    f.ctrl.reset_session().await.unwrap();
    assert_posture(f, AccessProfile::ReadOnly).await;
    assert_eq!(worker.worker_pid(), Some(pid));

    // Read #1 verifies the old state. Read #2 follows the live Configure receipt,
    // the Fiber updates and set_mode, immediately before confirm_worker.
    let original_engine = f.ctrl.engine.as_ref().unwrap().0.config();
    let tools_fiber = f.ctrl.tools_fiber.as_ref().unwrap();
    let original_tools = tools_fiber.config();
    let fault = f.inject_at("get_mode", &[], 2);
    let change = f.ctrl.set_profile(AccessProfile::FullAccessBypass);
    tokio::pin!(change);
    tokio::select! {
        result = &mut change => panic!("transaction settled before final readback: {result:?}"),
        _ = fault.reached.notified() => {}
    }
    assert_eq!(fault.calls.load(Ordering::SeqCst), 2);
    assert_eq!(f.ctrl.snapshot().profile, AccessProfile::ReadOnly);
    assert!(worker.config().enable_write && worker.config().enable_shell);
    assert_eq!(tools_fiber.resolved()["enable_write"], true);
    // The controller's internal read can see the staged mode. Ordinary
    // clients must not be able to see it or dispatch to the staged worker.
    assert_eq!(
        f.ctrl.permission().get_mode().await.unwrap(),
        PermissionMode::BypassPermissions
    );
    let permission = PermissionContractClient::new(&f.app.root);
    for err in [
        tools.list().await.unwrap_err(),
        permission.get_mode().await.unwrap_err(),
    ] {
        assert_eq!(to_error_payload(err.as_ref()).code, "access.unavailable");
    }
    assert_eq!(worker.worker_pid(), Some(pid));
    kill_worker(pid).await;
    // OS termination alone does not imply that the supervisor has retired this generation.
    timeout(Duration::from_secs(5), async {
        while worker.worker_pid() == Some(pid) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("supervisor did not retire the killed worker");
    fault.release.notify_one();
    let err = change.await.unwrap_err();
    assert!(
        err.starts_with("worker changed before access commit:")
            && err.contains("generation mismatch"),
        "{err}"
    );
    assert!(!err.contains("rollback failed"), "{err}");
    assert_ne!(worker.worker_pid().unwrap(), pid);
    assert_eq!(tools_fiber.config(), original_tools);
    assert_eq!(f.ctrl.engine.as_ref().unwrap().0.config(), original_engine);
    assert_posture(f, AccessProfile::ReadOnly).await;
    // The replacement worker has a fresh read ledger. Satisfy the overwrite
    // precondition before testing the independent access denial and retry.
    let read = execute(&tools, "read_file", json!({"path": "r1.txt"})).await;
    assert!(!read.is_error, "{read:?}");
    let denied = execute(&tools, "write_file", write("forbidden")).await;
    assert!(denied.is_error, "{denied:?}");
    assert!(
        denied.content.iter().any(|c| {
            matches!(c, UserContent::Text { text } if text.contains("write_file is disabled"))
        }),
        "{denied:?}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"before");
    f.ctrl
        .set_profile(AccessProfile::FullAccessBypass)
        .await
        .unwrap();
    assert_posture(f, AccessProfile::FullAccessBypass).await;
    let retry = execute(&tools, "write_file", write("after")).await;
    assert!(!retry.is_error, "{retry:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"after");
}

#[tokio::test]
async fn r1_real_worker_refuses_live_process_downgrade_and_fences_stale_receipt() {
    for attempt in 1..=5 {
        // Construct the posture directly: CLI flag parsing couples ReadOnly
        // to an OS sandbox, whereas this test needs the worker unconfined.
        let f = Fixture::mount_with(AccessProfile::ReadOnly, false, |args| {
            args.isolate_tools = true;
            args.sandbox_mode = SandboxModeKind::Off;
        })
        .await;
        let result = timeout(Duration::from_secs(30), exercise_worker(&f)).await;
        f.close().await;
        assert!(result.is_ok(), "R1 attempt {attempt} timed out");
    }
}
