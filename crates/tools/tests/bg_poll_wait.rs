//! Integration tests proving `proc_poll(wait_for_exit: true)` eliminates premature wakeups on
//! incremental progress output (the RichLog background-pytest spin failure class) while keeping
//! backward-compatible streaming polls (`wait_for_exit: false`), disk-cap enforcement, and
//! bounded tail-preserving output drain.

use corin::core::{App, CallOptions};
use elfin_contracts::ToolsContractClient;
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, UserContent};
use elfin_tools::ToolsPlugin;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn path_str(&self) -> String {
        self.dir.to_string_lossy().into_owned()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn exec_req(name: &str, arguments: Value) -> ToolExecutionRequest {
    ToolExecutionRequest {
        tool_call_id: format!("call_{name}"),
        name: name.to_string(),
        arguments,
        session_id: Some("sess-bg-wait".to_string()),
        run_id: Some("run-bg-wait".to_string()),
        scope: None,
        timeout_ms: None,
    }
}

fn text_of(out: &ToolExecutionOutput) -> String {
    out.content
        .iter()
        .filter_map(|b| match b {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn proc_poll_wait_for_exit_blocks_past_progress_output_until_process_exits() {
    let ws = TempWorkspace::new("bg_poll_wait_exit");
    let app = App::new();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "enable_shell": true
        }),
    )
    .await
    .expect("mount ToolsPlugin");
    let client = ToolsContractClient::new(&app.root);

    #[cfg(windows)]
    let cmd = "echo PROGRESS_DOT & ping -n 2 127.0.0.1 >nul & echo FINAL_EXIT_SUMMARY";
    #[cfg(unix)]
    let cmd = "echo PROGRESS_DOT; sleep 0.35; echo FINAL_EXIT_SUMMARY";

    // Control: default incremental mode (`wait_for_exit: false`) still returns early on progress.
    let started_inc = client
        .execute(exec_req("proc_start", json!({ "command": cmd })))
        .await
        .expect("proc_start incremental");
    assert!(!started_inc.is_error, "{}", text_of(&started_inc));
    let inc_id = started_inc
        .metadata
        .as_ref()
        .and_then(|m| m["proc_id"].as_str())
        .expect("proc_id")
        .to_string();
    let polled_inc = client
        .execute(exec_req(
            "proc_poll",
            json!({ "proc_id": inc_id, "wait_ms": 5_000 }),
        ))
        .await
        .expect("incremental proc_poll");
    assert!(!polled_inc.is_error, "{}", text_of(&polled_inc));
    assert_eq!(
        polled_inc
            .metadata
            .as_ref()
            .and_then(|m| m["running"].as_bool()),
        Some(true),
        "default streaming proc_poll must still wake on first incremental output: {}",
        text_of(&polled_inc)
    );
    let _ = client
        .execute(exec_req("proc_kill", json!({ "proc_id": inc_id })))
        .await;

    // Fix: `wait_for_exit: true` waits through intermediate progress output and returns final
    // status + exit_code + full output in ONE call instead of spinning.
    let started_wait = client
        .execute(exec_req("proc_start", json!({ "command": cmd })))
        .await
        .expect("proc_start wait_for_exit");
    assert!(!started_wait.is_error, "{}", text_of(&started_wait));
    let wait_id = started_wait
        .metadata
        .as_ref()
        .and_then(|m| m["proc_id"].as_str())
        .expect("proc_id")
        .to_string();

    let waited = client
        .execute(exec_req(
            "proc_poll",
            json!({
                "proc_id": wait_id,
                "wait_for_exit": true,
                "wait_ms": 15_000
            }),
        ))
        .await
        .expect("wait_for_exit proc_poll");
    assert!(!waited.is_error, "{}", text_of(&waited));
    let meta = waited.metadata.as_ref().expect("metadata");
    assert_eq!(
        meta["running"].as_bool(),
        Some(false),
        "wait_for_exit must wait until exit: {}",
        text_of(&waited)
    );
    assert_eq!(meta["exit_code"].as_i64(), Some(0));
    let body = text_of(&waited);
    assert!(body.contains("PROGRESS_DOT"), "{body}");
    assert!(body.contains("FINAL_EXIT_SUMMARY"), "{body}");

    tokio::time::timeout(Duration::from_secs(5), app.close())
        .await
        .expect("app close");
}

#[tokio::test]
async fn long_poll_returns_running_before_rpc_timeout_and_can_resume_without_replaying_output() {
    let ws = TempWorkspace::new("bg_poll_rpc_deadline");
    let app = App::new();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({"workspace_root": ws.path_str(), "enable_shell": true}),
    )
    .await
    .expect("mount ToolsPlugin");
    let client = ToolsContractClient::new(&app.root);

    #[cfg(windows)]
    let cmd = "echo START_MARKER & ping -n 4 127.0.0.1 >nul & echo END_MARKER";
    #[cfg(unix)]
    let cmd = "echo START_MARKER; sleep 2.5; echo END_MARKER";

    let start = client
        .execute(exec_req("proc_start", json!({"command": cmd})))
        .await
        .expect("start process");
    let id = start.metadata.as_ref().unwrap()["proc_id"]
        .as_str()
        .unwrap();
    let poll = || {
        exec_req(
            "proc_poll",
            json!({
                "proc_id": id, "wait_ms": 60_000, "wait_for_exit": true
            }),
        )
    };
    let pending = client
        .execute_with(
            poll(),
            CallOptions::new().with_timeout(Duration::from_millis(1_500)),
        )
        .await
        .expect("poll should reply before the caller deadline");
    assert_eq!(pending.metadata.as_ref().unwrap()["running"], true);
    assert!(text_of(&pending).contains("START_MARKER"));

    let done = client.execute(poll()).await.expect("resume poll");
    let metadata = done.metadata.as_ref().unwrap();
    assert_eq!(metadata["running"], false);
    assert_eq!(metadata["exit_code"], 0);
    assert!(text_of(&done).contains("END_MARKER"));
    assert!(!text_of(&done).contains("START_MARKER"));
    app.close().await;
}

#[tokio::test]
async fn proc_poll_wait_for_exit_preserves_tail_summary_when_output_exceeds_max_bytes() {
    let ws = TempWorkspace::new("bg_poll_wait_tail");
    let app = App::new();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "enable_shell": true
        }),
    )
    .await
    .expect("mount ToolsPlugin");
    let client = ToolsContractClient::new(&app.root);

    // Emit >2KB of noise followed by a distinct final marker, then poll with a small 256B cap.
    #[cfg(windows)]
    let cmd = "for /L %i in (1,1,60) do @echo NOISE_LINE_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ & echo TAIL_MARKER_VERDICT_PASSED";
    #[cfg(unix)]
    let cmd = "i=0; while [ $i -lt 60 ]; do echo NOISE_LINE_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ; i=$((i+1)); done; echo TAIL_MARKER_VERDICT_PASSED";

    let started = client
        .execute(exec_req("proc_start", json!({ "command": cmd })))
        .await
        .expect("proc_start");
    let proc_id = started
        .metadata
        .as_ref()
        .and_then(|m| m["proc_id"].as_str())
        .expect("proc_id")
        .to_string();

    let waited = client
        .execute(exec_req(
            "proc_poll",
            json!({
                "proc_id": proc_id,
                "wait_for_exit": true,
                "wait_ms": 15_000,
                "max_output_bytes": 320
            }),
        ))
        .await
        .expect("proc_poll wait_for_exit");
    assert!(!waited.is_error, "{}", text_of(&waited));
    let body = text_of(&waited);
    assert_eq!(
        waited
            .metadata
            .as_ref()
            .and_then(|m| m["running"].as_bool()),
        Some(false)
    );
    assert!(
        body.contains("TAIL_MARKER_VERDICT_PASSED"),
        "wait_for_exit on exited process must retain head+tail summary in 1 call: {body}"
    );
    let metadata = waited.metadata.as_ref().expect("metadata");
    assert_eq!(
        metadata["truncated"].as_bool(),
        Some(true),
        "bounded exit drain clipping must honestly signal truncated=true so checks::classify marks Incomplete"
    );
    assert!(
        !metadata["has_more_output"].as_bool().unwrap_or(false),
        "bounded exit drain must not claim unread pollable bytes (has_more_output=false) or wedge pending_processes"
    );
    assert_eq!(
        metadata["check_observation"].as_str(),
        Some("incomplete"),
        "truncated exit drain must still classify as incomplete verification evidence"
    );
    assert_eq!(
        metadata["evidence"]["pending_processes"].as_u64(),
        Some(0),
        "bounded exit drain must clear the exited process from pending_processes"
    );

    tokio::time::timeout(Duration::from_secs(5), app.close())
        .await
        .expect("app close");
}
