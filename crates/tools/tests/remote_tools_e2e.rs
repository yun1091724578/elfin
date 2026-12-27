use corin::core::{App, CallOptions, CancelToken, ErrorPayload, Plugin, TraceRecord, TraceSink};
use elfin_engine::{
    AgentEvent, EnginePlugin, Message, RunRequest, RunStatus, UserContent, TOOL_NOT_STARTED_PREFIX,
    TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use elfin_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use elfin_tools::remote::wire::sha256_file_hex;
use elfin_tools::{
    resolve_worker_binary, validate_remote_config, RemoteToolsConfig, RemoteToolsPlugin,
    ToolExecutionOutput, ToolExecutionRequest, WorkspaceLease, ERROR_CODE_DISCONNECTED,
    ERROR_CODE_PROTOCOL, ERROR_CODE_UNAVAILABLE, MAX_ALLOWED_FRAME_BYTES, TOOLS_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static REMOTE_WS_SEQ: AtomicU64 = AtomicU64::new(1);
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvVarGuard {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

impl EnvVarGuard {
    async fn set(key: &'static str, value: &str) -> Self {
        let lock = ENV_LOCK.lock().await;
        let prev = std::env::var_os(key);
        std::env::set_var(key, value);
        Self {
            key,
            prev,
            _lock: lock,
        }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

const WORKER_BIN: &str = env!("CARGO_BIN_EXE_elfin-tools-worker");

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = REMOTE_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "corin_remote_tools_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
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

fn openai_text_tape(text: &str) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-1",
            "choices": [{
                "index": 0,
                "delta": { "content": text },
                "finish_reason": "stop"
            }]
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn openai_tool_calls_tape(calls: &[(&str, &str, String)]) -> TapeEntry {
    let tc_json: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(idx, (id, name, args))| {
            json!({
                "index": idx,
                "id": id,
                "type": "function",
                "function": { "name": name, "arguments": args }
            })
        })
        .collect();
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-tools",
            "choices": [{
                "index": 0,
                "delta": { "tool_calls": tc_json },
                "finish_reason": "tool_calls"
            }]
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn slow_sleep_cmd() -> &'static str {
    if cfg!(windows) {
        "ping -n 30 127.0.0.1 >nul"
    } else {
        "sleep 30"
    }
}

fn kill_pid_externally(pid: u32) {
    let mut command = if cfg!(windows) {
        if Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output()
            .is_ok_and(|output| output.status.success())
        {
            return;
        }
        // Restricted Windows hosts may deny taskkill even for our own worker.
        let mut command = Command::new("powershell.exe");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("Stop-Process -Id {pid} -Force -ErrorAction Stop"),
        ]);
        command
    } else {
        let mut command = Command::new("kill");
        command.args(["-9", &pid.to_string()]);
        command
    };
    let output = command.output().expect("launch worker termination command");
    assert!(
        output.status.success(),
        "failed to terminate worker {pid}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn fake_shell_worker(script: &str) -> (String, Vec<String>) {
    if cfg!(windows) {
        let comspec = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string());
        (
            comspec,
            vec!["/D".to_string(), "/C".to_string(), script.to_string()],
        )
    } else {
        (
            "/bin/sh".to_string(),
            vec!["-c".to_string(), script.to_string()],
        )
    }
}

fn text_of(out: &ToolExecutionOutput) -> String {
    out.content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

fn provider_cfg() -> Value {
    json!({
        "providers": {
            "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
        },
        "models": { "m": { "id": "gpt-4o", "provider": "oai" } },
        "default_model": "m"
    })
}

#[tokio::test]
async fn r1_p0_remote_parity_full_engine_e2e_cancel_env_isolation_and_volatile() {
    let ws = TempWorkspace::new("p0_parity");
    std::fs::write(
        ws.path().join("README.md"),
        "\u{feff}# Corin\r\nStatus: draft\r\nLine3\r\nLine4\r\n",
    )
    .unwrap();
    std::fs::write(ws.path().join(".gitignore"), "*.secret\n").unwrap();
    std::fs::write(ws.path().join("ignored.secret"), "draft\n").unwrap();

    // Secret in host process must NEVER enter worker process or shell grandchildren.
    let _secret_env =
        EnvVarGuard::set("CORIN_TEST_REMOTE_SECRET_KEY", "sk-remote-secret-777").await;
    let env_cmd = if cfg!(windows) {
        "echo KEY=[%CORIN_TEST_REMOTE_SECRET_KEY%]"
    } else {
        "echo \"KEY=[$CORIN_TEST_REMOTE_SECRET_KEY]\""
    };

    let replay = Arc::new(TapeReplayTransport::new(vec![
        // Run 1 Turn 1: parallel read + search, then serial edit + shell over remote worker.
        openai_tool_calls_tape(&[
            (
                "c_read",
                "read_file",
                json!({ "path": "README.md" }).to_string(),
            ),
            (
                "c_search",
                "search_files",
                json!({ "query": "draft" }).to_string(),
            ),
            (
                "c_edit",
                "edit_file",
                json!({
                    "path": "README.md",
                    "old_text": "Status: draft",
                    "new_text": "Status: isolated"
                })
                .to_string(),
            ),
            ("c_sh", "shell", json!({ "command": env_cmd }).to_string()),
        ]),
        openai_text_tape("remote parity ok"),
        // Run 2 Turn 1: long-running shell cancelled via engine.cancel() (ADR 0001 §4).
        openai_tool_calls_tape(&[(
            "c_hang",
            "shell",
            json!({ "command": slow_sleep_cmd() }).to_string(),
        )]),
        // Run 3 Turn 1: verify worker survived cancel on the same PID.
        openai_tool_calls_tape(&[(
            "c_read_after",
            "read_file",
            json!({ "path": "README.md", "limit": 10 }).to_string(),
        )]),
        openai_text_tape("post cancel ok"),
    ]));

    let remote_plugin = Arc::new(RemoteToolsPlugin::new());
    let schema: Value =
        serde_json::from_str(&remote_plugin.config_schema().expect("remote config_schema"))
            .unwrap();
    assert_eq!(schema["type"], "object");
    corin::core::validate_volatile_paths(&remote_plugin.volatile_paths())
        .expect("valid remote volatile paths");

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg(),
    )
    .await
    .unwrap();
    let remote_fiber = app
        .plugin(
            Arc::clone(&remote_plugin) as Arc<dyn Plugin>,
            json!({
                "workspace_root": ws.path_str(),
                "worker_path": WORKER_BIN,
                "enable_shell": true,
                "eager_start": true,
                "active_process_limit": 16
            }),
        )
        .await
        .unwrap();
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({ "cancel_grace_ms": 500, "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();

    let remote_svc = remote_plugin.service().unwrap();
    let initial_pid = remote_svc
        .worker_pid()
        .expect("eager_start must leave worker ready with live PID");
    assert_ne!(initial_pid, std::process::id());

    let engine = engine_plugin.service().unwrap();
    let r1 = engine
        .run(RunRequest::user_text("rem-1", "update readme"), None)
        .await
        .unwrap();
    drop(_secret_env);

    assert_eq!(r1.status, RunStatus::Completed);
    assert_eq!(r1.turns, 2);
    assert_eq!(r1.tool_calls, 4);
    // CRLF + BOM preserved across remote read_file -> edit_file!
    assert_eq!(
        std::fs::read_to_string(ws.path().join("README.md")).unwrap(),
        "\u{feff}# Corin\r\nStatus: isolated\r\nLine3\r\nLine4\r\n"
    );

    // Check .gitignore honored and secret env var NOT leaked!
    let snap1 = engine.get_session("rem-1").await.unwrap();
    for msg in &snap1.messages {
        if let Message::ToolResult(tr) = msg {
            let txt = tr
                .content
                .iter()
                .filter_map(|c| match c {
                    UserContent::Text { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<String>();
            if tr.tool_call_id == "c_search" {
                assert!(txt.contains("README.md"), "{txt}");
                assert!(!txt.contains("ignored.secret"), "{txt}");
            }
            if tr.tool_call_id == "c_sh" {
                assert!(
                    !txt.contains("sk-remote-secret-777"),
                    "host secret leaked to remote worker: {txt}"
                );
            }
        }
    }

    // Run 2: cancel remote shell via engine.cancel() -> settles immediately & marks TOOL_OUTCOME_UNKNOWN.
    let mut st = engine
        .run_stream(RunRequest::user_text("rem-cancel", "sleep"), None)
        .await
        .unwrap();
    while let Some(env) = st.next().await {
        if matches!(env.event, AgentEvent::ToolCallStarted { ref name, .. } if name == "shell") {
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(engine.cancel("rem-cancel").unwrap().cancelled);
            break;
        }
    }
    let t0 = Instant::now();
    let r2 = tokio::time::timeout(Duration::from_secs(4), st.result())
        .await
        .expect("remote cancel must settle immediately without waiting for worker ack")
        .unwrap();
    assert_eq!(r2.status, RunStatus::Cancelled);
    assert!(t0.elapsed() < Duration::from_secs(3));
    let snap2 = engine.get_session("rem-cancel").await.unwrap();
    assert!(snap2.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => tr.content.iter().any(|c| match c {
            UserContent::Text { text } => text.starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX),
            _ => false,
        }),
        _ => false,
    }));

    // Volatile hot-update pushes live Configure frame WITHOUT restarting worker PID.
    remote_plugin
        .apply_volatile(
            &remote_fiber.ctx(),
            &[("max_read_lines".to_string(), json!(2))],
        )
        .expect("live volatile configure succeeds");
    assert_eq!(remote_svc.worker_pid(), Some(initial_pid));

    let r3 = engine
        .run(RunRequest::user_text("rem-3", "read capped"), None)
        .await
        .unwrap();
    assert_eq!(r3.status, RunStatus::Completed);
    let snap3 = engine.get_session("rem-3").await.unwrap();
    assert!(snap3.messages.iter().any(|m| match m {
        Message::ToolResult(tr) if tr.tool_call_id == "c_read_after" =>
            tr.content.iter().any(|c| {
                match c {
                    UserContent::Text { text } => text.contains("lines 1-2 of 4"),
                    _ => false,
                }
            }),
        _ => false,
    }));
    assert_eq!(remote_svc.worker_pid(), Some(initial_pid));

    app.close().await;
}

#[tokio::test]
async fn r2_p1_worker_killed_mid_call_yields_tool_outcome_unknown_and_lazy_restarts() {
    let ws = TempWorkspace::new("p1_crash");
    let replay = Arc::new(TapeReplayTransport::new(vec![
        // Run 1: worker killed mid-shell -> engine records [TOOL_OUTCOME_UNKNOWN] and model replies.
        openai_tool_calls_tape(&[(
            "c_crash",
            "shell",
            json!({ "command": slow_sleep_cmd() }).to_string(),
        )]),
        openai_text_tape("saw unknown outcome after worker crash"),
        // Run 2: lazy restart spawns fresh worker PID and succeeds.
        openai_tool_calls_tape(&[(
            "c_after",
            "shell",
            json!({ "command": "echo recovered_worker" }).to_string(),
        )]),
        openai_text_tape("worker recovered"),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg(),
    )
    .await
    .unwrap();
    let crash_plugin = Arc::new(RemoteToolsPlugin::new());
    app.plugin(
        Arc::clone(&crash_plugin) as Arc<dyn Plugin>,
        json!({
            "workspace_root": ws.path_str(),
            "worker_path": WORKER_BIN,
            "enable_shell": true,
            "eager_start": true,
            "backoff_base_ms": 10,
            "backoff_max_ms": 50
        }),
    )
    .await
    .unwrap();
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({ "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();

    let remote_svc = crash_plugin.service().unwrap();
    let pid_before = remote_svc.worker_pid().expect("initial worker pid");
    let cfg = remote_svc.config();
    let receipt = remote_svc
        .configure_access(cfg.enable_write, cfg.enable_shell, cfg.host_full_access)
        .await
        .unwrap();
    remote_svc.confirm_receipt(receipt).unwrap();
    let engine = engine_plugin.service().unwrap();

    let mut st = engine
        .run_stream(RunRequest::user_text("crash-1", "run slow"), None)
        .await
        .unwrap();
    while let Some(env) = st.next().await {
        if matches!(env.event, AgentEvent::ToolCallStarted { ref tool_call_id, .. } if tool_call_id == "c_crash")
        {
            tokio::time::sleep(Duration::from_millis(80)).await;
            kill_pid_externally(pid_before);
            break;
        }
    }
    let r1 = tokio::time::timeout(Duration::from_secs(5), st.result())
        .await
        .expect("crash recovery turn settles promptly")
        .unwrap();
    assert_eq!(r1.status, RunStatus::Completed);

    let snap1 = engine.get_session("crash-1").await.unwrap();
    let crash_tr = snap1
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "c_crash" => Some(tr),
            _ => None,
        })
        .expect("c_crash tool result present");
    assert!(crash_tr.is_error);
    let tr_text: String = crash_tr
        .content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        tr_text.starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX),
        "mid-call worker death MUST map to TOOL_OUTCOME_UNKNOWN, got: {tr_text}"
    );

    // Next run lazily spawns a fresh worker process and completes normally.
    assert!(
        WorkspaceLease::exclusive(ws.path()).is_err(),
        "worker death released host admission"
    );
    let r2 = engine
        .run(RunRequest::user_text("crash-2", "echo again"), None)
        .await
        .unwrap();
    assert_eq!(r2.status, RunStatus::Completed);
    let pid_after = remote_svc.worker_pid().expect("restarted worker pid");
    assert_ne!(pid_after, pid_before);
    assert!(remote_svc.confirm_receipt(receipt).is_err());
    assert!(WorkspaceLease::exclusive(ws.path()).is_err());

    app.close().await;
    WorkspaceLease::exclusive(ws.path()).expect("host lease leaked after restart and close");
}

#[tokio::test]
async fn r3_p1_host_close_reaps_worker_and_detached_grandchildren() {
    let ws = TempWorkspace::new("p1_job_reap");
    let marker = ws.path().join("grandchild_survived.txt");

    let app = App::new();
    app.plugin(
        Arc::new(RemoteToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "worker_path": WORKER_BIN,
            "eager_start": true,
            "shutdown_grace_ms": 150
        }),
    )
    .await
    .unwrap();

    let detached_cmd = if cfg!(windows) {
        r#"start /b cmd /c "ping -n 2 127.0.0.1 >nul && echo ALIVE > grandchild_survived.txt" && ping -n 30 127.0.0.1 >nul"#
    } else {
        r#"(sleep 1 && echo ALIVE > grandchild_survived.txt) & sleep 30"#
    };
    let req = ToolExecutionRequest {
        scope: None,
        tool_call_id: "c_detach".to_string(),
        name: "shell".to_string(),
        arguments: json!({ "command": detached_cmd }),
        timeout_ms: None,
        session_id: None,
        run_id: None,
    };

    let call_root = app.root.clone();
    let call_task = tokio::spawn(async move {
        call_root
            .call_iface_with(
                TOOLS_SERVICE_KEY,
                1,
                "execute",
                serde_json::to_value(&req).unwrap(),
                CallOptions::new(),
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Closing the host App terminates the worker Job Object (KILL_ON_JOB_CLOSE) and all descendants.
    app.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(3), call_task).await;

    tokio::time::sleep(Duration::from_millis(1400)).await;
    assert!(
        !marker.exists(),
        "detached grandchild survived App::close() and wrote {}",
        marker.display()
    );
}

#[path = "support/staged_worker.rs"]
mod staged_worker;

/// Build a deterministic scripted fake worker where each element of `stages` is emitted on stdout
/// after waiting for one host stdin line (except stage 0, which is emitted immediately on startup).
fn fake_staged_worker(
    ws: &TempWorkspace,
    prefix: &str,
    stages: &[Vec<String>],
    sleep_secs: u32,
) -> (String, Vec<String>) {
    for (idx, lines) in stages.iter().enumerate() {
        let name = format!("{prefix}_{idx}.jsonl");
        let mut body = lines.join("\n");
        body.push('\n');
        std::fs::write(ws.path().join(&name), body).unwrap();
    }
    staged_worker::command(prefix, stages.len(), false, sleep_secs)
}

#[tokio::test]
async fn r4_p1_fake_worker_fault_matrix_protocol_oversized_heartbeat_circuit_and_sha256() {
    let ws = TempWorkspace::new("p1_faults");

    // Subcase A: Protocol mismatch in Hello is rejected fail-closed with `tools.protocol`.
    {
        let (bin, args) = fake_staged_worker(
            &ws,
            "fake_proto",
            &[vec![json!({
                "type": "hello",
                "proto": "tools-wire/999",
                "worker_version": "0.0.0",
                "pid": 1
            })
            .to_string()]],
            0,
        );
        let app = App::new();
        let mount_res = app
            .plugin(
                Arc::new(RemoteToolsPlugin::new()),
                json!({
                    "workspace_root": ws.path_str(),
                    "worker_path": bin,
                    "worker_args": args,
                    "eager_start": true
                }),
            )
            .await;
        let err = mount_res.err().expect("protocol mismatch must fail mount");
        assert!(
            err.to_string().contains("protocol mismatch"),
            "unexpected error: {err}"
        );
        app.close().await;
    }

    // Subcase B: Oversized frame (> max_frame_bytes) fails closed with `tools.protocol`.
    {
        let huge = "X".repeat(2048);
        let (bin, args) = fake_staged_worker(
            &ws,
            "fake_oversized",
            &[
                vec![json!({
                    "type": "hello",
                    "proto": "tools-wire/1",
                    "capabilities":["release_session","elfin.execution_scope.v1"],
                    "worker_version": "0.1.0",
                    "pid": 1
                })
                .to_string()],
                vec![json!({ "type": "res", "id": 1, "ok": null }).to_string()],
                vec![json!({ "type": "res", "id": 2, "ok": huge }).to_string()],
            ],
            5,
        );
        let app = App::new();
        app.plugin(
            Arc::new(RemoteToolsPlugin::new()),
            json!({
                "workspace_root": ws.path_str(),
                "worker_path": bin,
                "worker_args": args,
                "max_frame_bytes": 1024
            }),
        )
        .await
        .unwrap();
        let err = app
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .expect_err("oversized frame must fail");
        let payload = err.downcast_ref::<ErrorPayload>();
        assert!(
            payload.is_some_and(|p| p.code == ERROR_CODE_PROTOCOL)
                || err.to_string().contains("oversized"),
            "expected tools.protocol oversized error, got: {err}"
        );
        app.close().await;
    }

    // Subcase C: Hung worker ignoring Ping is detected by heartbeat and killed (`tools.disconnected`).
    {
        let (bin, args) = fake_staged_worker(
            &ws,
            "fake_hang",
            &[
                vec![json!({
                    "type": "hello",
                    "proto": "tools-wire/1",
                    "capabilities":["release_session","elfin.execution_scope.v1"],
                    "worker_version": "0.1.0",
                    "pid": 1
                })
                .to_string()],
                vec![json!({ "type": "res", "id": 1, "ok": null }).to_string()],
            ],
            30,
        );
        let app = App::new();
        app.plugin(
            Arc::new(RemoteToolsPlugin::new()),
            json!({
                "workspace_root": ws.path_str(),
                "worker_path": bin,
                "worker_args": args,
                "enable_shell": true,
                "eager_start": true,
                "heartbeat_interval_ms": 80,
                "heartbeat_timeout_ms": 150
            }),
        )
        .await
        .unwrap();
        let t0 = Instant::now();
        let err = tokio::time::timeout(
            Duration::from_secs(3),
            app.root.call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({})),
        )
        .await
        .expect("heartbeat must detect hung worker promptly")
        .expect_err("hung worker call must fail with disconnect");
        let payload = err
            .downcast_ref::<ErrorPayload>()
            .expect("structured ErrorPayload");
        assert_eq!(payload.code, ERROR_CODE_DISCONNECTED);
        assert!(t0.elapsed() < Duration::from_secs(2));
        app.close().await;
    }

    // Subcase D: Repeated crashes trip circuit breaker (`tools.unavailable`, `not_executed`).
    {
        let (bin, args) = fake_shell_worker("exit 1");
        let app = App::new();
        let cb_plugin = Arc::new(RemoteToolsPlugin::new());
        app.plugin(
            Arc::clone(&cb_plugin) as Arc<dyn Plugin>,
            json!({
                "workspace_root": ws.path_str(),
                "worker_path": bin,
                "worker_args": args,
                "max_restarts_in_window": 2,
                "backoff_base_ms": 5,
                "backoff_max_ms": 10,
                "circuit_cooldown_ms": 10000
            }),
        )
        .await
        .unwrap();
        let svc = cb_plugin.service().unwrap();
        assert!(app
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .is_err());
        assert!(app
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .is_err());
        assert!(
            svc.is_tripped(),
            "circuit breaker must trip after 2 failures"
        );

        let tripped_err = app
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .expect_err("tripped circuit must reject immediately");
        let payload = tripped_err
            .downcast_ref::<ErrorPayload>()
            .expect("structured ErrorPayload");
        assert_eq!(payload.code, ERROR_CODE_UNAVAILABLE);
        assert_eq!(payload.certainty, "not_executed");
        app.close().await;
    }

    // Subcase E: Worker binary SHA-256 admission pinning (valid passes, wrong rejects pre-spawn).
    {
        let real_hash = sha256_file_hex(Path::new(WORKER_BIN)).unwrap();
        let wrong_hash = "0".repeat(64);

        let app_bad = App::new();
        let bad_res = app_bad
            .plugin(
                Arc::new(RemoteToolsPlugin::new()),
                json!({
                    "workspace_root": ws.path_str(),
                    "worker_path": WORKER_BIN,
                    "worker_sha256": wrong_hash,
                    "eager_start": true
                }),
            )
            .await;
        assert!(bad_res
            .err()
            .expect("wrong sha256 must fail")
            .to_string()
            .contains("SHA-256 mismatch"));
        app_bad.close().await;

        let app_ok = App::new();
        app_ok
            .plugin(
                Arc::new(RemoteToolsPlugin::new()),
                json!({
                    "workspace_root": ws.path_str(),
                    "worker_path": WORKER_BIN,
                    "worker_sha256": real_hash,
                    "enable_shell": true,
                    "eager_start": true
                }),
            )
            .await
            .expect("matching sha256 must mount and start worker");
        let raw = app_ok
            .root
            .call_iface(
                TOOLS_SERVICE_KEY,
                1,
                "execute",
                serde_json::to_value(ToolExecutionRequest {
                    scope: None,
                    tool_call_id: "c_sha".to_string(),
                    name: "shell".to_string(),
                    arguments: json!({ "command": "echo sha_ok" }),
                    timeout_ms: None,
                    session_id: None,
                    run_id: None,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        let out: ToolExecutionOutput = serde_json::from_value(raw).unwrap();
        assert!(!out.is_error && text_of(&out).contains("sha_ok"));
        app_ok.close().await;
    }
}

#[tokio::test]
async fn r5_p0_wedged_worker_with_large_payload_never_deadlocks_heartbeat_or_cancel() {
    let ws = TempWorkspace::new("p0_pipe_deadlock");
    let huge_text = "A".repeat(256 * 1024);

    // Fake worker completes Hello + Configure, then sleeps 30s WITHOUT reading stdin.
    // Sending a 256 KiB payload fills the OS stdin pipe buffer; neither caller cancel nor
    // heartbeat timeout + process kill may deadlock on the stuck pipe.
    let (bin, args) = fake_staged_worker(
        &ws,
        "fake_wedged",
        &[
            vec![json!({
                "type": "hello",
                "proto": "tools-wire/1",
                    "capabilities":["release_session","elfin.execution_scope.v1"],
                "worker_version": "0.1.0",
                "pid": 1
            })
            .to_string()],
            vec![json!({ "type": "res", "id": 1, "ok": null }).to_string()],
        ],
        30,
    );

    // Part 1: Caller cancellation settles immediately even while 256 KiB frame is stuck in pipe.
    {
        let app = App::new();
        app.plugin(
            Arc::new(RemoteToolsPlugin::new()),
            json!({
                "workspace_root": ws.path_str(),
                "worker_path": bin,
                "worker_args": args,
                "enable_shell": true,
                "eager_start": true,
                "heartbeat_interval_ms": 5000,
                "heartbeat_timeout_ms": 5000
            }),
        )
        .await
        .unwrap();

        let req = ToolExecutionRequest {
            scope: None,
            tool_call_id: "c_big_cancel".to_string(),
            name: "edit_file".to_string(),
            arguments: json!({
                "path": "big.txt",
                "new_text": huge_text,
                "create_if_missing": true
            }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        };
        let cancel = CancelToken::new();
        let cancel_trigger = cancel.clone();
        let root = app.root.clone();
        let call_fut = root.call_iface_with(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            serde_json::to_value(&req).unwrap(),
            CallOptions::new().with_cancel(cancel),
        );
        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            cancel_trigger.cancel();
        });
        let t0 = Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(2), call_fut)
            .await
            .expect("cancel must settle immediately even when stdin pipe buffer is full")
            .expect_err("cancelled call must return error");
        let _ = cancel_task.await;
        assert!(t0.elapsed() < Duration::from_secs(1));
        let payload = err
            .downcast_ref::<ErrorPayload>()
            .expect("structured ErrorPayload");
        assert_eq!(payload.category, "cancel");
        assert_eq!(payload.certainty, "unknown");
        app.close().await;
    }

    // Part 2: Without caller cancel, heartbeat watchdog MUST fire and kill the wedged worker.
    {
        let app = App::new();
        app.plugin(
            Arc::new(RemoteToolsPlugin::new()),
            json!({
                "workspace_root": ws.path_str(),
                "worker_path": bin,
                "worker_args": args,
                "enable_shell": true,
                "eager_start": true,
                "heartbeat_interval_ms": 80,
                "heartbeat_timeout_ms": 150
            }),
        )
        .await
        .unwrap();

        let req = ToolExecutionRequest {
            scope: None,
            tool_call_id: "c_big_hb".to_string(),
            name: "edit_file".to_string(),
            arguments: json!({
                "path": "big.txt",
                "new_text": huge_text,
                "create_if_missing": true
            }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        };
        let t0 = Instant::now();
        let err = tokio::time::timeout(
            Duration::from_secs(3),
            app.root.call_iface(
                TOOLS_SERVICE_KEY,
                1,
                "execute",
                serde_json::to_value(&req).unwrap(),
            ),
        )
        .await
        .expect("heartbeat must detect wedged worker even while 256 KiB write is blocked in pipe")
        .expect_err("wedged worker call must fail with disconnect");
        let payload = err
            .downcast_ref::<ErrorPayload>()
            .expect("structured ErrorPayload");
        assert_eq!(payload.code, ERROR_CODE_DISCONNECTED);
        assert_eq!(payload.certainty, "unknown");
        assert!(t0.elapsed() < Duration::from_secs(2));
        app.close().await;
    }
}

#[tokio::test]
async fn r6_multiplexing_cancel_isolation_reconfigure_race_certainty_and_config_bounds() {
    let ws = TempWorkspace::new("p1_hardening");
    std::fs::write(ws.path().join("notes.txt"), "L1\nL2\nL3\nL4\n").unwrap();

    // Subcase A: Config validation rejects overflow/unbounded values & binary path is absolutized.
    {
        let mut bad = RemoteToolsConfig {
            shutdown_grace_ms: u64::MAX,
            ..RemoteToolsConfig::default()
        };
        assert!(validate_remote_config(&bad).is_err());

        bad = RemoteToolsConfig {
            backoff_base_ms: 500,
            backoff_max_ms: 100,
            ..RemoteToolsConfig::default()
        };
        assert!(validate_remote_config(&bad).is_err());

        bad = RemoteToolsConfig {
            max_frame_bytes: MAX_ALLOWED_FRAME_BYTES + 1,
            ..RemoteToolsConfig::default()
        };
        assert!(validate_remote_config(&bad).is_err());

        let abs = resolve_worker_binary(Some(WORKER_BIN)).unwrap();
        assert!(abs.is_absolute(), "resolved worker path must be absolute");
    }

    // Subcase B: Concurrent multiplexing + isolated cancel + startup-vs-reconfigure convergence +
    // fast idle Notify shutdown.
    {
        let remote_plugin = Arc::new(RemoteToolsPlugin::new());
        let app = App::new();
        let fiber = app
            .plugin(
                Arc::clone(&remote_plugin) as Arc<dyn Plugin>,
                json!({
                    "workspace_root": ws.path_str(),
                    "worker_path": WORKER_BIN,
                    "enable_shell": true,
                    "eager_start": false
                }),
            )
            .await
            .unwrap();
        let svc = remote_plugin.service().unwrap();

        // Race lazy first call with concurrent `apply_volatile(max_read_lines = 2)`:
        // regardless of interleaving, subsequent read MUST see `lines 1-2 of 4`.
        let list_fut = app.root.call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}));
        let fiber_ctx = fiber.ctx();
        let plugin_ref = Arc::clone(&remote_plugin);
        let reconf_fut = async move {
            tokio::task::yield_now().await;
            plugin_ref
                .apply_volatile(&fiber_ctx, &[("max_read_lines".to_string(), json!(2))])
                .expect("volatile reconfigure succeeds");
        };
        let (list_res, ()) = tokio::join!(list_fut, reconf_fut);
        assert!(list_res.is_ok());

        let pid_initial = svc.worker_pid().expect("worker pid ready");

        // Concurrent slow shell (A) + fast read_file (B): B finishes while A is running, and
        // cancelling A does NOT kill the worker PID.
        let slow_cancel = CancelToken::new();
        let slow_req = ToolExecutionRequest {
            scope: None,
            tool_call_id: "c_slow".to_string(),
            name: "shell".to_string(),
            arguments: json!({ "command": slow_sleep_cmd() }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        };
        let fast_req = ToolExecutionRequest {
            scope: None,
            tool_call_id: "c_fast".to_string(),
            name: "read_file".to_string(),
            arguments: json!({ "path": "notes.txt", "limit": 10 }),
            timeout_ms: None,
            session_id: None,
            run_id: None,
        };
        let slow_root = app.root.clone();
        let slow_tok = slow_cancel.clone();
        let slow_task = tokio::spawn(async move {
            slow_root
                .call_iface_with(
                    TOOLS_SERVICE_KEY,
                    1,
                    "execute",
                    serde_json::to_value(&slow_req).unwrap(),
                    CallOptions::new().with_cancel(slow_tok),
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        let fast_raw = tokio::time::timeout(
            Duration::from_secs(2),
            app.root.call_iface(
                TOOLS_SERVICE_KEY,
                1,
                "execute",
                serde_json::to_value(&fast_req).unwrap(),
            ),
        )
        .await
        .expect("concurrent read_file must not be blocked by slow shell")
        .unwrap();
        let fast_out: ToolExecutionOutput = serde_json::from_value(fast_raw).unwrap();
        assert!(!fast_out.is_error);
        assert!(
            text_of(&fast_out).contains("lines 1-2 of 4"),
            "startup-vs-reconfigure update must converge on worker, got: {}",
            text_of(&fast_out)
        );

        // Cancel slow shell; worker PID must survive intact.
        slow_cancel.cancel();
        let slow_err = tokio::time::timeout(Duration::from_secs(2), slow_task)
            .await
            .expect("slow cancel settles promptly")
            .unwrap()
            .expect_err("cancelled call returns error");
        assert_eq!(
            slow_err
                .downcast_ref::<ErrorPayload>()
                .expect("payload")
                .category,
            "cancel"
        );
        assert_eq!(svc.worker_pid(), Some(pid_initial));

        // Fast idle Notify shutdown should finish well under the old unconditional 280ms sleep.
        let t_close = Instant::now();
        app.close().await;
        assert!(
            t_close.elapsed() < Duration::from_millis(220),
            "idle shutdown took {:?}, expected fast Notify drain",
            t_close.elapsed()
        );
    }

    // Subcase C: Pre-execution handshake protocol mismatch yields `certainty = "not_executed"`,
    // which Engine maps to `[TOOL_NOT_STARTED]` rather than `[TOOL_OUTCOME_UNKNOWN]`.
    {
        let (bin, args) = fake_staged_worker(
            &ws,
            "fake_proto_lazy",
            &[vec![json!({
                "type": "hello",
                "proto": "tools-wire/999",
                "worker_version": "0.0.0",
                "pid": 1
            })
            .to_string()]],
            0,
        );
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[
                (
                    "c_pre_1",
                    "shell",
                    json!({ "command": "echo first" }).to_string(),
                ),
                (
                    "c_pre_2",
                    "shell",
                    json!({ "command": "echo second" }).to_string(),
                ),
            ]),
            openai_text_tape("handled not started"),
        ]));
        // Verify direct call certainty = not_executed first.
        let app = App::new();
        app.plugin(
            Arc::new(RemoteToolsPlugin::new()),
            json!({
                "workspace_root": ws.path_str(),
                "worker_path": bin,
                "worker_args": args,
                "enable_shell": true,
                "eager_start": false
            }),
        )
        .await
        .unwrap();
        let err = app
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .expect_err("protocol mismatch must fail");
        let payload = err.downcast_ref::<ErrorPayload>().expect("payload");
        assert_eq!(payload.code, ERROR_CODE_PROTOCOL);
        assert_eq!(
            payload.certainty, "not_executed",
            "pre-dispatch handshake mismatch must report not_executed"
        );
        app.close().await;

        // Also verify Engine maps a tripped circuit breaker (`tools.unavailable`, `not_executed`)
        // during `execute` to `[TOOL_NOT_STARTED]` (not `[TOOL_OUTCOME_UNKNOWN]`).
        let shell_spec = json!([{
            "definition": {
                "name": "shell",
                "description": "run shell",
                "parameters": { "type": "object", "properties": { "command": { "type": "string" } } }
            },
            "read_only": false,
            "parallel_safe": false
        }]);
        let (list_then_die_bin, list_then_die_args) = fake_staged_worker(
            &ws,
            "fake_list_then_die",
            &[
                vec![json!({
                    "type": "hello",
                    "proto": "tools-wire/1",
                    "capabilities":["release_session","elfin.execution_scope.v1"],
                    "worker_version": "0.1.0",
                    "pid": 1
                })
                .to_string()],
                vec![json!({ "type": "res", "id": 1, "ok": null }).to_string()],
                vec![json!({ "type": "res", "id": 2, "ok": shell_spec }).to_string()],
            ],
            0,
        );
        let app_not_started = App::new();
        app_not_started
            .plugin(
                Arc::new(ProviderPlugin::with_transport(replay)),
                provider_cfg(),
            )
            .await
            .unwrap();
        app_not_started
            .plugin(
                Arc::new(RemoteToolsPlugin::new()),
                json!({
                    "workspace_root": ws.path_str(),
                    "worker_path": list_then_die_bin,
                    "worker_args": list_then_die_args,
                    "max_restarts_in_window": 1,
                    "circuit_cooldown_ms": 10000
                }),
            )
            .await
            .unwrap();
        let engine_plugin = Arc::new(EnginePlugin::new());
        app_not_started
            .plugin(
                Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
                json!({ "approval_mode": "allow_all" }),
            )
            .await
            .unwrap();
        let eng = engine_plugin.service().unwrap();
        let run_res = eng
            .run(RunRequest::user_text("not-started-1", "run shell"), None)
            .await
            .unwrap();
        assert_eq!(run_res.status, RunStatus::Completed);
        let snap = eng.get_session("not-started-1").await.unwrap();
        let tr2 = snap
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) if tr.tool_call_id == "c_pre_2" => Some(tr),
                _ => None,
            })
            .expect("c_pre_2 tool result present");
        let tr2_text: String = tr2
            .content
            .iter()
            .filter_map(|c| match c {
                UserContent::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            tr2_text.starts_with(TOOL_NOT_STARTED_PREFIX),
            "tripped circuit (not_executed) must map to TOOL_NOT_STARTED, got: {tr2_text}"
        );
        app_not_started.close().await;

        // Verify circuit cooldown cleanly resets stale failure window so a single post-cooldown
        // failure does NOT immediately re-trip when max_restarts_in_window == 2.
        let (bad_bin, bad_args) = fake_shell_worker("exit 1");
        let app_cb = App::new();
        let cb_plugin = Arc::new(RemoteToolsPlugin::new());
        app_cb
            .plugin(
                Arc::clone(&cb_plugin) as Arc<dyn Plugin>,
                json!({
                    "workspace_root": ws.path_str(),
                    "worker_path": bad_bin,
                    "worker_args": bad_args,
                    "max_restarts_in_window": 2,
                    "backoff_base_ms": 5,
                    "backoff_max_ms": 10,
                    "restart_window_ms": 10000,
                    "circuit_cooldown_ms": 120
                }),
            )
            .await
            .unwrap();
        let svc = cb_plugin.service().unwrap();
        assert!(app_cb
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .is_err());
        assert!(app_cb
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .is_err());
        assert!(svc.is_tripped());
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert!(
            !svc.is_tripped(),
            "circuit breaker must exit tripped state after cooldown"
        );
        assert!(app_cb
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .is_err());
        assert!(
            !svc.is_tripped(),
            "single failure after cooldown must not be re-tripped by stale pre-cooldown window"
        );
        assert!(app_cb
            .root
            .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
            .await
            .is_err());
        assert!(svc.is_tripped());
        app_cb.close().await;
    }
}

#[tokio::test]
async fn remote_tools_records_per_call_variant_sha256_in_trace() {
    struct TestTraceSink(std::sync::Arc<std::sync::Mutex<Vec<TraceRecord>>>);
    impl TraceSink for TestTraceSink {
        fn record(&self, record: TraceRecord) {
            self.0.lock().unwrap().push(record);
        }
    }

    let ws = TempWorkspace::new("variant_sha_trace");
    let expected_sha = sha256_file_hex(Path::new(WORKER_BIN)).expect("hash worker binary");
    let traces = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = App::new();
    app.set_trace_sink(std::sync::Arc::new(TestTraceSink(std::sync::Arc::clone(
        &traces,
    ))));
    app.plugin(
        Arc::new(RemoteToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "worker_path": WORKER_BIN,
            "worker_sha256": expected_sha,
            "eager_start": true,
        }),
    )
    .await
    .expect("mount remote tools");

    let out = app
        .root
        .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
        .await
        .expect("tools@1::list");
    assert!(out.is_array(), "list should return tool specs");

    let records = traces.lock().unwrap().clone();
    let list_span = records
        .iter()
        .find(|r| r.name.as_ref() == "tools@1.list")
        .expect("trace span for tools@1.list");
    assert_eq!(
        list_span.variant_sha256.as_deref(),
        Some(expected_sha.as_str()),
        "TraceRecord must record per-call verified worker sha256"
    );
    app.close().await;
}
