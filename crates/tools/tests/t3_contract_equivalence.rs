use corin::core::{CallContext, CancelToken, StreamSink};
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_ir::{ToolExecutionRequest, ToolStreamFrame};
use elfin_tools::{ToolsPluginConfig, ToolsService, WorkspaceLease, WIRE_PROTOCOL_VERSION};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

static WS_SEQ: AtomicU64 = AtomicU64::new(1);
const WORKER_BIN: &str = env!("CARGO_BIN_EXE_elfin-tools-worker");
const FRAME_IO_TIMEOUT: Duration = Duration::from_secs(10);

struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new() -> Self {
        let id = WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "elfin_tools_contract_equivalence_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temporary workspace");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct WorkerProcess {
    child: Child,
    stdin: ChildStdin,
    stdout_rx: mpsc::Receiver<std::io::Result<String>>,
    hello: Value,
}

impl WorkerProcess {
    fn start(workspace: &Path) -> Self {
        let mut child = Command::new(WORKER_BIN)
            .current_dir(workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn tools worker");
        let stdin = child.stdin.take().expect("worker stdin");
        let stdout = BufReader::new(child.stdout.take().expect("worker stdout"));
        let (tx, stdout_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = stdout;
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err));
                        break;
                    }
                }
            }
        });
        let mut worker = Self {
            child,
            stdin,
            stdout_rx,
            hello: Value::Null,
        };
        let hello = worker.read_frame();
        assert_eq!(hello["type"], json!("hello"));
        assert_eq!(hello["proto"], json!(WIRE_PROTOCOL_VERSION));
        worker.hello = hello;
        worker.send(json!({
            "type": "configure",
            "id": 1,
            "config": {
                "workspace_root": workspace.to_string_lossy(),
                "enable_shell": true
            }
        }));
        let configured = worker.read_frame();
        assert_eq!(configured, json!({"type": "res", "id": 1, "ok": true}));
        worker
    }

    fn hello(&self) -> &Value {
        &self.hello
    }

    fn send(&mut self, frame: Value) {
        writeln!(self.stdin, "{frame}").expect("write worker frame");
        self.stdin.flush().expect("flush worker frame");
    }

    fn read_frame_deadline(&mut self, deadline: Instant, context: &str) -> Value {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_else(|| panic!("timed out waiting for worker frame ({context})"));
        let line = match self.stdout_rx.recv_timeout(remaining) {
            Ok(Ok(line)) => line,
            Ok(Err(err)) => panic!("worker stdout read error ({context}): {err}"),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("timed out after {FRAME_IO_TIMEOUT:?} waiting for worker frame ({context})")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("worker exited before sending a response ({context})")
            }
        };
        serde_json::from_str(&line).expect("decode worker frame")
    }

    fn read_frame(&mut self) -> Value {
        let deadline = Instant::now() + FRAME_IO_TIMEOUT;
        self.read_frame_deadline(deadline, "single frame")
    }

    fn response(&mut self, id: u64) -> Value {
        let deadline = Instant::now() + FRAME_IO_TIMEOUT;
        loop {
            let frame = self.read_frame_deadline(deadline, &format!("res id={id}"));
            if frame["type"] == json!("res") && frame["id"] == json!(id) {
                return frame;
            }
        }
    }

    fn collect_stream(&mut self, id: u64) -> (Vec<Value>, Option<Value>) {
        let deadline = Instant::now() + FRAME_IO_TIMEOUT;
        let mut chunks = Vec::new();
        loop {
            let frame = self.read_frame_deadline(deadline, &format!("stream id={id}"));
            if frame["id"] != json!(id) {
                continue;
            }
            match frame["type"].as_str() {
                Some("stream_chunk") => chunks.push(frame["chunk"].clone()),
                Some("stream_end") => {
                    let err = if frame["err"].is_null() {
                        None
                    } else {
                        Some(frame["err"].clone())
                    };
                    return (chunks, err);
                }
                _ => {}
            }
        }
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn standalone_worker_owns_its_ordinary_workspace_lease() {
    let ws = TempWorkspace::new();
    let worker = WorkerProcess::start(ws.path());
    assert!(WorkspaceLease::exclusive(ws.path()).is_err());
    drop(worker);
    WorkspaceLease::exclusive(ws.path()).expect("worker exit should release admission");
}

fn slow_command_with_marker(marker_name: &str, partial_prefix: Option<&str>) -> String {
    if cfg!(windows) {
        match partial_prefix {
            Some(prefix) => {
                format!("echo {prefix} & echo started>{marker_name} & ping -n 30 127.0.0.1 >nul")
            }
            None => format!("echo started>{marker_name} & ping -n 30 127.0.0.1 >nul"),
        }
    } else {
        match partial_prefix {
            Some(prefix) => {
                format!(
                    "printf '%s\\n' '{prefix}'; printf 'started\\n' > '{marker_name}'; sleep 30"
                )
            }
            None => format!("printf 'started\\n' > '{marker_name}'; sleep 30"),
        }
    }
}

async fn wait_for_marker(marker_path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !marker_path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for shell started marker at {}",
            marker_path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn shell_request(command: String) -> ToolExecutionRequest {
    ToolExecutionRequest {
        scope: None,
        tool_call_id: "cancel-contract".into(),
        name: "shell".into(),
        arguments: json!({"command": command}),
        timeout_ms: None,
        session_id: None,
        run_id: None,
    }
}

fn error_tuple(
    payload: &elfin_tools::remote::wire::WireErrorPayload,
) -> (&str, &str, &str, &str, &str) {
    (
        &payload.code,
        &payload.category,
        &payload.certainty,
        &payload.retry,
        &payload.message,
    )
}

#[tokio::test]
async fn t3_execute_cancel_uses_the_same_contract_error_as_t1() {
    let marker_name = "started.marker";
    let t1_ws = TempWorkspace::new();
    let t1_marker = t1_ws.path().join(marker_name);
    let t1: Arc<dyn ToolsContract> = Arc::new(
        ToolsService::new(ToolsPluginConfig {
            workspace_root: Some(t1_ws.path().to_string_lossy().into_owned()),
            enable_shell: true,
            ..ToolsPluginConfig::default()
        })
        .expect("create T1 tools service"),
    );
    let t1 = ToolsContractService::adapter(t1);
    let cancel = CancelToken::new();
    let call_ctx = CallContext::detached(None).with_cancel(cancel.clone());
    let trigger = cancel.clone();
    let cancel_task = tokio::spawn(async move {
        wait_for_marker(&t1_marker, Duration::from_secs(5)).await;
        trigger.cancel();
    });
    let t1_err = t1
        .call(
            call_ctx,
            "execute".into(),
            serde_json::to_value(shell_request(slow_command_with_marker(marker_name, None)))
                .expect("serialize T1 request"),
        )
        .await
        .expect_err("T1 shell execution should be cancelled");
    let t1_payload = corin::core::to_error_payload(t1_err.as_ref());
    cancel_task.await.expect("T1 cancellation trigger");

    let t3_ws = TempWorkspace::new();
    let t3_marker = t3_ws.path().join(marker_name);
    let mut worker = WorkerProcess::start(t3_ws.path());
    worker.send(json!({
        "type": "req",
        "id": 2,
        "method": "execute",
        "args": shell_request(slow_command_with_marker(marker_name, None)),
        "call_id": 41,
        "parent_call_id": 40
    }));
    wait_for_marker(&t3_marker, Duration::from_secs(5)).await;
    worker.send(json!({"type": "cancel", "id": 2, "reason": "host_cancel"}));
    let response = worker.response(2);
    let t3_err: elfin_tools::remote::wire::WireErrorPayload =
        serde_json::from_value(response["err"].clone()).expect("structured worker error");

    assert_eq!(t3_err.code, "host_cancel");
    assert_eq!(t3_err.category, "cancel");
    assert_eq!(t3_err.certainty, "unknown");
    assert_eq!(
        error_tuple(&t3_err),
        error_tuple(&elfin_tools::remote::wire::WireErrorPayload::from(
            &t1_payload,
        ))
    );
}

#[tokio::test]
async fn t3_execute_stream_cancel_preserves_partial_output_and_domain_error_as_t1() {
    let marker_name = "stream_started.marker";
    let partial_prefix = "partial-before-cancel";

    // --- T1 streaming cancel ---
    let t1_ws = TempWorkspace::new();
    let t1_marker = t1_ws.path().join(marker_name);
    let t1_svc: Arc<dyn ToolsContract> = Arc::new(
        ToolsService::new(ToolsPluginConfig {
            workspace_root: Some(t1_ws.path().to_string_lossy().into_owned()),
            enable_shell: true,
            ..ToolsPluginConfig::default()
        })
        .expect("create T1 tools service"),
    );
    let t1 = ToolsContractService::adapter(t1_svc);
    let t1_cancel = CancelToken::new();
    let t1_ctx = CallContext::detached(None).with_cancel(t1_cancel.clone());
    let (sink, mut stream) = StreamSink::new(32);
    let t1_req = serde_json::to_value(shell_request(slow_command_with_marker(
        marker_name,
        Some(partial_prefix),
    )))
    .expect("serialize T1 stream request");
    let prod = tokio::spawn(async move {
        if let Err(err) = t1
            .call_stream(t1_ctx, "execute_stream".into(), t1_req, sink.clone())
            .await
        {
            sink.fail_after_drain_boxed(err);
        }
    });

    let mut t1_saw_delta = false;
    let t1_err = loop {
        match stream.next().await {
            Ok(Some(chunk)) => {
                let frame: ToolStreamFrame =
                    serde_json::from_value(chunk).expect("decode T1 ToolStreamFrame");
                if let ToolStreamFrame::Delta { delta, .. } = frame {
                    if delta.contains(partial_prefix) {
                        t1_saw_delta = true;
                        wait_for_marker(&t1_marker, Duration::from_secs(5)).await;
                        t1_cancel.cancel();
                    }
                }
            }
            Err(err) => break err,
            Ok(None) => panic!("T1 execute_stream unexpectedly completed without cancel error"),
        }
    };
    prod.await.expect("T1 stream producer join");
    assert!(
        t1_saw_delta,
        "T1 must emit partial stdout Delta before cancel"
    );
    let t1_payload = corin::core::to_error_payload(t1_err.as_ref());

    // --- T3 streaming cancel ---
    let t3_ws = TempWorkspace::new();
    let t3_marker = t3_ws.path().join(marker_name);
    let mut worker = WorkerProcess::start(t3_ws.path());
    worker.send(json!({
        "type": "req_stream",
        "id": 7,
        "method": "execute_stream",
        "args": shell_request(slow_command_with_marker(marker_name, Some(partial_prefix))),
        "initial_credits": 16,
        "call_id": 51,
        "parent_call_id": 50
    }));

    let stream_deadline = Instant::now() + FRAME_IO_TIMEOUT;
    let mut t3_saw_delta = false;
    let t3_err_val = loop {
        let frame = worker.read_frame_deadline(stream_deadline, "execute_stream cancel id=7");
        if frame["id"] != json!(7) {
            continue;
        }
        match frame["type"].as_str() {
            Some("stream_chunk") => {
                let decoded: ToolStreamFrame =
                    serde_json::from_value(frame["chunk"].clone()).expect("decode T3 frame");
                if let ToolStreamFrame::Delta { delta, .. } = decoded {
                    if delta.contains(partial_prefix) && !t3_saw_delta {
                        t3_saw_delta = true;
                        wait_for_marker(&t3_marker, Duration::from_secs(5)).await;
                        worker.send(json!({"type": "cancel", "id": 7, "reason": "host_cancel"}));
                    }
                }
            }
            Some("stream_end") => {
                break frame["err"].clone();
            }
            _ => {}
        }
    };
    assert!(
        t3_saw_delta,
        "T3 must deliver partial stdout Delta before cancel"
    );
    let t3_err: elfin_tools::remote::wire::WireErrorPayload =
        serde_json::from_value(t3_err_val).expect("structured T3 stream cancel error");

    assert_eq!(t3_err.code, "host_cancel");
    assert_eq!(t3_err.category, "cancel");
    assert_eq!(t3_err.certainty, "unknown");
    assert!(
        t3_err.message.contains("[shell cancelled]"),
        "T3 streaming cancel must preserve domain cancel header, got: {}",
        t3_err.message
    );
    assert!(
        t3_err.message.contains(partial_prefix),
        "T3 streaming cancel must preserve partial stdout summary, got: {}",
        t3_err.message
    );
    assert_eq!(
        error_tuple(&t3_err),
        error_tuple(&elfin_tools::remote::wire::WireErrorPayload::from(
            &t1_payload,
        ))
    );
}

#[tokio::test]
async fn t3_req_stream_execute_alias_preserves_tool_stream_frame_format() {
    let ws = TempWorkspace::new();
    let mut worker = WorkerProcess::start(ws.path());
    let cmd = if cfg!(windows) {
        "echo alias-ok".to_string()
    } else {
        "printf 'alias-ok\\n'".to_string()
    };
    worker.send(json!({
        "type": "req_stream",
        "id": 9,
        "method": "execute",
        "args": shell_request(cmd),
        "initial_credits": 16
    }));
    let (chunks, err) = worker.collect_stream(9);
    assert!(
        err.is_none(),
        "req_stream(execute) must succeed, got {err:?}"
    );
    assert!(!chunks.is_empty(), "req_stream(execute) must emit frames");

    let mut saw_final = false;
    for chunk in chunks {
        let frame: ToolStreamFrame = serde_json::from_value(chunk.clone()).unwrap_or_else(|e| {
            panic!("req_stream(execute) chunk must be ToolStreamFrame, got {chunk}: {e}")
        });
        if let ToolStreamFrame::Final { output } = frame {
            saw_final = true;
            assert!(!output.is_error);
            let combined = serde_json::to_string(&output.content).expect("serialize output");
            assert!(
                combined.contains("alias-ok"),
                "Final ToolStreamFrame must contain command output, got: {combined}"
            );
        }
    }
    assert!(
        saw_final,
        "req_stream(execute) must emit ToolStreamFrame::Final"
    );

    // Huge `deadline_ms = u64::MAX` must not overflow Instant arithmetic or panic/abort worker.
    worker.send(json!({
        "type": "req_stream",
        "id": 99,
        "method": "execute_stream",
        "args": shell_request(if cfg!(windows) {
            "echo max-deadline-ok".to_string()
        } else {
            "printf 'max-deadline-ok\\n'".to_string()
        }),
        "initial_credits": 16,
        "deadline_ms": u64::MAX
    }));
    let (max_chunks, max_err) = worker.collect_stream(99);
    assert!(
        max_err.is_none(),
        "req_stream with deadline_ms=u64::MAX must succeed without overflow, got {max_err:?}"
    );
    assert!(
        max_chunks.iter().any(|c| matches!(
            serde_json::from_value::<ToolStreamFrame>(c.clone()),
            Ok(ToolStreamFrame::Final { output })
                if !output.is_error
                    && serde_json::to_string(&output.content)
                        .unwrap_or_default()
                        .contains("max-deadline-ok")
        )),
        "req_stream(deadline_ms=u64::MAX) must deliver Final frame, got: {max_chunks:?}"
    );
}

#[tokio::test]
async fn t3_hello_advertises_max_frame_bytes_and_malformed_requests_preserve_error_tuple() {
    let ws = TempWorkspace::new();
    let mut worker = WorkerProcess::start(ws.path());

    let caps: Vec<String> = serde_json::from_value(worker.hello()["capabilities"].clone())
        .expect("hello capabilities array");
    for required in [
        "list",
        "execute",
        "execute_stream",
        "stream",
        "release_session",
        elfin_tools::remote::SCOPE_CAPABILITY,
    ] {
        assert!(
            caps.iter().any(|c| c == required),
            "hello capabilities must include `{required}`, got {caps:?}"
        );
    }
    let max_frame_cap = caps
        .iter()
        .find_map(|c| c.strip_prefix("max_frame_bytes="))
        .expect("hello capabilities must advertise max_frame_bytes=<N>");
    let parsed_bytes: usize = max_frame_cap
        .parse()
        .expect("max_frame_bytes capability must parse as usize");
    assert!(parsed_bytes > 0);

    // Malformed value `execute`
    worker.send(json!({
        "type": "req",
        "id": 10,
        "method": "execute",
        "args": {"not_a_valid_request": true}
    }));
    let malformed_res = worker.response(10);
    let malformed_err: elfin_tools::remote::wire::WireErrorPayload =
        serde_json::from_value(malformed_res["err"].clone()).expect("structured malformed error");
    assert_eq!(
        (
            malformed_err.code.as_str(),
            malformed_err.category.as_str(),
            malformed_err.certainty.as_str(),
            malformed_err.retry.as_str(),
        ),
        ("tools.bad_request", "business", "not_executed", "never")
    );

    // Unknown value method
    worker.send(json!({
        "type": "req",
        "id": 11,
        "method": "no_such_method",
        "args": {}
    }));
    let unknown_res = worker.response(11);
    let unknown_err: elfin_tools::remote::wire::WireErrorPayload =
        serde_json::from_value(unknown_res["err"].clone()).expect("structured unknown method err");
    assert_eq!(
        (
            unknown_err.code.as_str(),
            unknown_err.category.as_str(),
            unknown_err.certainty.as_str(),
            unknown_err.retry.as_str(),
        ),
        ("tools.bad_request", "business", "not_executed", "never")
    );

    // Malformed streaming `execute_stream`
    worker.send(json!({
        "type": "req_stream",
        "id": 12,
        "method": "execute_stream",
        "args": {"not_a_valid_request": true},
        "initial_credits": 8
    }));
    let (_chunks, stream_malformed_err) = worker.collect_stream(12);
    let stream_malformed_err: elfin_tools::remote::wire::WireErrorPayload =
        serde_json::from_value(stream_malformed_err.expect("malformed stream must fail"))
            .expect("structured stream malformed err");
    assert_eq!(
        (
            stream_malformed_err.code.as_str(),
            stream_malformed_err.category.as_str(),
            stream_malformed_err.certainty.as_str(),
            stream_malformed_err.retry.as_str(),
        ),
        ("tools.bad_request", "business", "not_executed", "never")
    );

    // Unknown streaming method
    worker.send(json!({
        "type": "req_stream",
        "id": 13,
        "method": "no_such_method",
        "args": {},
        "initial_credits": 8
    }));
    let (_chunks, stream_unknown_err) = worker.collect_stream(13);
    let stream_unknown_err: elfin_tools::remote::wire::WireErrorPayload =
        serde_json::from_value(stream_unknown_err.expect("unknown stream method must fail"))
            .expect("structured stream unknown method err");
    assert_eq!(
        (
            stream_unknown_err.code.as_str(),
            stream_unknown_err.category.as_str(),
            stream_unknown_err.certainty.as_str(),
            stream_unknown_err.retry.as_str(),
        ),
        ("tools.bad_request", "business", "not_executed", "never")
    );
}

#[tokio::test]
async fn t3_req_stream_short_deadline_emits_unique_host_timeout_stream_end() {
    let ws = TempWorkspace::new();
    let mut worker = WorkerProcess::start(ws.path());

    let start = Instant::now();
    worker.send(json!({
        "type": "req_stream",
        "id": 20,
        "method": "execute",
        "args": shell_request(slow_command_with_marker("deadline.marker", None)),
        "initial_credits": 8,
        "deadline_ms": 150
    }));

    let (_chunks, err) = worker.collect_stream(20);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "short deadline_ms=150 must terminate promptly instead of waiting 30s, elapsed={:?}",
        start.elapsed()
    );
    let err: elfin_tools::remote::wire::WireErrorPayload =
        serde_json::from_value(err.expect("short deadline must produce error stream_end"))
            .expect("structured timeout WireErrorPayload");
    assert_eq!(err.code, "host.timeout");
    assert_eq!(err.category, "timeout");

    // Verify no duplicate `stream_end` or trailing `stream_chunk` for id=20 arrives after
    // settlement by round-tripping a follow-up `ping` / `pong` fence on the live worker.
    worker.send(json!({ "type": "ping", "seq": 909 }));
    let fence_deadline = Instant::now() + FRAME_IO_TIMEOUT;
    loop {
        let frame = worker.read_frame_deadline(fence_deadline, "post-deadline ping fence");
        assert_ne!(
            frame["id"],
            json!(20),
            "no trailing frame may arrive for id=20 after stream_end: {frame}"
        );
        if frame["type"] == json!("pong") && frame["seq"] == json!(909) {
            break;
        }
    }
}

#[tokio::test]
async fn expired_middleware_budget_prevents_files_on_both_carriers() {
    use corin::core::{
        to_error_payload, App, BoxFuture, CallInterceptor, CallInvocation, CallOptions, Config,
        ErrorPayload, InterceptDecision,
    };
    use elfin_contracts::ToolsContractClient;
    use elfin_tools::{RemoteToolsPlugin, ToolsPlugin};

    struct SlowGate;
    impl CallInterceptor for SlowGate {
        fn name(&self) -> &str {
            "slow_gate"
        }
        fn before_call(
            &self,
            _: CallInvocation,
            _: Config,
            _: CancelToken,
        ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(150)).await;
                Ok(InterceptDecision::Allow)
            })
        }
    }
    for isolated in [false, true] {
        let ws = TempWorkspace::new();
        let app = App::new();
        if isolated {
            app.plugin(
                Arc::new(RemoteToolsPlugin::new()),
                json!({
                    "workspace_root":ws.path(),"worker_path":WORKER_BIN,"eager_start":true
                }),
            )
            .await
            .unwrap();
        } else {
            app.plugin(
                Arc::new(ToolsPlugin::new()),
                json!({"workspace_root":ws.path()}),
            )
            .await
            .unwrap();
        }
        app.add_call_interceptor(Arc::new(SlowGate));
        let write = |name: &str| ToolExecutionRequest {
            name: "write_file".into(),
            tool_call_id: name.into(),
            arguments: json!({"path":name,"content":"written"}),
            session_id: Some("session".into()),
            run_id: Some("run".into()),
            scope: Some(Default::default()),
            timeout_ms: None,
        };
        let client = ToolsContractClient::new(&app.root)
            .with_options(CallOptions::new().with_timeout(Duration::from_millis(30)));
        let direct = client.execute(write("value.txt")).await.unwrap_err();
        let streamed = client
            .execute_stream(write("stream.txt"))
            .unwrap()
            .next()
            .await
            .unwrap_err();
        for err in [direct, streamed] {
            let p = to_error_payload(err.as_ref());
            assert_eq!(
                (p.code.as_str(), p.certainty.as_str(), p.retry.as_str()),
                ("host.timeout", "not_executed", "safe")
            );
        }
        let control = ToolsContractClient::new(&app.root)
            .execute(write("control.txt"))
            .await
            .unwrap();
        assert!(!control.is_error, "{control:?}");
        app.close().await;
        assert_eq!(
            std::fs::read_to_string(ws.path().join("control.txt")).unwrap(),
            "written"
        );
        for target in ["value.txt", "stream.txt"] {
            assert!(
                !ws.path().join(target).exists(),
                "isolated={isolated}, {target}"
            );
        }
    }
}
