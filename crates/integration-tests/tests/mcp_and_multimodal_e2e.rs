use bytes::Bytes;
use corin::core::{App, CancelToken, ExternService};
use elfin_engine::{
    AgentEvent, EnginePlugin, Message, RunRequest, SessionApprovalPlugin, SessionApprovalService,
};
use elfin_provider::{HttpRequest, HttpResponse, HttpTransport, ProviderPlugin};
use elfin_tools::{
    CompositeToolsPlugin, McpServerConfig, McpToolsService, ToolsPluginConfig, ToolsService,
};
use futures_util::stream;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const ONE_BY_ONE_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

fn find_python() -> Option<String> {
    for bin in ["python3", "python"] {
        if Command::new(bin)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(bin.to_string());
        }
    }
    None
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct RecordingSseTransport {
    responses: Arc<Mutex<VecDeque<String>>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

#[async_trait::async_trait]
impl HttpTransport for RecordingSseTransport {
    async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let parsed: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        self.requests.lock().unwrap().push(parsed);
        let sse = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted SSE response");
        let bytes = Bytes::from(sse);
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
            body: Box::pin(stream::once(async move { Ok(bytes) })),
        })
    }
}

fn write_mcp_server_script(dir: &std::path::Path) -> PathBuf {
    let script = dir.join("fake_mcp_server.py");
    let body = r#"import json, os, sys, time

ONE_PX_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-mcp", "version": "0.1.0"}
            }
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo text argument",
                        "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}},
                        "annotations": {"readOnlyHint": True}
                    },
                    {
                        "name": "env_probe",
                        "description": "Check whether OPENAI_API_KEY is present",
                        "inputSchema": {"type": "object"}
                    },
                    {
                        "name": "slow",
                        "description": "Sleep to test cancellation",
                        "inputSchema": {"type": "object"}
                    },
                    {
                        "name": "pixel",
                        "description": "Return a 1x1 PNG image block",
                        "inputSchema": {"type": "object"}
                    }
                ]
            }
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo":
            note = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
            sys.stdout.write(json.dumps(note) + "\n")
            sys.stdout.flush()
            result = {"content": [{"type": "text", "text": f"echo:{args.get('msg', '')}"}], "isError": False}
        elif name == "env_probe":
            has_key = "OPENAI_API_KEY" in os.environ
            result = {"content": [{"type": "text", "text": f"has_openai_key={has_key}"}], "isError": False}
        elif name == "slow":
            flag_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "slow_started.flag")
            with open(flag_path, "w") as f:
                f.write("1")
            time.sleep(10.0)
            result = {"content": [{"type": "text", "text": "finished"}], "isError": False}
        elif name == "pixel":
            result = {"content": [{"type": "image", "data": ONE_PX_B64, "mimeType": "image/png"}], "isError": False}
        else:
            result = {"content": [{"type": "text", "text": f"unknown:{name}"}], "isError": True}
        resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"#;
    std::fs::write(&script, body).expect("write fake_mcp_server.py");
    script
}

#[tokio::test]
async fn read_image_and_composite_mcp_e2e_with_approval_streaming_and_cancel() {
    let Some(python_bin) = find_python() else {
        eprintln!("skipping mcp_and_multimodal_e2e: python not found in PATH");
        return;
    };

    let tmp = TempDirGuard::new("corin_mcp_mm_e2e");
    let img_path = tmp.0.join("tiny.png");
    std::fs::write(&img_path, ONE_BY_ONE_PNG).expect("write tiny.png");
    let txt_path = tmp.0.join("not_an_image.txt");
    std::fs::write(&txt_path, b"hello plain text").expect("write text file");
    let script_path = write_mcp_server_script(&tmp.0);

    // Ensure secret env var is present in parent process so env_probe proves isolation.
    let env_lock = ENV_LOCK.lock().await;
    let prev_openai_key = std::env::var_os("OPENAI_API_KEY");
    std::env::set_var("OPENAI_API_KEY", "sk-secret-parent-should-not-leak");
    struct RestoreOpenAiKey {
        prev: Option<std::ffi::OsString>,
        _lock: tokio::sync::MutexGuard<'static, ()>,
    }
    impl Drop for RestoreOpenAiKey {
        fn drop(&mut self) {
            match self.prev.take() {
                Some(v) => std::env::set_var("OPENAI_API_KEY", v),
                None => std::env::remove_var("OPENAI_API_KEY"),
            }
        }
    }
    let _env_guard = RestoreOpenAiKey {
        prev: prev_openai_key,
        _lock: env_lock,
    };

    let local_tools = Arc::new(
        ToolsService::new(
            ToolsPluginConfig::default()
                .with_workspace_root(tmp.0.to_string_lossy().to_string())
                .with_shell(true),
        )
        .expect("local tools"),
    );

    // 1. Direct read_image checks (valid PNG + rejects plain text)
    let ok_img = local_tools
        .execute(
            elfin_ir::ToolExecutionRequest {
                scope: None,
                tool_call_id: "img1".into(),
                name: "read_image".into(),
                arguments: json!({ "path": "tiny.png" }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!ok_img.is_error, "{ok_img:?}");
    assert!(
        ok_img.content.iter().any(|c| matches!(
            c,
            elfin_ir::UserContent::Image(img) if img.mime_type == "image/png" && !img.is_url
        )),
        "{ok_img:?}"
    );

    let bad_img = local_tools
        .execute(
            elfin_ir::ToolExecutionRequest {
                scope: None,
                tool_call_id: "img2".into(),
                name: "read_image".into(),
                arguments: json!({ "path": "not_an_image.txt" }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(bad_img.is_error, "{bad_img:?}");

    // 2. Duplicate tool name rejection on CompositeToolsService via App
    let dup_app = App::new();
    dup_app
        .plugin(
            Arc::new(
                CompositeToolsPlugin::new(vec![])
                    .with_tools_contract(Arc::clone(&local_tools))
                    .with_tools_contract(Arc::clone(&local_tools)),
            ),
            json!({}),
        )
        .await
        .expect("mount dup composite");
    let dup_err = dup_app
        .root
        .call_iface_with(
            "tools@1",
            1,
            "list",
            json!({}),
            corin::core::CallOptions::new(),
        )
        .await;
    assert!(
        dup_err.is_err(),
        "expected CompositeToolsService::list to fail closed on duplicate tool names"
    );
    dup_app.close().await;

    // 3. Full App with CompositeToolsPlugin (ToolsService + McpToolsService),
    //    SessionApprovalPlugin (fail_closed_writes), ProviderPlugin, and EnginePlugin.
    let mcp_svc = Arc::new(
        McpToolsService::new(vec![McpServerConfig {
            name: "demo".to_string(),
            command: python_bin.clone(),
            args: vec![script_path.to_string_lossy().to_string()],
            ..McpServerConfig::default()
        }])
        .expect("mcp service"),
    );

    // Verify cancellation & MCP image block via McpToolsPlugin on an App.
    {
        let cancel_app = App::new();
        cancel_app
            .plugin(
                Arc::new(elfin_tools::McpToolsPlugin::with_servers(vec![
                    McpServerConfig {
                        name: "demo".to_string(),
                        command: python_bin,
                        args: vec![script_path.to_string_lossy().to_string()],
                        ..McpServerConfig::default()
                    },
                ])),
                json!({}),
            )
            .await
            .expect("mount mcp plugin");

        let slow_flag = tmp.0.join("slow_started.flag");
        let slow_cancel = CancelToken::new();
        let cancel_trigger = slow_cancel.clone();
        tokio::spawn(async move {
            for _ in 0..200 {
                if slow_flag.exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            }
            cancel_trigger.cancel();
        });
        let cancel_err = cancel_app
            .root
            .call_iface_with(
                "tools@1",
                1,
                "execute",
                json!({
                    "tool_call_id": "s1",
                    "name": "demo__slow",
                    "arguments": {}
                }),
                corin::core::CallOptions::new().with_cancel(slow_cancel),
            )
            .await
            .expect_err("expected slow MCP call to cancel");
        let payload = cancel_err
            .downcast_ref::<corin::core::ErrorPayload>()
            .expect("expected ErrorPayload on cold-start in-flight MCP cancel");
        assert_eq!(
            payload.certainty, "unknown",
            "cold-start in-flight cancel after tools/call write must report certainty=unknown: {payload:?}"
        );

        let pixel_raw = cancel_app
            .root
            .call_iface_with(
                "tools@1",
                1,
                "execute",
                json!({
                    "tool_call_id": "px1",
                    "name": "demo__pixel",
                    "arguments": {}
                }),
                corin::core::CallOptions::new(),
            )
            .await
            .expect("demo__pixel after cancel");
        let pixel_out: elfin_ir::ToolExecutionOutput =
            serde_json::from_value(pixel_raw).expect("decode pixel output");
        assert!(!pixel_out.is_error);
        assert!(
            pixel_out.content.iter().any(|c| matches!(
                c,
                elfin_ir::UserContent::Image(img) if img.mime_type == "image/png" && !img.is_url
            )),
            "{pixel_out:?}"
        );
        cancel_app.close().await;
    }

    let mcp_specs = mcp_svc
        .list_all(&CancelToken::new())
        .await
        .expect("mcp list");
    assert_eq!(mcp_specs.len(), 4);
    assert!(mcp_specs.iter().all(|s| !s.read_only && !s.parallel_safe));

    let requests = Arc::new(Mutex::new(Vec::new()));
    let responses = Arc::new(Mutex::new(VecDeque::from([
            // Run 1: demo__echo (denied fail-closed because MCP defaults read_only=false)
            concat!(
                "data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"tc-1\",\"type\":\"function\",\"function\":{\"name\":\"demo__echo\",\"arguments\":\"{\\\"msg\\\":\\\"hi\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                "data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
                "data: [DONE]\n\n"
            ).to_string(),
            concat!(
                "data: {\"id\":\"2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"denied\"},\"finish_reason\":null}]}\n\n",
                "data: {\"id\":\"2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3}}\n\n",
                "data: [DONE]\n\n"
            ).to_string(),
            // Run 2: demo__echo + demo__env_probe + read_image + shell (after allowing MCP & shell)
            concat!(
                "data: {\"id\":\"3\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"tc-2\",\"type\":\"function\",\"function\":{\"name\":\"demo__echo\",\"arguments\":\"{\\\"msg\\\":\\\"ok\\\"}\"}},{\"index\":1,\"id\":\"tc-3\",\"type\":\"function\",\"function\":{\"name\":\"demo__env_probe\",\"arguments\":\"{}\"}},{\"index\":2,\"id\":\"tc-4\",\"type\":\"function\",\"function\":{\"name\":\"read_image\",\"arguments\":\"{\\\"path\\\":\\\"tiny.png\\\"}\"}},{\"index\":3,\"id\":\"tc-5\",\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"command\\\":\\\"echo composite_stream\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                "data: {\"id\":\"3\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
                "data: [DONE]\n\n"
            ).to_string(),
            concat!(
                "data: {\"id\":\"4\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"all_ok\"},\"finish_reason\":null}]}\n\n",
                "data: {\"id\":\"4\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3}}\n\n",
                "data: [DONE]\n\n"
            ).to_string(),
        ])));
    let transport = Arc::new(RecordingSseTransport {
        responses: Arc::clone(&responses),
        requests: Arc::clone(&requests),
    });

    let approval_svc = Arc::new(SessionApprovalService::new());
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        json!({
            "providers": {
                "test-prov": {
                    "api": "openai-completions",
                    "base_url": "https://example.invalid/v1",
                    "api_key": "sk-test"
                }
            },
            "models": {
                "gpt-4o": { "id": "gpt-4o", "provider": "test-prov", "context_window": 128000 }
            },
            "default_model": "gpt-4o"
        }),
    )
    .await
    .expect("provider");
    app.plugin(
        Arc::new(
            CompositeToolsPlugin::new(vec![])
                .with_tools_contract(Arc::clone(&local_tools))
                .with_mcp_service(Arc::clone(&mcp_svc)),
        ),
        json!({}),
    )
    .await
    .expect("composite tools");
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(Arc::clone(&approval_svc))),
        json!({}),
    )
    .await
    .expect("approval");
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn corin::core::Plugin>,
        json!({
            "default_model": "gpt-4o",
            "approval_mode": "fail_closed_writes"
        }),
    )
    .await
    .expect("engine");

    let engine = engine_plugin.service().expect("engine@1");

    // Run 1: demo__echo is denied fail-closed
    engine
        .run(RunRequest::user_text("s-mcp", "try echo"), None)
        .await
        .expect("run1");
    let snap1 = engine.get_session("s-mcp").await.expect("snap1");
    assert!(snap1.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => tr.tool_name == "demo__echo" && tr.is_error,
        _ => false,
    }));

    // Grant session approvals & run again with stream to observe shell delta + MCP + image
    approval_svc.allow_session_tool_sync("s-mcp", "demo__echo");
    approval_svc.allow_session_tool_sync("s-mcp", "demo__env_probe");
    approval_svc.allow_session_tool_sync("s-mcp", "shell");
    let mut stream = engine
        .run_stream(RunRequest::user_text("s-mcp", "run all"), None)
        .await
        .expect("run2 stream");
    let mut saw_shell_delta = false;
    while let Some(env) = stream.next().await {
        if let AgentEvent::ToolCallOutputDelta { name, delta, .. } = env.event {
            if name == "shell" && delta.contains("composite_stream") {
                saw_shell_delta = true;
            }
        }
    }
    assert!(
        saw_shell_delta,
        "expected streaming shell delta via CompositeToolsPlugin"
    );

    let snap2 = engine.get_session("s-mcp").await.expect("snap2");
    let echo_ok = snap2.messages.iter().any(|m| match m {
        Message::ToolResult(tr) if tr.tool_name == "demo__echo" && !tr.is_error => {
            format!("{:?}", tr.content).contains("echo:ok")
        }
        _ => false,
    });
    assert!(
        echo_ok,
        "expected demo__echo to recover after cancel and return echo:ok"
    );

    let env_isolated = snap2.messages.iter().any(|m| match m {
        Message::ToolResult(tr) if tr.tool_name == "demo__env_probe" && !tr.is_error => {
            format!("{:?}", tr.content).contains("has_openai_key=False")
        }
        _ => false,
    });
    assert!(
        env_isolated,
        "expected MCP child env to strip OPENAI_API_KEY"
    );

    // Confirm read_image's image block was preserved in session history
    let read_img_ok = snap2.messages.iter().any(|m| match m {
        Message::ToolResult(tr) if tr.tool_name == "read_image" && !tr.is_error => {
            tr.content.iter().any(|c| {
                matches!(
                    c,
                    elfin_ir::UserContent::Image(img)
                        if img.mime_type == "image/png" && !img.data.is_empty()
                )
            })
        }
        _ => false,
    });
    assert!(
        read_img_ok,
        "expected read_image ToolResult to contain PNG UserContent::Image"
    );

    // Confirm user-level multimodal RunRequest (used by `/image`) sends data:image/png;base64, on wire
    let loaded_img =
        elfin_tools::load_image_from_path(&img_path, 1024 * 1024).expect("load_image_from_path");
    let mut mm_req = RunRequest::user_text("s-mm", "describe");
    mm_req.input.push(elfin_ir::UserContent::Image(loaded_img));
    responses.lock().unwrap().push_back(
        concat!(
            "data: {\"id\":\"5\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"pixel_ok\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"5\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string(),
    );
    engine.run(mm_req, None).await.expect("multimodal user run");

    {
        let reqs = requests.lock().unwrap();
        let last_req = reqs.last().expect("recorded provider request");
        let serialized = last_req.to_string();
        assert!(
            serialized.contains("data:image/png;base64,"),
            "expected multimodal user PNG data URL on wire: {serialized}"
        );
    }

    app.close().await;
}

#[tokio::test]
async fn mcp_handshake_timeout_close_no_respawn_cursor_loop_and_composite_no_restorm() {
    let Some(python_bin) = find_python() else {
        eprintln!("skipping mcp_handshake_timeout_close_no_respawn_cursor_loop_and_composite_no_restorm: python not found");
        return;
    };

    // 1. validate_mcp_server_config rejects `__` in server name
    let bad_cfg = McpServerConfig {
        name: "bad__name".to_string(),
        command: python_bin.clone(),
        ..McpServerConfig::default()
    };
    assert!(elfin_tools::validate_mcp_server_config(&bad_cfg).is_err());

    let tmp = TempDirGuard::new("corin_mcp_hardening");
    let hang_script = tmp.0.join("hang_init.py");
    std::fs::write(&hang_script, "import time\ntime.sleep(30)\n").expect("write hang_init.py");

    // 2. Hanging during `initialize` handshake is bounded by startup_timeout_ms & reaps cleanly,
    //    and `close()` prevents any future respawn.
    let hang_client = elfin_tools::McpClient::new(McpServerConfig {
        name: "hang".to_string(),
        command: python_bin.clone(),
        args: vec![hang_script.to_string_lossy().to_string()],
        startup_timeout_ms: 150,
        request_timeout_ms: 150,
        ..McpServerConfig::default()
    })
    .expect("hang client");
    let started = std::time::Instant::now();
    let list_err = hang_client.list_tools(&CancelToken::new()).await;
    assert!(list_err.is_err(), "expected handshake timeout error");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "handshake timeout took too long: {:?}",
        started.elapsed()
    );
    hang_client.close();
    let post_close_err = hang_client.list_tools(&CancelToken::new()).await;
    assert!(post_close_err.is_err(), "closed McpClient must not respawn");

    // 3. Cyclic `nextCursor` in `tools/list` is rejected fail-closed
    let loop_script = tmp.0.join("loop_cursor.py");
    std::fs::write(
        &loop_script,
        r#"import json, sys
page = 0
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"loop","version":"1"}}}) + "\n")
        sys.stdout.flush()
    elif m == "tools/list":
        page += 1
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":f"t_{page}","description":"d","inputSchema":{"type":"object"}}],"nextCursor":"same-cursor"}}) + "\n")
        sys.stdout.flush()
"#,
    )
    .expect("write loop_cursor.py");
    let loop_client = elfin_tools::McpClient::new(McpServerConfig {
        name: "loop".to_string(),
        command: python_bin,
        args: vec![loop_script.to_string_lossy().to_string()],
        ..McpServerConfig::default()
    })
    .expect("loop client");
    let cursor_err = loop_client
        .list_tools(&CancelToken::new())
        .await
        .expect_err("expected cyclic cursor to fail");
    assert!(
        cursor_err
            .to_string()
            .contains("duplicate pagination cursor"),
        "{cursor_err}"
    );
    loop_client.close();

    // 4. CompositeToolsService does NOT re-call delegate `list` on repeated unknown tool names
    struct CountingToolsService(Arc<AtomicUsize>);
    impl ExternService for CountingToolsService {
        fn service(&self) -> &str {
            "tools"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["list".into(), "execute".into()]
        }
        fn has_method(&self, method: &str) -> bool {
            matches!(method, "list" | "execute")
        }
        fn call(
            &self,
            _ctx: corin::core::CallContext,
            method: String,
            _args: Value,
        ) -> corin::core::BoxFuture<corin::core::Result<Value>> {
            let cnt = Arc::clone(&self.0);
            Box::pin(async move {
                if method == "list" {
                    cnt.fetch_add(1, Ordering::Relaxed);
                    return Ok(json!([]));
                }
                Ok(json!({ "content": [{ "type": "text", "text": "ok" }], "is_error": false }))
            })
        }
    }
    let list_calls = Arc::new(AtomicUsize::new(0));
    let comp_app = App::new();
    comp_app
        .plugin(
            Arc::new(CompositeToolsPlugin::new(vec![Arc::new(
                CountingToolsService(Arc::clone(&list_calls)),
            )])),
            json!({}),
        )
        .await
        .expect("mount counting composite");
    for _ in 0..3 {
        let _ = comp_app
            .root
            .call_iface_with(
                "tools@1",
                1,
                "execute",
                json!({ "tool_call_id": "u1", "name": "missing_tool", "arguments": {} }),
                corin::core::CallOptions::new(),
            )
            .await
            .expect("unknown tool returns ToolExecutionOutput");
    }
    assert_eq!(list_calls.load(Ordering::Relaxed), 1);
    comp_app.close().await;
}

fn discovery_fixture(root: &std::path::Path, python: &str, name: &str) -> McpServerConfig {
    let script = root.join("discovery.py");
    std::fs::write(&script,r#"
import json,sys,time,pathlib
root=pathlib.Path(__file__).parent
name=sys.argv[1]
for line in sys.stdin:
    msg=json.loads(line)
    if 'id' not in msg: continue
    method=msg["method"]
    response={"jsonrpc":"2.0","id":msg["id"]}
    if method=="initialize": response["result"]={}
    elif method=="tools/list":
        with (root/(name+".log")).open("a") as count: count.write("1\n")
        if (root/"delay").exists(): time.sleep(.22)
        if (root/"fail").exists():
            response["error"]={"code":-1,"message":"offline-"+name}
        else:
            desc="different" if (root/(name+".changed")).exists() else "stable"
            response["result"]={"tools":[{"name":"probe","description":desc,"inputSchema":{"type":"object"}}]}
            if (root/"pages").exists() and "cursor" not in msg["params"]: response["result"]["nextCursor"]="second"
    else:
        response["result"]={"content":[{"type":"text","text":"routed-"+name}]}
    print(json.dumps(response),flush=True)
    if method=="tools/list" and (root/"exit").exists(): break
"#).unwrap();
    McpServerConfig {
        name: name.into(),
        command: python.into(),
        args: vec![script.to_string_lossy().into_owned(), name.into()],
        ..Default::default()
    }
}

#[tokio::test]
async fn mcp_discovery_shares_ipc_and_quarantine_never_cools_down() {
    let Some(python) = find_python() else { return };
    let dir = TempDirGuard::new("batch4_flight");
    let root = &dir.0;
    let service = McpToolsService::new(vec![
        discovery_fixture(root, &python, "beta"),
        discovery_fixture(root, &python, "alpha"),
    ])
    .unwrap();
    std::fs::write(root.join("delay"), []).unwrap();
    let cancelled = CancelToken::new();
    let live = CancelToken::new();
    let (first, second, _) = tokio::join!(
        service.list_all(&cancelled),
        service.list_all(&live),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            cancelled.cancel();
        }
    );
    assert!(first.is_err());
    assert_eq!(second.unwrap()[0].definition.name, "alpha__probe");
    assert_eq!(service.list_all(&live).await.unwrap().len(), 2);
    let calls = || {
        std::fs::read_to_string(root.join("alpha.log"))
            .unwrap()
            .lines()
            .count()
    };
    assert_eq!(calls(), 1);
    service.invalidate_discovery_cache();
    let (stale, _) = tokio::join!(service.list_all(&live), async {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        service.invalidate_discovery_cache();
    });
    assert!(stale.is_err());
    std::fs::remove_file(root.join("delay")).unwrap();
    assert_eq!(service.list_all(&live).await.unwrap().len(), 2);
    assert_eq!(calls(), 3);
    std::fs::write(root.join("alpha.changed"), []).unwrap();
    service.invalidate_discovery_cache();
    for _ in 0..2 {
        let err = service.list_all(&live).await.unwrap_err();
        assert!(err.to_string().contains("quarantined"), "{err}");
    }
    assert_eq!(calls(), 5);
    service.close_all();
    assert!(service.list_all(&live).await.is_err());
}

#[tokio::test]
async fn composite_mcp_all_cooling_keeps_error_then_recovers_route() {
    use corin::core::CallOptions;
    let Some(python) = find_python() else { return };
    let dir = TempDirGuard::new("batch4_recovery");
    let root = &dir.0;
    let svc = Arc::new(
        McpToolsService::new(vec![
            discovery_fixture(root, &python, "z"),
            discovery_fixture(root, &python, "a"),
        ])
        .unwrap(),
    );
    let local = Arc::new(
        ToolsService::new(
            ToolsPluginConfig::default().with_workspace_root(root.to_string_lossy().into_owned()),
        )
        .unwrap(),
    );
    let app = App::new();
    app.plugin(
        Arc::new(
            CompositeToolsPlugin::new(vec![])
                .with_local_service(local)
                .with_mcp_service(svc.clone()),
        ),
        json!({}),
    )
    .await
    .unwrap();
    let list = || {
        app.root
            .call_iface_with("tools@1", 1, "list", json!({}), CallOptions::new())
    };
    let call = || {
        app.root.call_iface_with(
            "tools@1",
            1,
            "execute",
            json!({"tool_call_id":"probe","name":"a__probe","arguments":{}}),
            CallOptions::new(),
        )
    };
    assert!(list().await.unwrap().to_string().contains("a__probe"));
    std::fs::write(root.join("fail"), []).unwrap();
    svc.invalidate_discovery_cache();
    let token = CancelToken::new();
    let first = svc.list_all(&token).await.unwrap_err();
    assert!(first.to_string().contains("offline-a"));
    assert_eq!(svc.list_all(&token).await.unwrap_err(), first);
    assert!(!list().await.unwrap().to_string().contains("a__probe"));
    assert!(call().await.unwrap().to_string().contains("routed-a"));
    std::fs::remove_file(root.join("fail")).unwrap();
    assert_eq!(svc.list_all(&token).await.unwrap_err(), first);
    assert_eq!(
        std::fs::read_to_string(root.join("a.log"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    tokio::time::sleep(std::time::Duration::from_millis(5050)).await;
    assert!(list().await.unwrap().to_string().contains("a__probe"));
    assert!(call().await.unwrap().to_string().contains("routed-a"));
    app.close().await;
}

#[tokio::test]
async fn paginated_discovery_shares_deadline_and_dead_children_lose_cache() {
    let Some(python) = find_python() else { return };
    let dir = TempDirGuard::new("batch4_deadline");
    let root = &dir.0;
    for flag in ["delay", "pages"] {
        std::fs::write(root.join(flag), []).unwrap();
    }
    let configs = ["a", "b"].map(|name| McpServerConfig {
        request_timeout_ms: 360,
        ..discovery_fixture(root, &python, name)
    });
    let service = McpToolsService::new(configs.into()).unwrap();
    let cancel = CancelToken::new();
    let err = service.list_all(&cancel).await.unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    service.close_all();
    for flag in ["delay", "pages"] {
        std::fs::remove_file(root.join(flag)).unwrap();
    }
    let service = McpToolsService::new(vec![discovery_fixture(root, &python, "c")]).unwrap();
    std::fs::write(root.join("exit"), []).unwrap();
    let _ = service.list_all(&cancel).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    std::fs::remove_file(root.join("exit")).unwrap();
    assert_eq!(service.list_all(&cancel).await.unwrap().len(), 1);
    assert_eq!(
        std::fs::read_to_string(root.join("c.log"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    service.close_all();
}
