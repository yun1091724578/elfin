use cordis::core::{App, CallOptions, CancelToken, Config, ErrorPayload, Plugin};
use elfin_engine::{
    AgentEvent, ApprovalMode, EnginePlugin, EnginePluginConfig, Message, RunRequest, RunStatus,
    UserContent, TOOL_DENIED_PREFIX, TOOL_NOT_STARTED_PREFIX,
};
use elfin_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use elfin_tools::{
    RemoteToolsPlugin, ToolExecutionOutput, ToolsPlugin, ToolsPluginConfig, ToolsService,
    TOOLS_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

static WS_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("cordis_tools_p0_{tag}_{}_{id}", std::process::id()));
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

fn tool_result_text(tr: &elfin_engine::ToolResultMessage) -> String {
    tr.content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

fn sse_entry(frames: &[String]) -> TapeEntry {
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

fn openai_tool_calls_tape(calls: &[(&str, &str, &str)]) -> TapeEntry {
    let tc_json: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(idx, (id, name, args))| {
            json!({
                "index": idx,
                "id": id,
                "type": "function",
                "function": {
                    "name": name,
                    "arguments": args
                }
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
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
        })
    );
    sse_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn openai_text_tape(text: &str) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-text",
            "choices": [{
                "index": 0,
                "delta": { "content": text },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
        })
    );
    sse_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn provider_cfg() -> Value {
    json!({
        "providers": {
            "mock": {
                "api": "openai-completions",
                "base_url": "http://mock.local/v1",
                "api_key": "k"
            }
        },
        "models": {
            "m": { "id": "m", "provider": "mock", "context_window": 16384, "max_tokens": 512 }
        },
        "default_model": "m"
    })
}

#[tokio::test]
async fn p0_tools_execute_preserves_completed_result_when_cancelled_during_grace() {
    let ws = TempWorkspace::new("cancel_grace");
    let app = App::new();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.path_str(),
            "enable_shell": true
        }),
    )
    .await
    .expect("mount tools@1");

    // 1. Pre-cancelled call returns host_cancel with certainty = not_executed.
    let pre_cancel = CancelToken::new();
    pre_cancel.cancel();
    let pre_err = app
        .root
        .call_iface_with(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": "pre_1",
                "name": "edit_file",
                "arguments": {
                    "path": "never_created.txt",
                    "create_if_missing": true,
                    "new_text": "nope"
                }
            }),
            CallOptions::new().with_cancel(pre_cancel),
        )
        .await
        .expect_err("pre-cancelled call must return ErrorPayload");
    let pre_payload = pre_err
        .downcast_ref::<ErrorPayload>()
        .expect("ErrorPayload");
    assert_eq!(pre_payload.code, "host_cancel");
    assert_eq!(pre_payload.category, "cancel");
    assert_eq!(pre_payload.certainty, "not_executed");
    assert!(!ws.path().join("never_created.txt").exists());

    // 2. Truly interrupted in-flight shell returns host_cancel with certainty = unknown.
    #[cfg(windows)]
    let sleep_cmd = "ping -n 4 127.0.0.1 >nul";
    #[cfg(unix)]
    let sleep_cmd = "sleep 3";

    let mid_cancel = CancelToken::new();
    let mid_trigger = mid_cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        mid_trigger.cancel();
    });
    let mid_err = app
        .root
        .call_iface_with(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": "mid_1",
                "name": "shell",
                "arguments": { "command": sleep_cmd }
            }),
            CallOptions::new().with_cancel(mid_cancel),
        )
        .await
        .expect_err("mid-flight cancelled shell must return ErrorPayload");
    let mid_payload = mid_err
        .downcast_ref::<ErrorPayload>()
        .expect("ErrorPayload");
    assert_eq!(mid_payload.code, "host_cancel");
    assert_eq!(mid_payload.category, "cancel");
    assert_eq!(mid_payload.certainty, "unknown");

    // 3. End-to-end EngineService run with cancel_grace_ms = 1000:
    //    cancel fires right after ToolCallStarted; if `edit_file` completes its write inside the
    //    grace window, the session transcript MUST preserve `[created: ...]` (not TOOL_OUTCOME_UNKNOWN);
    //    if cancelled before writing, the file must not exist and transcript must record [TOOL_NOT_STARTED].
    let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(&[(
        "c_grace",
        "edit_file",
        &json!({
            "path": "grace.txt",
            "create_if_missing": true,
            "new_text": "hello grace"
        })
        .to_string(),
    )])]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg(),
    )
    .await
    .expect("mount provider@1");
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn cordis::core::Plugin>,
        json!({
            "cancel_grace_ms": 1000,
            "approval_mode": "allow_all"
        }),
    )
    .await
    .expect("mount engine@1");

    let engine = engine_plugin.service().expect("resolve engine@1");
    let mut stream = engine
        .run_stream(RunRequest::user_text("s-grace", "create grace.txt"), None)
        .await
        .expect("start run");

    let started = Arc::new(Notify::new());
    let started_tx = Arc::clone(&started);
    while let Some(env) = stream.next().await {
        if matches!(env.event, AgentEvent::ToolCallStarted { .. }) {
            started_tx.notify_one();
            engine.cancel("s-grace").expect("cancel run");
        }
    }
    let res = stream.result().await.expect("run result");
    assert_eq!(res.status, RunStatus::Cancelled);

    let snap = engine.get_session("s-grace").await.expect("session snap");
    let tr = snap
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "c_grace" => Some(tr),
            _ => None,
        })
        .expect("tool result recorded in session");
    let txt = tool_result_text(tr);
    if ws.path().join("grace.txt").exists() {
        assert!(
            !tr.is_error && txt.contains("[created: grace.txt"),
            "completed side effect during cancel_grace must be preserved verbatim, got: {txt}"
        );
    } else {
        assert!(
            tr.is_error
                && (txt.starts_with(TOOL_NOT_STARTED_PREFIX)
                    || txt.starts_with(elfin_engine::TOOL_OUTCOME_UNKNOWN_PREFIX)),
            "unwritten edit_file cancelled must be [TOOL_NOT_STARTED] or [TOOL_OUTCOME_UNKNOWN], got: {txt}"
        );
    }

    app.close().await;
}

#[tokio::test]
async fn p0_default_security_posture_is_fail_closed() {
    // 1. Static defaults are fail-closed.
    assert_eq!(
        EnginePluginConfig::default().approval_mode,
        ApprovalMode::FailClosedWrites
    );
    let default_tools = ToolsPluginConfig::default();
    assert!(!default_tools.enable_shell);
    assert!(default_tools.workspace_root.is_none());

    // 2. ToolsPlugin & RemoteToolsPlugin reject Config::Null and missing workspace_root.
    assert!(ToolsPlugin::new().validate(Config::Null).is_err());
    assert!(RemoteToolsPlugin::new().validate(Config::Null).is_err());
    assert!(ToolsService::new(ToolsPluginConfig::default()).is_err());

    let ws = TempWorkspace::new("fail_closed");
    std::fs::write(ws.path().join("readme.txt"), "safe content").expect("write readme");

    // 3. Mounting ToolsPlugin with only `workspace_root` disables `shell` by default.
    let app = App::new();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({ "workspace_root": ws.path_str() }),
    )
    .await
    .expect("mount tools@1");

    let list_val = app
        .root
        .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
        .await
        .expect("list tools");
    let specs: Vec<elfin_ir::ToolSpec> =
        serde_json::from_value(list_val).expect("parse tool specs");
    assert!(
        !specs.iter().any(|s| s.definition.name == "shell"),
        "shell must be hidden by default"
    );

    let shell_val = app
        .root
        .call_iface(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": "sh_disabled",
                "name": "shell",
                "arguments": { "command": "echo should_not_run" }
            }),
        )
        .await
        .expect("execute returns tool error output");
    let shell_out: ToolExecutionOutput =
        serde_json::from_value(shell_val).expect("parse ToolExecutionOutput");
    assert!(shell_out.is_error);
    assert!(text_of(&shell_out).contains("disabled"));

    // 4. Mounting EnginePlugin with Config::Null and NO `approval@1` allows read_file
    //    but denies edit_file fail-closed.
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(&[
            (
                "c_read",
                "read_file",
                &json!({ "path": "readme.txt" }).to_string(),
            ),
            (
                "c_write",
                "edit_file",
                &json!({
                    "path": "blocked.txt",
                    "create_if_missing": true,
                    "new_text": "must not be written"
                })
                .to_string(),
            ),
        ]),
        openai_text_tape("done"),
    ]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg(),
    )
    .await
    .expect("mount provider@1");
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn cordis::core::Plugin>,
        Config::Null,
    )
    .await
    .expect("mount engine@1 with defaults");

    let engine = engine_plugin.service().expect("resolve engine@1");
    let run_res = engine
        .run(
            RunRequest::user_text("s-default", "read readme and try write"),
            None,
        )
        .await
        .expect("run completes");
    assert_eq!(run_res.status, RunStatus::Completed);

    let snap = engine.get_session("s-default").await.expect("session snap");
    let read_res = snap
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "c_read" => Some(tr),
            _ => None,
        })
        .expect("read_file result");
    assert!(!read_res.is_error);
    assert!(tool_result_text(read_res).contains("safe content"));

    let write_res = snap
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "c_write" => Some(tr),
            _ => None,
        })
        .expect("edit_file result");
    assert!(write_res.is_error);
    assert!(
        tool_result_text(write_res).starts_with(TOOL_DENIED_PREFIX),
        "expected fail-closed denial, got: {}",
        tool_result_text(write_res)
    );
    assert!(!ws.path().join("blocked.txt").exists());

    app.close().await;
}
