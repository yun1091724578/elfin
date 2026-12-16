use corin::core::{App, CallOptions, CancelToken, Config, ErrorPayload, Plugin};
use corin::core::{CallContext, StreamSink};
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_engine::{
    AgentEvent, ApprovalMode, EnginePlugin, EnginePluginConfig, Message, RunRequest, RunStatus,
    UserContent, TOOL_DENIED_PREFIX, TOOL_NOT_STARTED_PREFIX,
};
use elfin_ir::ToolExecutionRequest;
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
            std::env::temp_dir().join(format!("corin_tools_p0_{tag}_{}_{id}", std::process::id()));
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
        Arc::clone(&engine_plugin) as Arc<dyn corin::core::Plugin>,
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

// Pause a real built-in edit between the filesystem commit and delivery of
// its result. No sleeps or assumptions about when ToolCallStarted is read.
struct HeldFileResult {
    service: ToolsService,
    committed: Arc<Notify>,
    acknowledge: bool,
}

#[corin::service_impl]
impl ToolsContract for HeldFileResult {
    async fn release_session(
        &self,
        ctx: CallContext,
        session_id: String,
    ) -> Result<(), ErrorPayload> {
        ToolsContract::release_session(&self.service, ctx, session_id).await
    }

    async fn list(&self, ctx: CallContext) -> Result<Vec<elfin_ir::ToolSpec>, ErrorPayload> {
        ToolsContract::list(&self.service, ctx).await
    }

    async fn execute(
        &self,
        ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> Result<ToolExecutionOutput, ErrorPayload> {
        let cancelled = ctx.cancel().clone();
        let result = ToolsContract::execute(&self.service, ctx, req).await?;
        assert!(
            !result.is_error,
            "edit failed before cancellation: {result:?}"
        );
        self.committed.notify_one();
        cancelled.cancelled().await;
        if !self.acknowledge {
            return std::future::pending().await;
        }
        Ok(result)
    }

    async fn execute_stream(
        &self,
        ctx: CallContext,
        req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> Result<(), ErrorPayload> {
        let output = self.execute(ctx, req).await?;
        let frame = serde_json::to_value(elfin_ir::ToolStreamFrame::Final { output }).unwrap();
        let _ = sink.send(frame).await;
        sink.close();
        Ok(())
    }
}

async fn cancel_committed_edit(acknowledge: bool) -> elfin_engine::ToolResultMessage {
    let ws = TempWorkspace::new("commit_ack");
    let app = App::new();
    let committed = Arc::new(Notify::new());
    let delegate = Arc::new(HeldFileResult {
        service: ToolsService::new(ToolsPluginConfig {
            workspace_root: Some(ws.path_str()),
            ..Default::default()
        })
        .unwrap(),
        committed: committed.clone(),
        acknowledge,
    });
    app.plugin(
        Arc::new(elfin_tools::CompositeToolsPlugin::new(vec![
            ToolsContractService::adapter(delegate),
        ])),
        json!({}),
    )
    .await
    .unwrap();
    let tape = openai_tool_calls_tape(&[(
        "held",
        "edit_file",
        &json!({"path":"held.txt","create_if_missing":true,"new_text":"committed"}).to_string(),
    )]);
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![tape]),
        ))),
        provider_cfg(),
    )
    .await
    .unwrap();
    let plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        plugin.clone(),
        json!({
            "cancel_grace_ms": if acknowledge { 1000 } else { 50 },
            "approval_mode": "allow_all"
        }),
    )
    .await
    .unwrap();
    let engine = plugin.service().unwrap();
    let mut stream = engine
        .run_stream(RunRequest::user_text("ack", "edit"), None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), committed.notified())
        .await
        .expect("edit must commit");
    assert_eq!(
        std::fs::read(ws.path().join("held.txt")).unwrap(),
        b"committed"
    );
    engine.cancel("ack").unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        while stream.next().await.is_some() {}
        stream.result().await.unwrap()
    })
    .await
    .expect("cancel_grace must bound the wait for an acknowledgement");
    assert_eq!(result.status, RunStatus::Cancelled);
    let snap = engine.get_session("ack").await.unwrap();
    let results: Vec<_> = snap
        .messages
        .into_iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "held" => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(results.len(), 1, "exactly one terminal result per call");
    app.close().await;
    results.into_iter().next().unwrap()
}

#[tokio::test]
async fn cancelled_run_keeps_the_real_edit_result_delivered_during_grace() {
    let tr = cancel_committed_edit(true).await;
    assert!(!tr.is_error, "{}", tool_result_text(&tr));
    assert_eq!(
        tool_result_text(&tr),
        "[created: held.txt (9 bytes, 1 lines)]"
    );
}

#[tokio::test]
async fn cancellation_without_acknowledgement_stays_unknown_even_if_the_file_exists() {
    let tr = cancel_committed_edit(false).await;
    assert!(
        tr.is_error && tool_result_text(&tr).starts_with(elfin_engine::TOOL_OUTCOME_UNKNOWN_PREFIX),
        "{tr:?}"
    );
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
        Arc::clone(&engine_plugin) as Arc<dyn corin::core::Plugin>,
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
