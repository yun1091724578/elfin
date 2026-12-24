#![allow(dead_code)]

use corin::core::{
    App, BoxFuture, CallContext, Config, Ctx, Dyn, ExternService, Plugin, TraceRecord, TraceSink,
};
use elfin_engine::{
    Clock, ContentBlock, EnginePlugin, EngineService, Message, ToolDefinition, ToolExecutionOutput,
    ToolExecutionRequest, ToolSpec, TOOLS_SERVICE_KEY,
};
use elfin_provider::TapeEntry;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// ============================================================================
// Test Helpers: Deterministic Clock, Tape Builders, Mock `tools@1` Plugin
// ============================================================================

pub async fn mount_engine(app: &App, plugin: EnginePlugin, cfg: Config) -> Arc<EngineService> {
    let plugin = Arc::new(plugin);
    app.plugin(Arc::clone(&plugin) as Arc<dyn Plugin>, cfg)
        .await
        .unwrap();
    plugin.service().expect("mounted EngineService")
}

pub async fn mount_allow_all_engine(app: &App) -> Arc<EngineService> {
    mount_engine(app, EnginePlugin::new(), allow_all_cfg()).await
}

pub fn allow_all_cfg() -> Config {
    json!({ "approval_mode": "allow_all" })
}

pub struct SteppingClock(pub AtomicU64);
impl SteppingClock {
    pub fn new(start: u64) -> Self {
        Self(AtomicU64::new(start))
    }
}
impl Clock for SteppingClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

pub struct TraceCollector(pub Arc<Mutex<Vec<TraceRecord>>>);
impl TraceSink for TraceCollector {
    fn record(&self, rec: TraceRecord) {
        self.0.lock().unwrap().push(rec);
    }
}

/// Level-triggered test handshake latch (Corin ADR 0016 §2.3): once opened, all current and
/// future waiters observe the open state immediately without edge-triggered lost wakeups.
pub struct Latch(tokio::sync::watch::Sender<bool>);

impl Default for Latch {
    fn default() -> Self {
        Self::new()
    }
}

impl Latch {
    pub fn new() -> Self {
        Self(tokio::sync::watch::channel(false).0)
    }

    pub fn open(&self) {
        self.0.send_replace(true);
    }

    pub async fn wait(&self) {
        let mut rx = self.0.subscribe();
        let _ = rx.wait_for(|opened| *opened).await;
    }
}

pub fn sse_tape_entry(frames: &[String]) -> TapeEntry {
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

pub fn openai_text_tape(
    text: &str,
    finish_reason: &str,
    input_tok: u64,
    output_tok: u64,
) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-1",
            "choices": [{
                "index": 0,
                "delta": { "content": text },
                "finish_reason": finish_reason
            }],
            "usage": {
                "prompt_tokens": input_tok,
                "completion_tokens": output_tok,
                "total_tokens": input_tok + output_tok
            }
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

pub fn openai_tool_calls_tape(
    calls: &[(&str, &str, &str)],
    finish_reason: &str,
    input_tok: u64,
    output_tok: u64,
) -> TapeEntry {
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
                "finish_reason": finish_reason
            }],
            "usage": {
                "prompt_tokens": input_tok,
                "completion_tokens": output_tok,
                "total_tokens": input_tok + output_tok
            }
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

pub fn provider_cfg_oai() -> Value {
    json!({
        "providers": {
            "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
        },
        "models": {
            "m": { "id": "gpt-4o", "provider": "oai" }
        },
        "default_model": "m"
    })
}

pub fn tool_def(name: &str) -> ToolDefinition {
    ToolDefinition {
        name: name.to_string(),
        description: format!("tool {name}"),
        parameters: json!({"type": "object"}),
        strict: None,
    }
}

pub type ToolExecFn = Arc<
    dyn Fn(ToolExecutionRequest) -> BoxFuture<corin::core::Result<ToolExecutionOutput>>
        + Send
        + Sync,
>;

pub struct MockToolsService {
    pub specs: Vec<ToolSpec>,
    pub list_calls: Arc<AtomicUsize>,
    pub exec: ToolExecFn,
}

impl ExternService for MockToolsService {
    fn service(&self) -> &str {
        "tools"
    }
    fn version(&self) -> u32 {
        1
    }
    fn methods(&self) -> Vec<String> {
        vec!["list".to_string(), "execute".to_string()]
    }
    fn has_method(&self, method: &str) -> bool {
        matches!(method, "list" | "execute")
    }
    fn trace_native_calls(&self) -> bool {
        true
    }
    fn call(
        &self,
        _call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<corin::core::Result<Config>> {
        match method.as_str() {
            "list" => {
                self.list_calls.fetch_add(1, Ordering::SeqCst);
                let specs = self.specs.clone();
                Box::pin(async move {
                    serde_json::to_value(&specs)
                        .map_err(|e| -> corin::core::Error { e.to_string().into() })
                })
            }
            "execute" => {
                let exec = Arc::clone(&self.exec);
                Box::pin(async move {
                    let req: ToolExecutionRequest = serde_json::from_value(args)
                        .map_err(|e| -> corin::core::Error { e.to_string().into() })?;
                    let out = exec(req).await?;
                    serde_json::to_value(&out)
                        .map_err(|e| -> corin::core::Error { e.to_string().into() })
                })
            }
            other => {
                let msg = format!("unknown tools@1 method `{other}`");
                Box::pin(async move { Err(msg.into()) })
            }
        }
    }
}

pub struct MockToolsPlugin {
    pub svc: Arc<MockToolsService>,
}

impl Plugin for MockToolsPlugin {
    fn name(&self) -> &str {
        "mock-tools"
    }
    fn provision(&self) -> Vec<String> {
        vec![TOOLS_SERVICE_KEY.to_string()]
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let svc = Arc::clone(&self.svc);
        Box::pin(async move {
            let dyn_svc = Dyn::shared(Arc::clone(&svc)).with_adapter(svc);
            ctx.provide(TOOLS_SERVICE_KEY, dyn_svc)?;
            Ok(())
        })
    }
}

/// Assert the authoritative engine session invariant directly on raw `messages` (never relying
/// on `provider`'s `transform_messages` fallback):
/// - Every `ToolCall` in every `Assistant` message has `incomplete == false`;
/// - Immediately following an `Assistant` message with N `ToolCall`s are exactly N
///   `ToolResult` messages matching in strict original order by `(id, name)`.
pub fn assert_authoritative_history_invariants(messages: &[Message]) {
    let mut i = 0usize;
    while i < messages.len() {
        if let Message::Assistant(asst) = &messages[i] {
            let calls: Vec<(&str, &str)> = asst
                .content
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::ToolCall {
                        id,
                        name,
                        incomplete,
                        ..
                    } => {
                        assert!(
                            !*incomplete,
                            "authoritative history must never contain incomplete ToolCall: {asst:?}"
                        );
                        Some((id.as_str(), name.as_str()))
                    }
                    _ => None,
                })
                .collect();
            for (offset, (expected_id, expected_name)) in calls.iter().enumerate() {
                let next_msg = messages.get(i + 1 + offset).unwrap_or_else(|| {
                    panic!(
                        "missing ToolResult at offset {offset} for call ({expected_id}, {expected_name}) in {messages:?}"
                    )
                });
                match next_msg {
                    Message::ToolResult(tr) => {
                        assert_eq!(tr.tool_call_id, *expected_id);
                        assert_eq!(tr.tool_name, *expected_name);
                    }
                    other => panic!(
                        "expected ToolResult for ({expected_id}, {expected_name}), got {other:?}"
                    ),
                }
            }
            i += 1 + calls.len();
        } else {
            assert!(
                !matches!(messages[i], Message::ToolResult(_)),
                "unexpected orphan ToolResult at index {i}: {:?}",
                messages[i]
            );
            i += 1;
        }
    }
}
