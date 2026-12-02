use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::{
    scope_correlation, App, BoxFuture, CallContext, CallOptions, CancelToken, Config, Ctx, Dyn,
    ErrorPayload, ExternService, Inject, Outcome, Plugin, StreamSink, TraceRecord, TraceSink,
};
use cordis_agent_engine::{
    AgentEvent, AgentEventEnvelope, ApprovalDecision, ApprovalProvider, ApprovalRequest,
    ApprovalResponse, AssistantMessage, AssistantMessageEvent, AtomicRunIdGenerator,
    BudgetExceededReason, Clock, ContentBlock, ContextPolicyConfig, DefaultContextPolicy,
    EngineError, EngineErrorKind, EnginePlugin, EnginePluginConfig, EngineResult, EngineService,
    EvictionPolicy, GovernedToolPolicy, InMemorySessionStore, Message, ProviderContextSummarizer,
    ProviderErrorKind, RunRequest, RunStatus, SessionAppend, SessionRecord, SessionStore,
    SteerRequest, StopReason, ToolCallContext, ToolDecision, ToolDefinition, ToolExecutionOutput,
    ToolExecutionRequest, ToolPolicy, ToolResultMessage, ToolSpec, TurnBudget, Usage, UserContent,
    AGENT_EVENT_SCHEMA_VERSION, APPROVAL_SERVICE_KEY, ENGINE_SERVICE_KEY, EVENT_AGENT_ANY,
    EVENT_AGENT_RUN_FINISHED, EVENT_AGENT_RUN_STARTED, EVENT_AGENT_TOOL_FINISHED,
    EVENT_AGENT_TOOL_STARTED, EVENT_AGENT_TURN_STARTED, TOOLS_SERVICE_KEY,
    TOOL_ARGS_REWRITTEN_NOTICE, TOOL_DENIED_PREFIX, TOOL_NOT_STARTED_PREFIX,
    TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use cordis_agent_provider::{
    Api, HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeEntry, TapeReplayTransport,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ============================================================================
// Test Helpers: Deterministic Clock, Tape Builders, Mock `tools@1` Plugin
// ============================================================================

struct SteppingClock(AtomicU64);
impl SteppingClock {
    fn new(start: u64) -> Self {
        Self(AtomicU64::new(start))
    }
}
impl Clock for SteppingClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);
impl TraceSink for TraceCollector {
    fn record(&self, rec: TraceRecord) {
        self.0.lock().unwrap().push(rec);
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

fn openai_text_tape(text: &str, finish_reason: &str, input_tok: u64, output_tok: u64) -> TapeEntry {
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

fn openai_tool_calls_tape(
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

fn provider_cfg_oai() -> Value {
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

fn tool_def(name: &str) -> ToolDefinition {
    ToolDefinition {
        name: name.to_string(),
        description: format!("tool {name}"),
        parameters: json!({"type": "object"}),
        strict: None,
    }
}

type ToolExecFn = Arc<
    dyn Fn(ToolExecutionRequest) -> BoxFuture<cordis::core::Result<ToolExecutionOutput>>
        + Send
        + Sync,
>;

struct MockToolsService {
    specs: Vec<ToolSpec>,
    list_calls: Arc<AtomicUsize>,
    exec: ToolExecFn,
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
    ) -> BoxFuture<cordis::core::Result<Config>> {
        match method.as_str() {
            "list" => {
                self.list_calls.fetch_add(1, Ordering::SeqCst);
                let specs = self.specs.clone();
                Box::pin(async move {
                    serde_json::to_value(&specs)
                        .map_err(|e| -> cordis::core::Error { e.to_string().into() })
                })
            }
            "execute" => {
                let exec = Arc::clone(&self.exec);
                Box::pin(async move {
                    let req: ToolExecutionRequest = serde_json::from_value(args)
                        .map_err(|e| -> cordis::core::Error { e.to_string().into() })?;
                    let out = exec(req).await?;
                    serde_json::to_value(&out)
                        .map_err(|e| -> cordis::core::Error { e.to_string().into() })
                })
            }
            other => {
                let msg = format!("unknown tools@1 method `{other}`");
                Box::pin(async move { Err(msg.into()) })
            }
        }
    }
}

struct MockToolsPlugin {
    svc: Arc<MockToolsService>,
}

impl Plugin for MockToolsPlugin {
    fn name(&self) -> &str {
        "mock-tools"
    }
    fn provision(&self) -> Vec<String> {
        vec![TOOLS_SERVICE_KEY.to_string()]
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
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
fn assert_authoritative_history_invariants(messages: &[Message]) {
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

// ============================================================================
// 1. Multi-Turn Tools, Prefix Freeze, Barrier Concurrency & Duplicate ID Slots
// ============================================================================

#[tokio::test]
async fn t1_multiturn_tools_prefix_freeze_barrier_concurrency_and_duplicate_id_slots() {
    let replay = Arc::new(TapeReplayTransport::new(vec![
        // Turn 1: two parallel tools sharing duplicate id "dup", one serial barrier, one parallel tool.
        openai_tool_calls_tape(
            &[
                ("dup", "a_read", r#"{"k":"first"}"#),
                ("dup", "b_read", r#"{"k":"second"}"#),
                ("w1", "z_write", r#"{"k":"barrier"}"#),
                ("p3", "a_read", r#"{"k":"after"}"#),
            ],
            "tool_calls",
            100,
            40,
        ),
        // Turn 2: final answer.
        openai_text_tape("all done", "stop", 180, 20),
    ]));

    let list_calls = Arc::new(AtomicUsize::new(0));
    let parallel_barrier = Arc::new(tokio::sync::Barrier::new(2));
    let active_in_flight = Arc::new(AtomicUsize::new(0));
    let timeline = Arc::new(Mutex::new(Vec::<String>::new()));

    let b_in = Arc::clone(&parallel_barrier);
    let act_in = Arc::clone(&active_in_flight);
    let tl_in = Arc::clone(&timeline);
    let tools_svc = Arc::new(MockToolsService {
        // Deliberately unsorted order to verify canonical sorting for KV-cache stability.
        specs: vec![
            ToolSpec::serial(tool_def("z_write")),
            ToolSpec::parallel(tool_def("b_read")),
            ToolSpec::parallel(tool_def("a_read")),
        ],
        list_calls: Arc::clone(&list_calls),
        exec: Arc::new(move |req| {
            let barrier = Arc::clone(&b_in);
            let active = Arc::clone(&act_in);
            let tl = Arc::clone(&tl_in);
            Box::pin(async move {
                let key = req.arguments["k"].as_str().unwrap_or("").to_string();
                if key == "first" || key == "second" {
                    active.fetch_add(1, Ordering::SeqCst);
                    // Both must arrive concurrently to pass the barrier!
                    tokio::time::timeout(Duration::from_secs(2), barrier.wait())
                        .await
                        .expect("parallel_safe tools must execute concurrently");
                    // Finish "first" slightly slower so completion order is reversed vs model order.
                    if key == "first" {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                    tl.lock().unwrap().push(format!("done:{key}"));
                    Ok(ToolExecutionOutput::ok_text(format!("res:{key}")))
                } else if key == "barrier" {
                    assert_eq!(
                        active.load(Ordering::SeqCst),
                        0,
                        "serial barrier tool must run exclusively"
                    );
                    tl.lock().unwrap().push("start:barrier".to_string());
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    tl.lock().unwrap().push("done:barrier".to_string());
                    Ok(ToolExecutionOutput::ok_text("res:barrier"))
                } else {
                    tl.lock().unwrap().push(format!("done:{key}"));
                    Ok(ToolExecutionOutput::ok_text(format!("res:{key}")))
                }
            })
        }),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    app.plugin(
        Arc::new(
            EnginePlugin::new()
                .with_clock(Arc::new(SteppingClock::new(1_000)))
                .with_run_id_generator(Arc::new(AtomicRunIdGenerator::new())),
        ),
        json!({ "default_system_prompt": "frozen sys prompt" }),
    )
    .await
    .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
    let res = engine
        .run(RunRequest::user_text("sess-1", "do work"), None)
        .await
        .unwrap();

    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(res.run_id, "run-1");
    assert_eq!(res.stop_reason, Some(StopReason::Stop));
    assert_eq!(res.turns, 2);
    assert_eq!(res.tool_calls, 4);
    assert_eq!(res.usage.input, 280);
    assert_eq!(res.usage.output, 60);
    assert_eq!(res.usage.total_tokens, 340);
    assert_eq!(res.final_message.unwrap().text(), "all done");

    // 1. tools@1::list was snapshotted ONCE across 2 turns.
    assert_eq!(list_calls.load(Ordering::SeqCst), 1);

    // 2. Captured wire requests have identically sorted tools ["a_read", "b_read", "z_write"]
    //    and identical frozen system prompt across turns.
    let captured = replay.captured_requests();
    assert_eq!(captured.len(), 2);
    for (_, _, body) in &captured {
        let v: Value = serde_json::from_str(body).unwrap();
        let names: Vec<&str> = v["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["function"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["a_read", "b_read", "z_write"]);
        assert_eq!(v["messages"][0]["content"], "frozen sys prompt");
    }

    // 3. Barrier ordering verified: parallel batch finished before barrier, barrier before "after".
    let tl = timeline.lock().unwrap().clone();
    let idx_barrier_start = tl.iter().position(|s| s == "start:barrier").unwrap();
    let idx_barrier_done = tl.iter().position(|s| s == "done:barrier").unwrap();
    let idx_first = tl.iter().position(|s| s == "done:first").unwrap();
    let idx_second = tl.iter().position(|s| s == "done:second").unwrap();
    let idx_after = tl.iter().position(|s| s == "done:after").unwrap();
    assert!(idx_first < idx_barrier_start && idx_second < idx_barrier_start);
    assert!(idx_barrier_done < idx_after);

    // 4. Authoritative raw history preserves BOTH duplicate-id results in original model order!
    let snap = engine.get_session("sess-1").await.unwrap();
    assert!(!snap.is_running);
    assert_eq!(snap.system_prompt.as_deref(), Some("frozen sys prompt"));
    assert_authoritative_history_invariants(&snap.messages);
    let results: Vec<&str> = snap
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => match &tr.content[0] {
                UserContent::Text { text } => Some(text.as_str()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(
        results,
        vec!["res:first", "res:second", "res:barrier", "res:after"]
    );

    app.close().await;
}

#[tokio::test]
async fn t1b_duplicate_tool_names_from_tools_list_fail_closed() {
    let replay = Arc::new(TapeReplayTransport::new(vec![]));
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![
            ToolSpec::serial(tool_def("dup_tool")),
            ToolSpec::parallel(tool_def("dup_tool")),
        ],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("ok")) })),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
        .await
        .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
    let res = engine
        .run(RunRequest::user_text("s-dup", "hi"), None)
        .await
        .unwrap();
    assert_eq!(res.status, RunStatus::Failed);
    assert_eq!(res.turns, 0);
    // Session was not polluted when tools@1::list failed pre-turn.
    assert!(engine
        .get_session("s-dup")
        .await
        .unwrap()
        .messages
        .is_empty());

    app.close().await;
}

// ============================================================================
// 2. Tool Self-Healing, No-Tools Mode, Single-Tool Timeout & UTF-8 Truncation
// ============================================================================

#[tokio::test]
async fn t2_tool_self_healing_timeout_and_utf8_output_truncation() {
    // Part A: No tools@1 mounted — hallucinated tool call heals via synthetic error result.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "ghost", "{}")], "tool_calls", 10, 5),
            openai_text_tape("recovered without tools", "stop", 20, 10),
        ]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();
        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("no-tools", "hello"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2);
        let snap = engine.get_session("no-tools").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let Message::ToolResult(tr) = &snap.messages[2] else {
            panic!("expected synthetic tool result");
        };
        assert!(tr.is_error);
        let UserContent::Text { text } = &tr.content[0] else {
            panic!("expected text");
        };
        assert!(text.contains("tools@1 service is not available"), "{text}");
        app.close().await;
    }

    // Part B: Unknown tool, parse_error bad JSON, single-tool timeout (with timeout_ms propagation),
    //         and oversized UTF-8 output truncation.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[
                    ("c_unk", "missing_tool", "{}"),
                    ("c_bad", "big_tool", "{broken json"),
                    ("c_slow", "slow_tool", "{}"),
                    ("c_big", "big_tool", "{}"),
                ],
                "tool_calls",
                50,
                20,
            ),
            openai_text_tape("all handled", "stop", 100, 15),
        ]));

        let seen_timeout_ms = Arc::new(Mutex::new(None::<u64>));
        let seen_in = Arc::clone(&seen_timeout_ms);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::serial(tool_def("slow_tool")),
                ToolSpec::serial(tool_def("big_tool")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let seen = Arc::clone(&seen_in);
                Box::pin(async move {
                    if req.name == "slow_tool" {
                        *seen.lock().unwrap() = req.timeout_ms;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Ok(ToolExecutionOutput::ok_text("never"))
                    } else {
                        // 2000-byte multibyte UTF-8 output exceeding 1024-byte cap.
                        Ok(ToolExecutionOutput::ok_text("汉".repeat(700)))
                    }
                })
            }),
        });

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({
                "max_tool_output_bytes": 1024,
                "default_tool_timeout_ms": 40
            }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("heal", "go"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(*seen_timeout_ms.lock().unwrap(), Some(40));

        let snap = engine.get_session("heal").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);

        let tool_results: Vec<_> = snap
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult(tr) => Some(tr),
                _ => None,
            })
            .collect();
        assert_eq!(tool_results.len(), 4);
        let text_of = |i: usize| match &tool_results[i].content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => panic!("expected text"),
        };
        assert!(tool_results[0].is_error && text_of(0).contains("unknown tool"));
        assert!(tool_results[1].is_error && text_of(1).contains("invalid JSON arguments"));
        assert!(tool_results[2].is_error && text_of(2).starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX));
        assert!(!tool_results[3].is_error && text_of(3).contains("[truncated:"));
        assert!(text_of(3).len() < 1200);

        app.close().await;
    }
}

// ============================================================================
// 3. Complete StopReason Routing & Pi-Style Length Truncated Tool Recovery
// ============================================================================

#[tokio::test]
async fn t3_stop_reason_routing_and_length_truncated_tool_recovery() {
    // Case A: Compat gateway emits `finish_reason: "stop"` WITH a complete ToolCall -> executes!
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "echo", r#"{"v":1}"#)], "stop", 10, 5),
            openai_text_tape("compat ok", "stop", 20, 5),
        ]));
        let exec_count = Arc::new(AtomicUsize::new(0));
        let ec = Arc::clone(&exec_count);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("echo"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |_| {
                ec.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("echoed")) })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();
        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("compat-stop", "run"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2);
        assert_eq!(exec_count.load(Ordering::SeqCst), 1);
        assert_authoritative_history_invariants(
            &engine.get_session("compat-stop").await.unwrap().messages,
        );
        app.close().await;
    }

    // Case B: `StopReason::ToolUse` with ZERO tool calls -> Protocol error & Turn-1 rollback!
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "pretending to call tool",
            "tool_calls",
            10,
            5,
        )]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();
        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("empty-tu", "go"), None)
            .await
            .unwrap();
        let mut failed_err = None;
        while let Some(ev) = st.next().await {
            if let AgentEvent::RunFailed { error, result, .. } = ev.event {
                assert_eq!(result.status, RunStatus::Failed);
                assert_eq!(result.error.as_ref(), Some(&error));
                failed_err = Some(error);
            }
        }
        let failed_err = failed_err.expect("expected RunFailed event");
        assert_eq!(failed_err.kind, EngineErrorKind::ProviderError);
        assert_eq!(failed_err.provider_kind, Some(ProviderErrorKind::Protocol));
        // Turn-1 rollback left no orphan User message.
        assert!(engine
            .get_session("empty-tu")
            .await
            .unwrap()
            .messages
            .is_empty());
        app.close().await;
    }

    // Case C: `StopReason::Length` with mixed closed + incomplete ToolCall -> 0 tool executions,
    //         incomplete stripped, closed marked TOOL_NOT_STARTED, `<tool_call_truncated>` sent,
    //         auto-continues to Turn 2 and succeeds!
    {
        // Use OpenAI Responses API so one tool call can finish (`output_item.done` completed)
        // while a second tool call is truncated (`response.incomplete` -> `StopReason::Length`,
        // `incomplete: true`).
        let resp_turn1 = sse_tape_entry(&[
            "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_closed\",\"name\":\"write_file\",\"arguments\":\"{\\\"p\\\":\\\"a\\\"}\"}}\n\n".to_string(),
            "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_closed\",\"name\":\"write_file\",\"arguments\":\"{\\\"p\\\":\\\"a\\\"}\"}}\n\n".to_string(),
            "data: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_trunc\",\"name\":\"write_file\",\"arguments\":\"{\\\"p\\\":\\\"big\"}}\n\n".to_string(),
            "data: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n".to_string(),
        ]);
        let resp_turn2 = sse_tape_entry(&[
            "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"split succeeded\"}\n\n".to_string(),
            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n".to_string(),
        ]);
        let replay = Arc::new(TapeReplayTransport::new(vec![resp_turn1, resp_turn2]));
        let exec_count = Arc::new(AtomicUsize::new(0));
        let ec = Arc::clone(&exec_count);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("write_file"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |_| {
                ec.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("written")) })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            json!({
                "providers": {
                    "oai": { "api": "openai-responses", "base_url": "http://mock.local/v1" }
                },
                "models": {
                    "m": { "id": "gpt-4o", "provider": "oai" }
                },
                "default_model": "m"
            }),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("len-recover", "write big file"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2);
        assert_eq!(
            exec_count.load(Ordering::SeqCst),
            0,
            "Length-truncated turn must NOT execute any tools"
        );
        let snap = engine.get_session("len-recover").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        // Verify synthetic TOOL_NOT_STARTED for closed call + `<tool_call_truncated>` user feedback.
        let has_not_started = snap.messages.iter().any(|m| match m {
            Message::ToolResult(tr) => {
                tr.tool_call_id == "call_closed"
                    && tr.is_error
                    && matches!(&tr.content[0], UserContent::Text { text } if text.starts_with(TOOL_NOT_STARTED_PREFIX))
            }
            _ => false,
        });
        assert!(has_not_started, "messages={:?}", snap.messages);
        let has_trunc_notice = snap.messages.iter().any(|m| match m {
            Message::User { content, .. } => {
                matches!(&content[0], UserContent::Text { text } if text.contains("<tool_call_truncated>") && text.contains("write_file"))
            }
            _ => false,
        });
        assert!(has_trunc_notice, "messages={:?}", snap.messages);
        app.close().await;
    }

    // Case D: Third-party provider@1 closing EOF without Done/Error -> defensive Protocol failure.
    {
        struct PrematureEofProvider;
        impl ExternService for PrematureEofProvider {
            fn service(&self) -> &str {
                "provider"
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec!["stream".to_string()]
            }
            fn call(
                &self,
                _: CallContext,
                _: String,
                _: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                Box::pin(async { Ok(Config::Null) })
            }
            fn call_stream(
                &self,
                _: CallContext,
                _: String,
                _: Config,
                sink: StreamSink,
            ) -> BoxFuture<cordis::core::Result<()>> {
                Box::pin(async move {
                    // Close immediately with zero Done/Error event!
                    sink.close();
                    Ok(())
                })
            }
        }
        struct PrematureProviderPlugin;
        impl Plugin for PrematureProviderPlugin {
            fn name(&self) -> &str {
                "premature-provider"
            }
            fn provision(&self) -> Vec<String> {
                vec!["provider@1".to_string()]
            }
            fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<cordis::core::Result<()>> {
                Box::pin(async move {
                    let svc = Arc::new(PrematureEofProvider);
                    ctx.provide(
                        "provider@1",
                        Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                    )?;
                    Ok(())
                })
            }
        }
        let app = App::new();
        app.plugin(Arc::new(PrematureProviderPlugin), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();
        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("eof-prov", "hi"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Failed);
        assert!(engine
            .get_session("eof-prov")
            .await
            .unwrap()
            .messages
            .is_empty());
        app.close().await;
    }
}

// ============================================================================
// 4. Cancel `<turn_aborted>`, Three-State Tool Settlement, Rollback & Stream Drop
// ============================================================================

#[tokio::test]
async fn t4_cancel_turn_aborted_three_state_tools_turn1_vs_turn2_rollback_and_stream_drop() {
    // Case A: Mid-stream cancel -> upstream dropped promptly, `<turn_aborted>` appended, NO rollback.
    {
        struct HangTransport {
            started: Arc<tokio::sync::Notify>,
            dropped: Arc<AtomicBool>,
        }
        #[async_trait]
        impl HttpTransport for HangTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                struct DropFlag(Arc<AtomicBool>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _flag = DropFlag(Arc::clone(&self.dropped));
                self.started.notify_one();
                std::future::pending::<()>().await;
                unreachable!()
            }
        }
        let started = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(HangTransport {
                started: Arc::clone(&started),
                dropped: Arc::clone(&dropped),
            }))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("cancel-stream", "open a PR"), None)
            .await
            .unwrap();
        started.notified().await;
        assert!(engine.cancel("cancel-stream").unwrap().cancelled);

        let res = tokio::time::timeout(Duration::from_secs(2), st.result())
            .await
            .expect("cancel must settle promptly")
            .unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);
        // Wait briefly for upstream drop propagation.
        for _ in 0..50 {
            if dropped.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(dropped.load(Ordering::SeqCst));

        // Codex #9042/#9043 invariant: User input retained + `<turn_aborted>` appended!
        let snap = engine.get_session("cancel-stream").await.unwrap();
        assert!(!snap.is_running);
        assert_eq!(snap.messages.len(), 2);
        let Message::User { content, .. } = &snap.messages[1] else {
            panic!("expected <turn_aborted> user marker");
        };
        let UserContent::Text { text } = &content[0] else {
            panic!("expected text");
        };
        assert!(
            text.contains("<turn_aborted reason=\"cancelled\">"),
            "{text}"
        );
        app.close().await;
    }

    // Case B: Mid-tool cancel distinguishes completed vs TOOL_OUTCOME_UNKNOWN vs TOOL_NOT_STARTED.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
            &[
                ("t1", "fast_tool", "{}"),
                ("t2", "hang_tool", "{}"),
                ("t3", "after_tool", "{}"),
            ],
            "tool_calls",
            30,
            10,
        )]));
        let hang_started = Arc::new(tokio::sync::Notify::new());
        let hs = Arc::clone(&hang_started);
        let after_called = Arc::new(AtomicBool::new(false));
        let ac = Arc::clone(&after_called);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::serial(tool_def("fast_tool")),
                ToolSpec::serial(tool_def("hang_tool")),
                ToolSpec::serial(tool_def("after_tool")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let hs = Arc::clone(&hs);
                let ac = Arc::clone(&ac);
                Box::pin(async move {
                    match req.name.as_str() {
                        "fast_tool" => Ok(ToolExecutionOutput::ok_text("fast_ok")),
                        "hang_tool" => {
                            hs.notify_one();
                            std::future::pending::<()>().await;
                            unreachable!()
                        }
                        _ => {
                            ac.store(true, Ordering::SeqCst);
                            Ok(ToolExecutionOutput::ok_text("should never run"))
                        }
                    }
                })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();
        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("cancel-tools", "run 3"), None)
            .await
            .unwrap();
        hang_started.notified().await;
        engine.cancel("cancel-tools").unwrap();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);
        assert!(!after_called.load(Ordering::SeqCst));

        let snap = engine.get_session("cancel-tools").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let trs: Vec<_> = snap
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult(tr) => Some(tr),
                _ => None,
            })
            .collect();
        assert_eq!(trs.len(), 3);
        let t = |i: usize| match &trs[i].content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => panic!("expected text"),
        };
        assert!(!trs[0].is_error && t(0) == "fast_ok");
        assert!(trs[1].is_error && t(1).starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX));
        assert!(trs[2].is_error && t(2).starts_with(TOOL_NOT_STARTED_PREFIX));
        let last = snap.messages.last().unwrap();
        assert!(
            matches!(last, Message::User { content, .. } if matches!(&content[0], UserContent::Text { text } if text.contains("<turn_aborted"))),
            "last message must be <turn_aborted>: {last:?}"
        );
        app.close().await;
    }

    // Case C: Turn-1 failure rolls back User input; Turn-2 failure retains Turn-1 history.
    {
        let err_401 = TapeEntry {
            url: "http://mock.local/v1/chat/completions".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 401,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            chunks: vec![br#"{"error":{"message":"bad key"}}"#.to_vec()],
            send_error: None,
            stream_error: None,
        };
        let replay = Arc::new(TapeReplayTransport::new(vec![
            err_401.clone(),
            openai_tool_calls_tape(&[("c1", "ok_tool", "{}")], "tool_calls", 10, 5),
            err_401,
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("ok_tool"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("side-effect")) })),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        // Run 1 fails on Turn 1 -> rolled back cleanly.
        let r1 = engine
            .run(RunRequest::user_text("rb", "try 1"), None)
            .await
            .unwrap();
        assert_eq!(r1.status, RunStatus::Failed);
        assert!(engine.get_session("rb").await.unwrap().messages.is_empty());

        // Run 2 commits Turn 1 + tool, fails on Turn 2 -> Turn 1 retained!
        let r2 = engine
            .run(RunRequest::user_text("rb", "try 2"), None)
            .await
            .unwrap();
        assert_eq!(r2.status, RunStatus::Failed);
        let snap = engine.get_session("rb").await.unwrap();
        assert_eq!(snap.messages.len(), 3);
        assert_authoritative_history_invariants(&snap.messages);
        app.close().await;
    }

    // Case D: Consumer drops Cordis `AsyncStream` mid-run -> cancels upstream & releases session lock!
    {
        struct HangOnceThenOkTransport {
            first_started: Arc<tokio::sync::Notify>,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl HttpTransport for HangOnceThenOkTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    self.first_started.notify_one();
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                let frame = "data: {\"id\":\"c2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"second ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        frame.as_bytes(),
                    ))])),
                })
            }
        }

        let first_started = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                HangOnceThenOkTransport {
                    first_started: Arc::clone(&first_started),
                    calls: Arc::new(AtomicUsize::new(0)),
                },
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let mut st = app
            .root
            .call_iface_stream(
                "engine@1",
                1,
                "run",
                json!({
                    "session_id": "drop-stream",
                    "input": [{ "type": "text", "text": "first" }]
                }),
            )
            .unwrap();
        // Wait for RunStarted + upstream transport start, then drop AsyncStream abruptly.
        let ev0 = st.next().await.unwrap().unwrap();
        assert_eq!(ev0["v"], AGENT_EVENT_SCHEMA_VERSION);
        assert_eq!(ev0["seq"], 1);
        assert_eq!(ev0["session_id"], "drop-stream");
        assert_eq!(ev0["event"]["type"], "run_started");
        first_started.notified().await;
        drop(st);

        // Wait briefly for scoped loop task to release SessionRunGuard.
        let engine = EngineService::of(&app.root).unwrap();
        for _ in 0..50 {
            if !engine.get_session("drop-stream").await.unwrap().is_running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !engine.get_session("drop-stream").await.unwrap().is_running,
            "dropping AsyncStream must cancel run and release session lock"
        );
        // Subsequent run on same session succeeds cleanly!
        let r2 = engine
            .run(RunRequest::user_text("drop-stream", "second"), None)
            .await
            .unwrap();
        assert_eq!(r2.status, RunStatus::Completed);
        assert_eq!(r2.final_message.unwrap().text(), "second ok");
        app.close().await;
    }
}

// ============================================================================
// 5. Steer Three Timings, Bounded Queue, Late Steer & Unconsumed Return
// ============================================================================

#[tokio::test]
async fn t5_steer_three_timings_queue_bounds_late_steer_and_unconsumed_return() {
    // Case A + B: Steer during tool batch lets active segment finish, skips unstarted tool,
    //             injects steer, and completes on Turn 2; late steer after completion returns SessionNotFound.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[("c1", "step1", "{}"), ("c2", "step2", "{}")],
                "tool_calls",
                20,
                10,
            ),
            openai_text_tape("steered answer", "stop", 40, 10),
        ]));
        let step1_entered = Arc::new(tokio::sync::Notify::new());
        let step1_release = Arc::new(tokio::sync::Notify::new());
        let step2_called = Arc::new(AtomicBool::new(false));
        let e1 = Arc::clone(&step1_entered);
        let r1 = Arc::clone(&step1_release);
        let s2 = Arc::clone(&step2_called);

        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::serial(tool_def("step1")),
                ToolSpec::serial(tool_def("step2")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let e1 = Arc::clone(&e1);
                let r1 = Arc::clone(&r1);
                let s2 = Arc::clone(&s2);
                Box::pin(async move {
                    if req.name == "step1" {
                        e1.notify_one();
                        r1.notified().await;
                        Ok(ToolExecutionOutput::ok_text("step1_done"))
                    } else {
                        s2.store(true, Ordering::SeqCst);
                        Ok(ToolExecutionOutput::ok_text("step2_done"))
                    }
                })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "max_steer_queue": 2 }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("steer-batch", "start"), None)
            .await
            .unwrap();
        step1_entered.notified().await;

        // Enqueue 2 steers (hits capacity 2); 3rd steer must fail with QueueFull.
        let o1 = engine
            .steer(SteerRequest::user_text("steer-batch", "pivot 1"))
            .unwrap();
        assert_eq!(o1.queued, 1);
        let o2 = engine
            .steer(SteerRequest::user_text("steer-batch", "pivot 2"))
            .unwrap();
        assert_eq!(o2.queued, 2);
        let err_full = engine
            .steer(SteerRequest::user_text("steer-batch", "overflow"))
            .unwrap_err();
        assert_eq!(err_full.kind, EngineErrorKind::QueueFull);

        // Release step1 so it settles cleanly; step2 must be skipped.
        step1_release.notify_one();
        let mut saw_steer_applied = false;
        let mut final_res = None;
        while let Some(ev) = st.next().await {
            match ev.event {
                AgentEvent::SteerApplied { messages, .. } => {
                    assert_eq!(messages.len(), 2);
                    saw_steer_applied = true;
                }
                AgentEvent::RunCompleted { result } => final_res = Some(result),
                _ => {}
            }
        }
        assert!(saw_steer_applied);
        assert!(!step2_called.load(Ordering::SeqCst));
        let res = final_res.unwrap();
        assert_eq!(res.turns, 2);
        assert!(res.unconsumed_steers.is_empty());

        // Late steer after completion -> SessionNotFound.
        let late_err = engine
            .steer(SteerRequest::user_text("steer-batch", "too late"))
            .unwrap_err();
        assert_eq!(late_err.kind, EngineErrorKind::SessionNotFound);

        let snap = engine.get_session("steer-batch").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        app.close().await;
    }

    // Case C: Steer arriving during LLM stream before Stop keeps loop running into Turn 2;
    //         and cancelling a run with queued steers returns them verbatim in `unconsumed_steers`!
    {
        struct GatedStreamTransport {
            gate_notify: Arc<tokio::sync::Notify>,
            gate_release: Arc<tokio::sync::Notify>,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl HttpTransport for GatedStreamTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                if idx == 0 {
                    self.gate_notify.notify_one();
                    self.gate_release.notified().await;
                    let body = "data: {\"id\":\"t1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"turn1 stop\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                    Ok(HttpResponse {
                        status: 200,
                        headers: h,
                        body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                            body.as_bytes(),
                        ))])),
                    })
                } else if idx == 1 {
                    let body = "data: {\"id\":\"t2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"turn2 steered\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                    Ok(HttpResponse {
                        status: 200,
                        headers: h,
                        body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                            body.as_bytes(),
                        ))])),
                    })
                } else {
                    self.gate_notify.notify_one();
                    std::future::pending::<()>().await;
                    unreachable!()
                }
            }
        }

        let gate_notify = Arc::new(tokio::sync::Notify::new());
        let gate_release = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                GatedStreamTransport {
                    gate_notify: Arc::clone(&gate_notify),
                    gate_release: Arc::clone(&gate_release),
                    calls: Arc::new(AtomicUsize::new(0)),
                },
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        // Part 1: Steer arrives during Turn 1 before Stop -> Turn 2 executes seamlessly!
        let mut st = engine
            .run_stream(RunRequest::user_text("steer-stop", "q1"), None)
            .await
            .unwrap();
        gate_notify.notified().await;
        engine
            .steer(SteerRequest::user_text("steer-stop", "keep going"))
            .unwrap();
        gate_release.notify_one();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2);
        assert_eq!(res.final_message.unwrap().text(), "turn2 steered");

        // Part 2: Cancel while steers are queued -> returned verbatim in `unconsumed_steers`!
        let mut st2 = engine
            .run_stream(RunRequest::user_text("steer-stop", "q3"), None)
            .await
            .unwrap();
        gate_notify.notified().await;
        engine
            .steer(SteerRequest::user_text("steer-stop", "unsent draft"))
            .unwrap();
        engine.cancel("steer-stop").unwrap();
        let res2 = st2.result().await.unwrap();
        assert_eq!(res2.status, RunStatus::Cancelled);
        assert_eq!(
            res2.unconsumed_steers,
            vec![vec![UserContent::text("unsent draft")]]
        );
        app.close().await;
    }
}

// ============================================================================
// 6. Budgets, Dual-Face, TraceSink, Config Validation, Provider Reload & Close
// ============================================================================

#[tokio::test]
async fn t6_turn_budget_dual_face_trace_reload_and_app_close() {
    // Part A: `max_turns = 1` & `max_tool_calls = 1` reject batches pre-execution (0 side effects!).
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "side", "{}")], "tool_calls", 10, 5),
            openai_tool_calls_tape(
                &[("c1", "side", "{}"), ("c2", "side", "{}")],
                "tool_calls",
                10,
                5,
            ),
        ]));
        let exec_count = Arc::new(AtomicUsize::new(0));
        let ec = Arc::clone(&exec_count);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("side"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |_| {
                ec.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("ran")) })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req1 = RunRequest::user_text("b-turns", "go");
        req1.budget = Some(TurnBudget {
            max_turns: 1,
            max_tool_calls: 10,
            max_wall_time_ms: None,
        });
        let r1 = engine.run(req1, None).await.unwrap();
        assert_eq!(r1.status, RunStatus::BudgetExceeded);
        assert_eq!(r1.budget_reason, Some(BudgetExceededReason::MaxTurns));

        let mut req2 = RunRequest::user_text("b-tools", "go");
        req2.budget = Some(TurnBudget {
            max_turns: 5,
            max_tool_calls: 1,
            max_wall_time_ms: None,
        });
        let r2 = engine.run(req2, None).await.unwrap();
        assert_eq!(r2.status, RunStatus::BudgetExceeded);
        assert_eq!(r2.budget_reason, Some(BudgetExceededReason::MaxToolCalls));
        assert_eq!(
            exec_count.load(Ordering::SeqCst),
            0,
            "budget-exceeded batches must execute zero tools"
        );
        app.close().await;
    }

    // Part B: `max_wall_time_ms` hard deadline aborts slow tool & records `<turn_aborted>`.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
            &[("c1", "slow", "{}")],
            "tool_calls",
            10,
            5,
        )]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("slow"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(ToolExecutionOutput::ok_text("late"))
                })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req = RunRequest::user_text("b-wall", "go");
        req.budget = Some(TurnBudget {
            max_turns: 5,
            max_tool_calls: 5,
            max_wall_time_ms: Some(50),
        });
        let res = engine.run(req, None).await.unwrap();
        assert_eq!(res.status, RunStatus::BudgetExceeded);
        assert_eq!(res.budget_reason, Some(BudgetExceededReason::WallTime));
        let snap = engine.get_session("b-wall").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let last = snap.messages.last().unwrap();
        assert!(matches!(
            last,
            Message::User { content, .. } if matches!(&content[0], UserContent::Text { text } if text.contains("wall_time_budget_exceeded"))
        ));
        app.close().await;
    }

    // Part C: Dual-face JSON/Stream + TraceSink correlation_id + Plugin::validate +
    //         provider@1 reload behavior (default memory reset vs external SessionStore retention).
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_text_tape("hello trace", "stop", 10, 5),
            openai_text_tape("after reload", "stop", 15, 5),
        ]));
        let app = App::new();
        let traces = Arc::new(Mutex::new(Vec::new()));
        assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));

        // Validate rejects invalid EnginePluginConfig cleanly.
        let plugin_check = EnginePlugin::new();
        assert!(plugin_check
            .validate(json!({ "max_parallel_tools": 0, "default_budget": { "max_turns": 0 } }))
            .is_err());

        let prov_fiber = app
            .plugin(
                Arc::new(ProviderPlugin::with_transport(replay.clone())),
                provider_cfg_oai(),
            )
            .await
            .unwrap();
        let shared_store = Arc::new(InMemorySessionStore::new());
        let engine_fiber = app
            .plugin(
                Arc::new(EnginePlugin::new().with_session_store(shared_store)),
                Config::Null,
            )
            .await
            .unwrap();

        // Call via JSON ExternService value face inside `scope_correlation`.
        let val = scope_correlation("cid-engine-e2e", async {
            app.root
                .call_iface(
                    "engine@1",
                    1,
                    "run",
                    json!({
                        "session_id": "dual",
                        "input": [{ "type": "text", "text": "hi" }]
                    }),
                )
                .await
        })
        .await
        .unwrap();
        assert_eq!(val["status"], "completed");

        // Unknown field on wire `run` request AND direct `ExternService::call` unknown method
        // both return structured ADR 0004 `ErrorPayload`.
        let bad_schema = app
            .root
            .call_iface(
                "engine@1",
                1,
                "run",
                json!({
                    "session_id": "dual",
                    "input": [{ "type": "text", "text": "hi" }],
                    "unknown_field": 1
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(
            bad_schema
                .downcast_ref::<cordis::abi::ErrorPayload>()
                .expect("expected ErrorPayload")
                .code,
            "engine.bad_request"
        );
        let eng_svc = EngineService::of(&app.root).unwrap();
        let bad_method = eng_svc
            .call(CallContext::detached(None), "nope".to_string(), json!({}))
            .await
            .unwrap_err();
        assert_eq!(
            bad_method
                .downcast_ref::<cordis::abi::ErrorPayload>()
                .expect("expected ErrorPayload")
                .code,
            "engine.bad_request"
        );

        // Verify TraceSink captured BOTH `engine@1.run` and downstream `provider@1.stream` with correlation_id.
        tokio::time::sleep(Duration::from_millis(20)).await;
        {
            let recorded = traces.lock().unwrap();
            let eng_rec = recorded
                .iter()
                .find(|r| r.name.as_ref() == "engine@1.run")
                .expect("missing engine@1.run trace");
            assert_eq!(eng_rec.correlation_id.as_deref(), Some("cid-engine-e2e"));
            assert_eq!(eng_rec.outcome, Outcome::Ok);
            let prov_rec = recorded
                .iter()
                .find(|r| r.name.as_ref() == "provider@1.stream")
                .expect("missing downstream provider@1.stream trace");
            assert_eq!(prov_rec.correlation_id.as_deref(), Some("cid-engine-e2e"));
        }

        // Restarting provider@1 cascades restart to engine fiber, but external SessionStore retains history!
        prov_fiber.restart().await.unwrap();
        engine_fiber.settle().await;
        let snap_after = app
            .root
            .call_iface(
                "engine@1",
                1,
                "get_session",
                json!({ "session_id": "dual" }),
            )
            .await
            .unwrap();
        assert_eq!(snap_after["messages"].as_array().unwrap().len(), 2);

        // Reset session works cleanly when idle.
        app.root
            .call_iface(
                "engine@1",
                1,
                "reset_session",
                json!({ "session_id": "dual" }),
            )
            .await
            .unwrap();
        let snap_reset = app
            .root
            .call_iface(
                "engine@1",
                1,
                "get_session",
                json!({ "session_id": "dual" }),
            )
            .await
            .unwrap();
        assert!(snap_reset["messages"].as_array().unwrap().is_empty());

        app.close().await;
    }

    // Part D: Default InMemorySessionStore resets on provider@1 restart (verified Cordis contract)
    //         AND `App::close()` cancels & drains in-flight run cleanly.
    {
        struct SlowTransport(Arc<tokio::sync::Notify>, Arc<AtomicBool>);
        #[async_trait]
        impl HttpTransport for SlowTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                struct Mark(Arc<AtomicBool>);
                impl Drop for Mark {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _m = Mark(Arc::clone(&self.1));
                self.0.notify_one();
                std::future::pending::<()>().await;
                unreachable!()
            }
        }
        let started = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(SlowTransport(
                Arc::clone(&started),
                Arc::clone(&dropped),
            )))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("closing", "hang"), None)
            .await
            .unwrap();
        started.notified().await;
        // Closing App cancels and awaits the scoped engine run task deterministically.
        app.close().await;
        assert!(dropped.load(Ordering::SeqCst));
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);
    }
}

#[tokio::test]
async fn t6b_default_in_memory_store_clears_when_provider_restarts_and_session_busy_rejected() {
    let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
        "first msg",
        "stop",
        10,
        5,
    )]));
    let app = App::new();
    let prov_fiber = app
        .plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
    let engine_fiber = app
        .plugin(Arc::new(EnginePlugin::new()), Config::Null)
        .await
        .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
    engine
        .run(RunRequest::user_text("ephemeral", "hi"), None)
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_session("ephemeral")
            .await
            .unwrap()
            .messages
            .len(),
        2
    );

    // Restarting required dependency `provider@1` restarts engine fiber and clears default memory store.
    prov_fiber.restart().await.unwrap();
    engine_fiber.settle().await;
    let engine2 = EngineService::of(&app.root).unwrap();
    assert!(
        engine2
            .get_session("ephemeral")
            .await
            .unwrap()
            .messages
            .is_empty(),
        "default per-mount InMemorySessionStore resets across required-dependency restart"
    );

    // Verify default config values.
    let cfg = EnginePluginConfig::default();
    assert_eq!(cfg.default_budget.max_turns, 50);
    assert_eq!(cfg.default_budget.max_tool_calls, 200);
    app.close().await;

    // Verify `session_busy` rejection on concurrent `run` and `reset_session` while active.
    struct HoldTransport(Arc<tokio::sync::Notify>);
    #[async_trait]
    impl HttpTransport for HoldTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            self.0.notify_one();
            std::future::pending::<()>().await;
            unreachable!()
        }
    }
    let started = Arc::new(tokio::sync::Notify::new());
    let app2 = App::new();
    app2.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(HoldTransport(
            Arc::clone(&started),
        )))),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app2.plugin(Arc::new(EnginePlugin::new()), Config::Null)
        .await
        .unwrap();
    let eng = EngineService::of(&app2.root).unwrap();
    let _active_stream = eng
        .run_stream(RunRequest::user_text("busy-s", "first"), None)
        .await
        .unwrap();
    started.notified().await;
    assert_eq!(
        eng.run_stream(RunRequest::user_text("busy-s", "second"), None)
            .await
            .err()
            .expect("concurrent run must fail")
            .kind,
        EngineErrorKind::SessionBusy
    );
    assert_eq!(
        eng.reset_session("busy-s")
            .await
            .expect_err("reset while running must fail")
            .kind,
        EngineErrorKind::SessionBusy
    );
    app2.close().await;
}

// ============================================================================
// 7. Architectural Hardening Regressions (Deadlock, Bounds, Store, Split-Brain, Parity)
// ============================================================================

#[tokio::test]
async fn t7_hardening_slow_consumer_close_timeout_bounds_hanging_tools_store_errors_and_dynamic_caps(
) {
    // Case 1: Slow consumer + full bounded mpsc (capacity=2) + `App::close()` ->
    //         ZERO deadlock, terminal `RunCancelled` guaranteed, `result()` idempotent!
    {
        struct BurstThenHangTransport {
            burst_done: Arc<tokio::sync::Notify>,
        }
        #[async_trait]
        impl HttpTransport for BurstThenHangTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                let notify = Arc::clone(&self.burst_done);
                let body = futures_util::stream::unfold(0usize, move |idx| {
                    let notify = Arc::clone(&notify);
                    async move {
                        if idx < 8 {
                            let chunk = format!(
                                "data: {}\n\n",
                                json!({
                                    "id": "chatcmpl-burst",
                                    "choices": [{
                                        "index": 0,
                                        "delta": { "content": format!("tok-{idx} ") },
                                        "finish_reason": Value::Null
                                    }]
                                })
                            );
                            if idx == 4 {
                                notify.notify_one();
                            }
                            Some((Ok(Bytes::from(chunk)), idx + 1))
                        } else {
                            notify.notify_one();
                            std::future::pending::<()>().await;
                            None
                        }
                    }
                });
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(body),
                })
            }
        }

        let burst_done = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                BurstThenHangTransport {
                    burst_done: Arc::clone(&burst_done),
                },
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "event_channel_capacity": 2 }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        // Consumer deliberately does NOT poll `st.next()` so the 2-slot mpsc fills completely.
        let mut st = engine
            .run_stream(RunRequest::user_text("slow-close", "stream lots"), None)
            .await
            .unwrap();
        burst_done.notified().await;
        tokio::time::sleep(Duration::from_millis(40)).await;

        tokio::time::timeout(Duration::from_secs(2), app.close())
            .await
            .expect("App::close must never deadlock when mpsc event channel is full");

        let mut events = Vec::new();
        while let Some(ev) = st.next().await {
            events.push(ev);
        }
        assert!(
            matches!(
                events.last().map(|e| &e.event),
                Some(AgentEvent::RunCancelled { result, .. })
                    if result.status == RunStatus::Cancelled
            ),
            "terminal RunCancelled event must survive full mpsc channel; events={events:?}"
        );

        let r1 = st.result().await.unwrap();
        let r2 = st.result().await.unwrap();
        assert_eq!(r1.status, RunStatus::Cancelled);
        assert_eq!(r1, r2, "EngineEventStream::result() must be idempotent");
    }

    // Case 2: Extreme timeout values (`u64::MAX`) rejected upfront without `Instant + Duration` panic.
    {
        let plugin_check = EnginePlugin::new();
        assert!(plugin_check
            .validate(json!({ "default_tool_timeout_ms": u64::MAX }))
            .is_err());
        assert!(plugin_check
            .validate(json!({ "default_budget": { "max_wall_time_ms": u64::MAX } }))
            .is_err());

        let replay = Arc::new(TapeReplayTransport::new(vec![]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();
        let engine = EngineService::of(&app.root).unwrap();

        let mut req_wall = RunRequest::user_text("overflow-wall", "hi");
        req_wall.budget = Some(TurnBudget {
            max_wall_time_ms: Some(u64::MAX),
            ..TurnBudget::default()
        });
        assert_eq!(
            engine.run(req_wall, None).await.unwrap_err().kind,
            EngineErrorKind::BadRequest
        );

        let mut req_tool = RunRequest::user_text("overflow-tool", "hi");
        req_tool.tool_timeout_ms = Some(u64::MAX);
        assert_eq!(
            engine.run(req_tool, None).await.unwrap_err().kind,
            EngineErrorKind::BadRequest
        );
        app.close().await;
    }

    // Case 3: Hanging `tools@1::list` is interrupted promptly by BOTH `cancel` and `max_wall_time_ms`.
    {
        struct HangingListTools {
            entered: Arc<tokio::sync::Notify>,
        }
        impl ExternService for HangingListTools {
            fn service(&self) -> &str {
                "tools"
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec!["list".to_string(), "execute".to_string()]
            }
            fn call(
                &self,
                _ctx: CallContext,
                method: String,
                _args: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                let entered = Arc::clone(&self.entered);
                Box::pin(async move {
                    if method == "list" {
                        entered.notify_one();
                        std::future::pending::<()>().await;
                    }
                    Ok(Config::Null)
                })
            }
        }
        struct HangingListToolsPlugin {
            svc: Arc<HangingListTools>,
        }
        impl Plugin for HangingListToolsPlugin {
            fn name(&self) -> &str {
                "hanging-list-tools"
            }
            fn provision(&self) -> Vec<String> {
                vec![TOOLS_SERVICE_KEY.to_string()]
            }
            fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<cordis::core::Result<()>> {
                let svc = Arc::clone(&self.svc);
                Box::pin(async move {
                    ctx.provide(
                        TOOLS_SERVICE_KEY,
                        Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                    )?;
                    Ok(())
                })
            }
        }

        let entered = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                TapeReplayTransport::new(vec![]),
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(HangingListToolsPlugin {
                svc: Arc::new(HangingListTools {
                    entered: Arc::clone(&entered),
                }),
            }),
            Config::Null,
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();

        // 3a: Cancel interrupts hanging `tools@1::list`.
        let mut st = engine
            .run_stream(RunRequest::user_text("hang-list-cancel", "go"), None)
            .await
            .unwrap();
        entered.notified().await;
        assert!(engine.cancel("hang-list-cancel").unwrap().cancelled);
        let r_cancel = tokio::time::timeout(Duration::from_secs(2), st.result())
            .await
            .expect("cancel must interrupt hanging tools@1::list")
            .unwrap();
        assert_eq!(r_cancel.status, RunStatus::Cancelled);

        // 3b: `max_wall_time_ms` interrupts hanging `tools@1::list`.
        let mut req_wt = RunRequest::user_text("hang-list-wt", "go");
        req_wt.budget = Some(TurnBudget {
            max_wall_time_ms: Some(60),
            ..TurnBudget::default()
        });
        let r_wt = tokio::time::timeout(Duration::from_secs(2), engine.run(req_wt, None))
            .await
            .expect("wall_deadline must interrupt hanging tools@1::list")
            .unwrap();
        assert_eq!(r_wt.status, RunStatus::BudgetExceeded);
        assert_eq!(r_wt.budget_reason, Some(BudgetExceededReason::WallTime));
        app.close().await;
    }

    // Case 4: Failing `SessionStore::append()` propagates explicitly as `RunFailed` (never swallowed).
    {
        struct FailOnFirstAppendStore {
            inner: InMemorySessionStore,
            appends: AtomicUsize,
        }
        impl SessionStore for FailOnFirstAppendStore {
            fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
                self.inner.load(session_id)
            }
            fn append(
                &self,
                session_id: &str,
                expected_version: u64,
                delta: SessionAppend,
            ) -> BoxFuture<EngineResult<u64>> {
                let n = self.appends.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    return Box::pin(async {
                        Err(EngineError::new(
                            EngineErrorKind::ResourceExhausted,
                            "disk full on assistant commit",
                        ))
                    });
                }
                self.inner.append(session_id, expected_version, delta)
            }
            fn reset(&self, session_id: &str) -> BoxFuture<EngineResult<()>> {
                self.inner.reset(session_id)
            }
            fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
                self.inner.session_count()
            }
            fn contains(&self, session_id: &str) -> BoxFuture<EngineResult<bool>> {
                self.inner.contains(session_id)
            }
        }

        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "should fail on persist",
            "stop",
            10,
            5,
        )]));
        let store = Arc::new(FailOnFirstAppendStore {
            inner: InMemorySessionStore::new(),
            appends: AtomicUsize::new(0),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_session_store(store)),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("persist-fail", "hello"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Failed);
        let err = res
            .error
            .expect("RunResult.error must carry SessionStore failure");
        assert_eq!(err.kind, EngineErrorKind::ResourceExhausted);
        assert!(err.message.contains("disk full"), "{err:?}");
        // Turn-1 assistant never persisted, so Turn-1 input rolled back cleanly.
        assert!(engine
            .get_session("persist-fail")
            .await
            .unwrap()
            .messages
            .is_empty());
        app.close().await;
    }

    // Case 5: Dynamic `apply_config` raising `max_sessions` has zero split-brain with store.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_text_tape("ok 1", "stop", 5, 5),
            openai_text_tape("ok 2", "stop", 5, 5),
        ]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), json!({ "max_sessions": 1 }))
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        assert_eq!(
            engine
                .run(RunRequest::user_text("s1", "hi 1"), None)
                .await
                .unwrap()
                .status,
            RunStatus::Completed
        );
        assert_eq!(
            engine
                .run(RunRequest::user_text("s2", "hi 2"), None)
                .await
                .unwrap_err()
                .kind,
            EngineErrorKind::ResourceExhausted
        );

        engine
            .apply_config(EnginePluginConfig {
                max_sessions: 2,
                ..EnginePluginConfig::default()
            })
            .unwrap();

        let r2 = engine
            .run(RunRequest::user_text("s2", "hi 2"), None)
            .await
            .unwrap();
        assert_eq!(r2.status, RunStatus::Completed);
        assert_eq!(engine.get_session("s2").await.unwrap().messages.len(), 2);
        app.close().await;
    }

    // Case 6: JSON value-face `RunResult.error` preserves full `EngineError` + `provider_kind`.
    {
        let err_401 = TapeEntry {
            url: "http://mock.local/v1/chat/completions".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 401,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            chunks: vec![br#"{"error":{"message":"invalid api key"}}"#.to_vec()],
            send_error: None,
            stream_error: None,
        };
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                TapeReplayTransport::new(vec![err_401]),
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let val = app
            .root
            .call_iface(
                "engine@1",
                1,
                "run",
                json!({
                    "session_id": "val-err",
                    "input": [{ "type": "text", "text": "hi" }]
                }),
            )
            .await
            .unwrap();
        assert_eq!(val["status"], "failed");
        assert_eq!(val["error"]["kind"], "provider_error");
        assert_eq!(val["error"]["provider_kind"]["kind"], "auth");
        assert!(!val["error"]["message"].as_str().unwrap_or("").is_empty());
        app.close().await;
    }

    // Case 7: Direct `EngineService::with_ctx` on a custom non-root wrapper plugin works with
    //         `tools@1` when the wrapper statically declares `Plugin::optional_inject`, and post-mount
    //         `fiber.add_optional_inject` is hard-rejected by the sealed kernel.
    {
        struct DirectEnginePlugin;
        impl Plugin for DirectEnginePlugin {
            fn name(&self) -> &str {
                "direct-engine-wrapper"
            }
            fn inject(&self) -> Inject {
                Inject::of(&["provider@1"])
            }
            fn optional_inject(&self) -> Vec<String> {
                vec![TOOLS_SERVICE_KEY.to_string()]
            }
            fn provision(&self) -> Vec<String> {
                vec![ENGINE_SERVICE_KEY.to_string()]
            }
            fn apply(&self, ctx: Ctx, _cfg: Config) -> BoxFuture<cordis::core::Result<()>> {
                Box::pin(async move {
                    let svc = Arc::new(
                        EngineService::with_ctx(&ctx, EnginePluginConfig::default())
                            .map_err(|e| -> cordis::core::Error { Box::new(e) })?,
                    );
                    ctx.provide(
                        ENGINE_SERVICE_KEY,
                        Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                    )?;
                    Ok(())
                })
            }
        }

        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "ping", "{}")], "tool_calls", 10, 5),
            openai_text_tape("pong ok", "stop", 20, 5),
        ]));
        let exec_count = Arc::new(AtomicUsize::new(0));
        let ec = Arc::clone(&exec_count);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("ping"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |_| {
                ec.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("pong")) })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(DirectEnginePlugin), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("direct-ctx", "ping it"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(exec_count.load(Ordering::SeqCst), 1);
        app.close().await;
    }
}

// ============================================================================
// 8. New Base Three-Plane Integration (Declarative Optional Inject, Trace Codes, Cancel)
// ============================================================================

#[tokio::test]
async fn t8_new_base_three_planes_optional_inject_trace_codes_and_cooperative_cancel() {
    use std::any::TypeId;

    // Plane 1: Static pre-mount capability declarations + post-mount hard sealing.
    let eng_plugin = EnginePlugin::new();
    assert_eq!(
        eng_plugin.optional_inject(),
        vec![
            TOOLS_SERVICE_KEY.to_string(),
            cordis_agent_engine::SESSION_SERVICE_KEY.to_string(),
            APPROVAL_SERVICE_KEY.to_string(),
        ],
        "EnginePlugin must statically declare tools@1, session@1, and approval@1 in Plugin::optional_inject()"
    );
    assert_eq!(eng_plugin.version(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(
        ProviderPlugin::new().version(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        TypeId::of::<ErrorPayload>(),
        TypeId::of::<cordis::abi::ErrorPayload>(),
        "cordis::core::ErrorPayload and cordis::abi::ErrorPayload must be the exact same TypeId"
    );

    // Subprocess-like mock tool service: spawns a watcher on `call_ctx.cancel()` to simulate
    // killing a child process group whenever cooperative cancellation propagates.
    struct CancelAwareTools {
        entered: Arc<tokio::sync::Notify>,
        cancel_observed: Arc<AtomicBool>,
    }
    impl ExternService for CancelAwareTools {
        fn service(&self) -> &str {
            "tools"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["list".to_string(), "execute".to_string()]
        }
        fn trace_native_calls(&self) -> bool {
            true
        }
        fn call(
            &self,
            call_ctx: CallContext,
            method: String,
            _args: Config,
        ) -> BoxFuture<cordis::core::Result<Config>> {
            let entered = Arc::clone(&self.entered);
            let observed = Arc::clone(&self.cancel_observed);
            match method.as_str() {
                "list" => Box::pin(async move {
                    Ok(
                        serde_json::to_value(vec![ToolSpec::serial(tool_def("slow_bash"))])
                            .unwrap(),
                    )
                }),
                "execute" => Box::pin(async move {
                    let token = call_ctx.cancel().clone();
                    tokio::spawn(async move {
                        token.cancelled().await;
                        observed.store(true, Ordering::SeqCst);
                    });
                    entered.notify_one();
                    std::future::pending::<cordis::core::Result<Config>>().await
                }),
                other => {
                    let msg = format!("unknown tools@1 method `{other}`");
                    Box::pin(async move { Err(msg.into()) })
                }
            }
        }
    }
    struct CancelAwareToolsPlugin(Arc<CancelAwareTools>);
    impl Plugin for CancelAwareToolsPlugin {
        fn name(&self) -> &str {
            "cancel-aware-tools"
        }
        fn provision(&self) -> Vec<String> {
            vec![TOOLS_SERVICE_KEY.to_string()]
        }
        fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<cordis::core::Result<()>> {
            let svc = Arc::clone(&self.0);
            Box::pin(async move {
                ctx.provide(
                    TOOLS_SERVICE_KEY,
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    let replay = Arc::new(TapeReplayTransport::new(vec![
        // Run 1: pure chat before tools@1 is mounted
        openai_text_tape("pure chat ok", "stop", 10, 5),
        // Run 2: triggers tool, cancelled via `engine.cancel()`
        openai_tool_calls_tape(
            &[("tc-1", "slow_bash", r#"{"cmd":"sleep 60"}"#)],
            "tool_calls",
            10,
            5,
        ),
        // Run 3: triggers tool, cancelled via per-tool `tool_timeout_ms`
        openai_tool_calls_tape(
            &[("tc-2", "slow_bash", r#"{"cmd":"sleep 60"}"#)],
            "tool_calls",
            10,
            5,
        ),
        openai_text_tape("recovered after tool timeout", "stop", 10, 5),
        // Run 4: triggers tool, cancelled via `call_iface_with(..., CallOptions::with_cancel)`
        openai_tool_calls_tape(
            &[("tc-3", "slow_bash", r#"{"cmd":"sleep 60"}"#)],
            "tool_calls",
            10,
            5,
        ),
    ]));

    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    let engine_fiber = app
        .plugin(Arc::new(EnginePlugin::new()), Config::Null)
        .await
        .unwrap();

    // Sealed inject check: declared `tools@1` is present; post-mount mutation is hard-rejected.
    assert!(engine_fiber.declares_optional_inject(TOOLS_SERVICE_KEY));
    assert!(
        engine_fiber.add_optional_inject("secret@1").is_err(),
        "post-mount add_optional_inject must be hard-rejected by sealed kernel"
    );

    // Pure-chat works before `tools@1` is mounted.
    let engine = EngineService::of(&app.root).unwrap();
    let r1 = engine
        .run(RunRequest::user_text("p1-chat", "hello"), None)
        .await
        .unwrap();
    assert_eq!(r1.status, RunStatus::Completed);

    // Plane 2: T1 TraceSink preserves exact `engine.bad_request` code (not `"iface_error"`).
    let bad_err = app
        .root
        .call_iface(
            ENGINE_SERVICE_KEY,
            1,
            "run",
            json!({ "session_id": "", "input": [] }),
        )
        .await
        .unwrap_err();
    assert_eq!(
        bad_err.downcast_ref::<ErrorPayload>().unwrap().code,
        "engine.bad_request"
    );

    // Dynamically mount `tools@1` AFTER engine is active (zero engine remount).
    let entered = Arc::new(tokio::sync::Notify::new());
    let cancel_observed = Arc::new(AtomicBool::new(false));
    app.plugin(
        Arc::new(CancelAwareToolsPlugin(Arc::new(CancelAwareTools {
            entered: Arc::clone(&entered),
            cancel_observed: Arc::clone(&cancel_observed),
        }))),
        Config::Null,
    )
    .await
    .unwrap();

    // Plane 3a: `engine.cancel()` propagates `CallContext::cancel()` to in-flight `tools@1::execute`
    //           AND concurrent run on same session logs exact `engine.session_busy` in TraceSink.
    let mut st2 = engine
        .run_stream(RunRequest::user_text("p3-cancel", "run slow"), None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    let busy_err = app
        .root
        .call_iface(
            ENGINE_SERVICE_KEY,
            1,
            "run",
            json!({ "session_id": "p3-cancel", "input": [{ "type": "text", "text": "dup" }] }),
        )
        .await
        .unwrap_err();
    assert_eq!(
        busy_err.downcast_ref::<ErrorPayload>().unwrap().code,
        "engine.session_busy"
    );

    assert!(engine.cancel("p3-cancel").unwrap().cancelled);
    let r2 = tokio::time::timeout(Duration::from_secs(1), st2.result())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r2.status, RunStatus::Cancelled);
    for _ in 0..50 {
        if cancel_observed.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cancel_observed.load(Ordering::SeqCst),
        "tools@1::execute must observe CallContext::cancel() when engine.cancel() fires"
    );

    // Plane 3b: Per-tool `tool_timeout_ms` propagates `CallContext::cancel()` to `tools@1::execute`
    //           so subprocess cleanups run immediately on timeout.
    cancel_observed.store(false, Ordering::SeqCst);
    let mut req3 = RunRequest::user_text("p3-timeout", "run with timeout");
    req3.tool_timeout_ms = Some(60);
    let r3 = tokio::time::timeout(Duration::from_secs(2), engine.run(req3, None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r3.status, RunStatus::Completed);
    // Drain the `entered` permit from Plane 3b so Plane 3c waits for its own tool entry.
    entered.notified().await;
    for _ in 0..50 {
        if cancel_observed.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cancel_observed.load(Ordering::SeqCst),
        "tools@1::execute must observe CallContext::cancel() when tool_timeout_ms expires"
    );
    let snap3 = engine.get_session("p3-timeout").await.unwrap();
    assert!(snap3.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => tr.content.iter().any(|c| match c {
            UserContent::Text { text } => text.starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX),
            _ => false,
        }),
        _ => false,
    }));

    // Plane 3c: External `CallOptions::with_cancel` on `call_iface_with("engine@1", 1, "run", ...)`
    //           cancels the active run and cascades cancellation down into `tools@1::execute`.
    cancel_observed.store(false, Ordering::SeqCst);
    let pre_err = app
        .root
        .call_iface_with(
            ENGINE_SERVICE_KEY,
            1,
            "run",
            json!({ "session_id": "p3-pre", "input": [{ "type": "text", "text": "skip" }] }),
            CallOptions::new().with_cancel(CancelToken::already_cancelled()),
        )
        .await
        .unwrap_err();
    let pre_payload = pre_err.downcast_ref::<ErrorPayload>().unwrap();
    assert_eq!(pre_payload.code, "host_cancel");
    assert_eq!(pre_payload.certainty, "not_executed");
    assert!(engine
        .get_session("p3-pre")
        .await
        .unwrap()
        .messages
        .is_empty());

    let ext_tok = CancelToken::new();
    let root_for_call = app.root.clone();
    let ext_tok_in = ext_tok.clone();
    let call_task = tokio::spawn(async move {
        root_for_call
            .call_iface_with(
                ENGINE_SERVICE_KEY,
                1,
                "run",
                json!({
                    "session_id": "p3-wire-cancel",
                    "input": [{ "type": "text", "text": "wire cancel" }]
                }),
                CallOptions::new().with_cancel(ext_tok_in),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    ext_tok.cancel();
    let wire_val = tokio::time::timeout(Duration::from_secs(1), call_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(wire_val["status"], "cancelled");
    for _ in 0..50 {
        if cancel_observed.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cancel_observed.load(Ordering::SeqCst),
        "external CallOptions::with_cancel on engine@1::run must cascade to tools@1::execute"
    );
    let snap4 = engine.get_session("p3-wire-cancel").await.unwrap();
    assert!(!snap4.is_running);
    assert_authoritative_history_invariants(&snap4.messages);

    // Assert TraceSink captured exact structured codes (NOT flattened `"iface_error"`).
    let outcomes: Vec<(String, Outcome)> = traces
        .lock()
        .unwrap()
        .iter()
        .map(|r| (r.name.to_string(), r.outcome.clone()))
        .collect();
    assert!(
        outcomes.contains(&(
            "engine@1.run".to_string(),
            Outcome::Err("engine.bad_request".into())
        )),
        "expected exact engine.bad_request in TraceSink, got {outcomes:?}"
    );
    assert!(
        outcomes.contains(&(
            "engine@1.run".to_string(),
            Outcome::Err("engine.session_busy".into())
        )),
        "expected exact engine.session_busy in TraceSink, got {outcomes:?}"
    );

    app.close().await;
}

// ============================================================================
// 9. Phase-1 Review Regressions (IDs, tool_choice, Steers, Backpressure, Partial, Caps, Clock)
// ============================================================================

#[tokio::test]
async fn t9a_same_name_duplicate_and_empty_tool_call_ids_preserved_on_wire() {
    // Part 1: Same-name duplicate IDs within one turn AND repeated across turns over real
    //         ProviderPlugin — Turn 2 wire request must preserve ALL real tool results instead
    //         of triggering `transform_messages`'s "Ambiguous tool result" fallback!
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[
                    ("dup", "read_file", r#"{"k":"one"}"#),
                    ("dup", "read_file", r#"{"k":"two"}"#),
                ],
                "tool_calls",
                20,
                10,
            ),
            // Turn 2 repeats the same ID `"dup"` again to verify cross-turn deduplication.
            openai_tool_calls_tape(
                &[("dup", "read_file", r#"{"k":"three"}"#)],
                "tool_calls",
                30,
                10,
            ),
            openai_text_tape("all three received", "stop", 40, 10),
        ]));

        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::parallel(tool_def("read_file"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|req| {
                Box::pin(async move {
                    let k = req.arguments["k"].as_str().unwrap_or("");
                    Ok(ToolExecutionOutput::ok_text(format!("res:{k}")))
                })
            }),
        });

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("dup-same-name", "read all"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 3);

        let snap = engine.get_session("dup-same-name").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);

        // All committed ToolCall IDs across the entire session must be non-empty and unique.
        let mut seen_ids = std::collections::HashSet::new();
        for msg in &snap.messages {
            if let Message::Assistant(asst) = msg {
                for b in &asst.content {
                    if let ContentBlock::ToolCall { id, .. } = b {
                        assert!(!id.trim().is_empty(), "empty tool_call_id committed");
                        assert!(
                            seen_ids.insert(id.clone()),
                            "duplicate tool_call_id `{id}` committed in authoritative history"
                        );
                    }
                }
            }
        }
        assert_eq!(seen_ids.len(), 3);

        // Inspect Turn 2 & Turn 3 wire payloads sent to provider: zero "Ambiguous tool result"!
        let captured = replay.captured_requests();
        assert_eq!(captured.len(), 3);
        let turn3_body: Value = serde_json::from_str(&captured[2].2).unwrap();
        let tool_msgs: Vec<&Value> = turn3_body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["role"] == "tool")
            .collect();
        assert_eq!(tool_msgs.len(), 3);
        let contents: Vec<&str> = tool_msgs
            .iter()
            .map(|m| m["content"].as_str().unwrap())
            .collect();
        assert_eq!(contents, vec!["res:one", "res:two", "res:three"]);
        app.close().await;
    }

    // Part 2: Third-party provider@1 emitting empty/whitespace tool_call_id directly -> engine
    //         canonicalizes it before tool dispatch and history commit.
    {
        struct EmptyIdProvider {
            turns: Arc<AtomicUsize>,
        }
        impl ExternService for EmptyIdProvider {
            fn service(&self) -> &str {
                "provider"
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec!["stream".to_string()]
            }
            fn is_async_stream(&self) -> bool {
                true
            }
            fn call(
                &self,
                _ctx: CallContext,
                _method: String,
                _args: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                Box::pin(async { Ok(Config::Null) })
            }
            fn call_stream(
                &self,
                _ctx: CallContext,
                _method: String,
                _args: Config,
                sink: cordis::core::StreamSink,
            ) -> BoxFuture<cordis::core::Result<()>> {
                let n = self.turns.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let msg = if n == 0 {
                        cordis_agent_engine::AssistantMessage {
                            content: vec![ContentBlock::ToolCall {
                                id: "   ".to_string(),
                                name: "ping".to_string(),
                                arguments: json!({}),
                                raw_arguments: "{}".to_string(),
                                parse_error: None,
                                incomplete: false,
                            }],
                            api: cordis_agent_ir::Api::OpenAiCompletions,
                            provider: "mock".to_string(),
                            model: "mock".to_string(),
                            usage: cordis_agent_ir::Usage::default(),
                            stop_reason: StopReason::ToolUse,
                            error_message: None,
                            response_id: None,
                            timestamp: 1,
                        }
                    } else {
                        cordis_agent_engine::AssistantMessage {
                            content: vec![ContentBlock::Text {
                                text: "ok".to_string(),
                                phase: None,
                                item_id: None,
                                is_refusal: false,
                            }],
                            api: cordis_agent_ir::Api::OpenAiCompletions,
                            provider: "mock".to_string(),
                            model: "mock".to_string(),
                            usage: cordis_agent_ir::Usage::default(),
                            stop_reason: StopReason::Stop,
                            error_message: None,
                            response_id: None,
                            timestamp: 2,
                        }
                    };
                    let ev = AssistantMessageEvent::Done {
                        reason: msg.stop_reason,
                        message: msg,
                    };
                    let _ = sink.send(serde_json::to_value(ev).unwrap()).await;
                    sink.close();
                    Ok(())
                })
            }
        }
        struct EmptyIdProviderPlugin(Arc<EmptyIdProvider>);
        impl Plugin for EmptyIdProviderPlugin {
            fn name(&self) -> &str {
                "empty-id-provider"
            }
            fn provision(&self) -> Vec<String> {
                vec!["provider@1".to_string()]
            }
            fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<cordis::core::Result<()>> {
                let svc = Arc::clone(&self.0);
                Box::pin(async move {
                    ctx.provide(
                        "provider@1",
                        Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                    )?;
                    Ok(())
                })
            }
        }

        let seen_id = Arc::new(Mutex::new(String::new()));
        let seen_in = Arc::clone(&seen_id);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("ping"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let seen = Arc::clone(&seen_in);
                Box::pin(async move {
                    *seen.lock().unwrap() = req.tool_call_id;
                    Ok(ToolExecutionOutput::ok_text("pong"))
                })
            }),
        });

        let app = App::new();
        app.plugin(
            Arc::new(EmptyIdProviderPlugin(Arc::new(EmptyIdProvider {
                turns: Arc::new(AtomicUsize::new(0)),
            }))),
            Config::Null,
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("empty-id", "go"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        let dispatched_id = seen_id.lock().unwrap().clone();
        assert!(
            !dispatched_id.trim().is_empty(),
            "engine must synthesize non-empty tool_call_id before dispatch"
        );
        let snap = engine.get_session("empty-id").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        app.close().await;
    }
}

#[tokio::test]
async fn t9b_forced_tool_choice_relaxes_after_turn1_while_none_stays_frozen() {
    // Subcase 1: ToolChoice::Required & ToolChoice::Tool { name } apply on Turn 1, then relax to Auto.
    for forced_choice in [
        cordis_agent_engine::ToolChoice::Required,
        cordis_agent_engine::ToolChoice::Tool {
            name: "ping".to_string(),
        },
    ] {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "ping", "{}")], "tool_calls", 10, 5),
            openai_text_tape("finished cleanly", "stop", 20, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("ping"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("pong")) })),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req = RunRequest::user_text("tc-forced", "call tool once");
        req.tool_choice = Some(forced_choice.clone());
        let res = engine.run(req, None).await.unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2);

        let captured = replay.captured_requests();
        assert_eq!(captured.len(), 2);
        let t1_body: Value = serde_json::from_str(&captured[0].2).unwrap();
        let t2_body: Value = serde_json::from_str(&captured[1].2).unwrap();
        match forced_choice {
            cordis_agent_engine::ToolChoice::Required => {
                assert_eq!(t1_body["tool_choice"], "required");
            }
            cordis_agent_engine::ToolChoice::Tool { .. } => {
                assert_eq!(t1_body["tool_choice"]["function"]["name"], "ping");
            }
            _ => unreachable!(),
        }
        assert_eq!(
            t2_body["tool_choice"], "auto",
            "Turn 2 must relax forced tool_choice to auto to prevent infinite tool loops"
        );
        app.close().await;
    }

    // Subcase 2: ToolChoice::None remains frozen across steered Turn 2.
    {
        struct GateOneTransport {
            gate: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
            seen_choices: Arc<Mutex<Vec<Value>>>,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl HttpTransport for GateOneTransport {
            async fn send(&self, req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                let body_val: Value = serde_json::from_slice(&req.body).unwrap();
                self.seen_choices
                    .lock()
                    .unwrap()
                    .push(body_val["tool_choice"].clone());
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    self.gate.notify_one();
                    self.release.notified().await;
                }
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                let frame = "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        frame.as_bytes(),
                    ))])),
                })
            }
        }

        let gate = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let seen_choices = Arc::new(Mutex::new(Vec::new()));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("ping"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("pong")) })),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(GateOneTransport {
                gate: Arc::clone(&gate),
                release: Arc::clone(&release),
                seen_choices: Arc::clone(&seen_choices),
                calls: Arc::new(AtomicUsize::new(0)),
            }))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req = RunRequest::user_text("tc-none", "no tools");
        req.tool_choice = Some(cordis_agent_engine::ToolChoice::None);
        let mut st = engine.run_stream(req, None).await.unwrap();
        gate.notified().await;
        engine
            .steer(SteerRequest::user_text("tc-none", "follow up"))
            .unwrap();
        release.notify_one();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2);
        assert_eq!(
            *seen_choices.lock().unwrap(),
            vec![json!("none"), json!("none")]
        );
        app.close().await;
    }
}

#[tokio::test]
async fn t9c_steer_zero_loss_across_truncated_turn1_max_turns_stop_and_persist_error() {
    // Subcase 1 (P0-3): Turn 1 returns Length with ONLY an incomplete ToolCall (no text, no
    //                   complete call) while a steer arrives; Turn 2 fails with HTTP 401 ->
    //                   applied steer MUST NOT be rolled back and lost!
    {
        struct TruncateThenFailTransport {
            gate: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl HttpTransport for TruncateThenFailTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let mut h = BTreeMap::new();
                if idx == 0 {
                    self.gate.notify_one();
                    self.release.notified().await;
                    h.insert("content-type".to_string(), "text/event-stream".to_string());
                    let body = concat!(
                        "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"c_inc\",\"name\":\"write_file\",\"arguments\":\"{\\\"p\\\":\\\"big\"}}\n\n",
                        "data: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n",
                    );
                    Ok(HttpResponse {
                        status: 200,
                        headers: h,
                        body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                            body.as_bytes(),
                        ))])),
                    })
                } else {
                    h.insert("content-type".to_string(), "application/json".to_string());
                    Ok(HttpResponse {
                        status: 401,
                        headers: h,
                        body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                            br#"{"error":{"message":"turn 2 auth failure"}}"#,
                        ))])),
                    })
                }
            }
        }

        let gate = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                TruncateThenFailTransport {
                    gate: Arc::clone(&gate),
                    release: Arc::clone(&release),
                    calls: Arc::new(AtomicUsize::new(0)),
                },
            ))),
            json!({
                "providers": {
                    "oai": { "api": "openai-responses", "base_url": "http://mock.local/v1" }
                },
                "models": { "m": { "id": "gpt-4o", "provider": "oai" } },
                "default_model": "m"
            }),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("p0-3", "initial"), None)
            .await
            .unwrap();
        gate.notified().await;
        engine
            .steer(SteerRequest::user_text("p0-3", "important user correction"))
            .unwrap();
        release.notify_one();

        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Failed);
        let snap = engine.get_session("p0-3").await.unwrap();
        let has_steer_in_history = snap.messages.iter().any(|m| {
            matches!(
                m,
                Message::User { content, .. }
                    if matches!(&content[0], UserContent::Text { text } if text == "important user correction")
            )
        });
        assert!(
            has_steer_in_history,
            "applied steer after Turn-1 truncation must NOT be erased by Turn-2 failure: {:?}",
            snap.messages
        );
        app.close().await;
    }

    // Subcase 2 (Missed Bug #2): `max_turns = 1`, Turn 1 ends with Stop while a steer is queued ->
    //                            MUST finish as Completed(Stop) and return steer in unconsumed_steers!
    {
        struct GateStopTransport {
            gate: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }
        #[async_trait]
        impl HttpTransport for GateStopTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                self.gate.notify_one();
                self.release.notified().await;
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                let body = "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"turn1 final\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        body.as_bytes(),
                    ))])),
                })
            }
        }

        let gate = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                GateStopTransport {
                    gate: Arc::clone(&gate),
                    release: Arc::clone(&release),
                },
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req = RunRequest::user_text("max-turns-stop-steer", "hello");
        req.budget = Some(TurnBudget {
            max_turns: 1,
            max_tool_calls: 10,
            max_wall_time_ms: None,
        });
        let mut st = engine.run_stream(req, None).await.unwrap();
        gate.notified().await;
        engine
            .steer(SteerRequest::user_text(
                "max-turns-stop-steer",
                "next thought",
            ))
            .unwrap();
        release.notify_one();

        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.stop_reason, Some(StopReason::Stop));
        assert_eq!(res.turns, 1);
        assert_eq!(res.final_message.unwrap().text(), "turn1 final");
        assert_eq!(
            res.unconsumed_steers,
            vec![vec![UserContent::text("next thought")]],
            "queued steer at max_turns Stop must be returned verbatim in unconsumed_steers"
        );
        let snap = engine.get_session("max-turns-stop-steer").await.unwrap();
        assert_eq!(
            snap.messages.len(),
            2,
            "must not leave dangling unanswered steer User message in history"
        );
        app.close().await;
    }

    // Subcase 3 (Missed Bug #3): `apply_steers` fails on `store.save()` -> drained steers MUST
    //                            still be returned in `RunResult.unconsumed_steers`!
    {
        struct FailOnNthAppendStore {
            inner: InMemorySessionStore,
            appends: AtomicUsize,
            fail_on: usize,
        }
        impl SessionStore for FailOnNthAppendStore {
            fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
                self.inner.load(session_id)
            }
            fn append(
                &self,
                session_id: &str,
                expected_version: u64,
                delta: SessionAppend,
            ) -> BoxFuture<EngineResult<u64>> {
                let n = self.appends.fetch_add(1, Ordering::SeqCst) + 1;
                if n == self.fail_on {
                    return Box::pin(async {
                        Err(EngineError::protocol("disk full on steer persist"))
                    });
                }
                self.inner.append(session_id, expected_version, delta)
            }
            fn reset(&self, session_id: &str) -> BoxFuture<EngineResult<()>> {
                self.inner.reset(session_id)
            }
            fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
                self.inner.session_count()
            }
            fn contains(&self, session_id: &str) -> BoxFuture<EngineResult<bool>> {
                self.inner.contains(session_id)
            }
        }

        struct GateStopTransport {
            gate: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }
        #[async_trait]
        impl HttpTransport for GateStopTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                self.gate.notify_one();
                self.release.notified().await;
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                let body = "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"turn1\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        body.as_bytes(),
                    ))])),
                })
            }
        }

        let gate = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        // Append #1: Turn-1 [User, Assistant], Append #2: apply_steers -> fail!
        let store = Arc::new(FailOnNthAppendStore {
            inner: InMemorySessionStore::new(),
            appends: AtomicUsize::new(0),
            fail_on: 2,
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                GateStopTransport {
                    gate: Arc::clone(&gate),
                    release: Arc::clone(&release),
                },
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_session_store(store)),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("persist-steer-err", "hi"), None)
            .await
            .unwrap();
        gate.notified().await;
        engine
            .steer(SteerRequest::user_text(
                "persist-steer-err",
                "do not drop me",
            ))
            .unwrap();
        release.notify_one();

        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Failed);
        assert_eq!(
            res.unconsumed_steers,
            vec![vec![UserContent::text("do not drop me")]],
            "steers drained before a failed persist() must be returned in unconsumed_steers"
        );
        app.close().await;
    }
}

#[tokio::test]
async fn t9d_slow_event_consumer_does_not_starve_parallel_tools_or_misclassify_unstarted() {
    // Subcase 1 (P0-2): Consumer stalls for 120ms with event_channel_capacity=1 while 3 parallel
    //                   tools run (tool0 completes immediately and fills the channel; tools 1 & 2
    //                   take 40ms with a 90ms per-tool timeout). Because tools run on fiber-scoped
    //                   tasks, tools 1 & 2 finish inside 40ms with ZERO false timeouts!
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[
                    ("c0", "par", r#"{"ms":0}"#),
                    ("c1", "par", r#"{"ms":40}"#),
                    ("c2", "par", r#"{"ms":40}"#),
                ],
                "tool_calls",
                20,
                10,
            ),
            openai_text_tape("all parallel ok", "stop", 30, 10),
        ]));
        let started_count = Arc::new(AtomicUsize::new(0));
        let sc = Arc::clone(&started_count);
        let all_started = Arc::new(tokio::sync::Notify::new());
        let as_in = Arc::clone(&all_started);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::parallel(tool_def("par"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let sc = Arc::clone(&sc);
                let as_in = Arc::clone(&as_in);
                Box::pin(async move {
                    let ms = req.arguments["ms"].as_u64().unwrap_or(0);
                    if sc.fetch_add(1, Ordering::SeqCst) + 1 == 3 {
                        as_in.notify_one();
                    }
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    Ok(ToolExecutionOutput::ok_text(format!("done:{ms}")))
                })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({
                "event_channel_capacity": 1,
                "default_tool_timeout_ms": 110
            }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("backpressure-par", "go"), None)
            .await
            .unwrap();
        // Drain initial events until all 3 tools are spawned (each ToolCallStarted requires room).
        let mut saw_started = 0usize;
        while saw_started < 3 {
            if let Some(env) = st.next().await {
                if matches!(env.event, AgentEvent::ToolCallStarted { .. }) {
                    saw_started += 1;
                }
            }
        }
        all_started.notified().await;
        // Now stall consumer for 140ms (> 110ms per-tool timeout!): tool0 completes immediately
        // and blocks `emit(ToolCallFinished).await`, yet tools 1 & 2 must STILL complete inside
        // their own scoped tasks without timing out!
        tokio::time::sleep(Duration::from_millis(140)).await;

        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        let snap = engine.get_session("backpressure-par").await.unwrap();
        let trs: Vec<&ToolResultMessage> = snap
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult(tr) => Some(tr),
                _ => None,
            })
            .collect();
        assert_eq!(trs.len(), 3);
        assert!(
            trs.iter().all(|tr| !tr.is_error),
            "slow consumer must never cause false tool timeouts: {trs:?}"
        );
        app.close().await;
    }

    // Subcase 2 (Missed Bug #1): Cancel fires while parked on `emit(ToolCallStarted).await`
    //                            before tool dispatch -> tool is never executed and MUST be
    //                            classified as `[TOOL_NOT_STARTED]` (NOT `TOOL_OUTCOME_UNKNOWN`).
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
            &[("c1", "never_run", "{}")],
            "tool_calls",
            10,
            5,
        )]));
        let exec_count = Arc::new(AtomicUsize::new(0));
        let ec = Arc::clone(&exec_count);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("never_run"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |_| {
                ec.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("ran")) })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "event_channel_capacity": 1 }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("cancel-before-dispatch", "go"), None)
            .await
            .unwrap();
        // Pull events until `ModelEvent(Done)` so the loop enters `run_tool_phase` and parks on
        // `emit(ToolCallStarted)` (actually wait: leave channel full by NOT reading after Done!).
        loop {
            let ev = st.next().await.unwrap();
            if matches!(
                ev.event,
                AgentEvent::ModelEvent {
                    event: AssistantMessageEvent::ToolCallEnd { .. },
                    ..
                }
            ) {
                // Leave `Done` in the 1-slot mpsc so `emit(ToolCallStarted).await` parks!
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(exec_count.load(Ordering::SeqCst), 0);
        engine.cancel("cancel-before-dispatch").unwrap();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);
        assert_eq!(exec_count.load(Ordering::SeqCst), 0);

        let snap = engine.get_session("cancel-before-dispatch").await.unwrap();
        let tr = snap
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) => Some(tr),
                _ => None,
            })
            .expect("expected synthetic ToolResult");
        let UserContent::Text { text } = &tr.content[0] else {
            panic!("expected text");
        };
        assert!(
            text.starts_with(TOOL_NOT_STARTED_PREFIX),
            "unstarted tool cancelled during emit(ToolCallStarted) must be TOOL_NOT_STARTED, got: {text}"
        );
        app.close().await;
    }
}

#[tokio::test]
async fn t9e_mid_stream_cancel_preserves_accumulated_partial_and_early_run_started() {
    // Subcase 1 (P1-1): Mid-stream cancel preserves exact accumulated deltas without duplicating
    //                   the first chunk from `Start.partial`.
    {
        struct ChunkThenHangTransport {
            chunks_sent: Arc<tokio::sync::Notify>,
        }
        #[async_trait]
        impl HttpTransport for ChunkThenHangTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                let notify = Arc::clone(&self.chunks_sent);
                let pieces = ["Hello ", "world", "!"];
                let body = futures_util::stream::unfold(0usize, move |idx| {
                    let notify = Arc::clone(&notify);
                    async move {
                        if idx < pieces.len() {
                            let chunk = format!(
                                "data: {}\n\n",
                                json!({
                                    "id": "chatcmpl-partial",
                                    "choices": [{
                                        "index": 0,
                                        "delta": { "content": pieces[idx] },
                                        "finish_reason": Value::Null
                                    }]
                                })
                            );
                            Some((Ok(Bytes::from(chunk)), idx + 1))
                        } else {
                            notify.notify_one();
                            std::future::pending::<()>().await;
                            None
                        }
                    }
                });
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(body),
                })
            }
        }

        let chunks_sent = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                ChunkThenHangTransport {
                    chunks_sent: Arc::clone(&chunks_sent),
                },
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("partial-cancel", "stream"), None)
            .await
            .unwrap();
        // Wait until all 3 text deltas have arrived at the consumer.
        let mut received_text = String::new();
        while received_text.len() < "Hello world!".len() {
            if let Some(env) = st.next().await {
                if let AgentEvent::ModelEvent {
                    event: AssistantMessageEvent::TextDelta { delta, .. },
                    ..
                } = env.event
                {
                    received_text.push_str(&delta);
                }
            }
        }
        assert_eq!(received_text, "Hello world!");
        engine.cancel("partial-cancel").unwrap();

        let mut cancelled_partial = None;
        while let Some(ev) = st.next().await {
            if let AgentEvent::RunCancelled { partial, .. } = ev.event {
                cancelled_partial = partial;
            }
        }
        let partial = cancelled_partial.expect("RunCancelled must include accumulated partial");
        assert_eq!(
            partial.text(),
            "Hello world!",
            "accumulated partial must match exact deltas without duplicating chunk 0"
        );
        app.close().await;
    }

    // Subcase 2 (Early RunStarted): Store load failure still emits RunStarted before RunFailed.
    {
        struct AlwaysFailLoadStore;
        impl SessionStore for AlwaysFailLoadStore {
            fn load(&self, _session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
                Box::pin(async { Err(EngineError::protocol("corrupt store")) })
            }
            fn append(
                &self,
                _session_id: &str,
                _expected_version: u64,
                _delta: SessionAppend,
            ) -> BoxFuture<EngineResult<u64>> {
                Box::pin(async { Ok(1) })
            }
            fn reset(&self, _session_id: &str) -> BoxFuture<EngineResult<()>> {
                Box::pin(async { Ok(()) })
            }
            fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
                Box::pin(async { Ok(0) })
            }
            fn contains(&self, _session_id: &str) -> BoxFuture<EngineResult<bool>> {
                Box::pin(async { Ok(false) })
            }
        }

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                TapeReplayTransport::new(vec![]),
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_session_store(Arc::new(AlwaysFailLoadStore))),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("early-started", "hi"), None)
            .await
            .unwrap();
        let mut events = Vec::new();
        while let Some(ev) = st.next().await {
            events.push(ev);
        }
        assert_eq!(
            events.len(),
            2,
            "expected RunStarted + RunFailed: {events:?}"
        );
        assert_eq!(events[0].seq, 1);
        assert_eq!(events[1].seq, 2);
        assert!(matches!(events[0].event, AgentEvent::RunStarted { .. }));
        assert!(matches!(events[1].event, AgentEvent::RunFailed { .. }));
        app.close().await;
    }
}

#[tokio::test]
async fn t9f_head_tail_truncation_turn_cap_and_image_cap() {
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(
            &[
                ("c_small", "tool_out", r#"{"kind":"small"}"#),
                ("c_big1", "tool_out", r#"{"kind":"big1"}"#),
                ("c_big2", "tool_out", r#"{"kind":"big2"}"#),
                ("c_img", "tool_out", r#"{"kind":"img"}"#),
            ],
            "tool_calls",
            40,
            20,
        ),
        openai_text_tape("saw errors", "stop", 60, 10),
    ]));
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![ToolSpec::parallel(tool_def("tool_out"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(|req| {
            Box::pin(async move {
                match req.arguments["kind"].as_str().unwrap_or("") {
                    "small" => Ok(ToolExecutionOutput::ok_text("ok")),
                    "big1" => Ok(ToolExecutionOutput::ok_text(format!(
                        "HEAD_ONE_{}_TAIL_ERR_ONE",
                        "a".repeat(3000)
                    ))),
                    "big2" => Ok(ToolExecutionOutput::ok_text(format!(
                        "HEAD_TWO_{}_TAIL_ERR_TWO",
                        "b".repeat(3000)
                    ))),
                    "img" => Ok(ToolExecutionOutput {
                        content: vec![
                            UserContent::text("shot"),
                            UserContent::Image(cordis_agent_ir::ImageContent {
                                mime_type: "image/png".to_string(),
                                data: "Z".repeat(4096),
                                is_url: false,
                            }),
                        ],
                        is_error: false,
                    }),
                    _ => unreachable!(),
                }
            })
        }),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "max_tool_output_bytes": 1500,
            "max_turn_tool_output_bytes": 1200,
            "max_tool_image_bytes": 1024
        }),
    )
    .await
    .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
    let res = engine
        .run(RunRequest::user_text("caps", "run tools"), None)
        .await
        .unwrap();
    assert_eq!(res.status, RunStatus::Completed);

    let snap = engine.get_session("caps").await.unwrap();
    let trs: Vec<&ToolResultMessage> = snap
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(trs.len(), 4);

    let text_of = |tr: &ToolResultMessage| {
        tr.content
            .iter()
            .filter_map(|c| match c {
                UserContent::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("")
    };
    assert_eq!(text_of(trs[0]), "ok", "small output must stay intact");
    let big1 = text_of(trs[1]);
    let big2 = text_of(trs[2]);
    assert!(
        big1.starts_with("HEAD_ONE_")
            && big1.ends_with("TAIL_ERR_ONE")
            && big1.contains("[truncated:"),
        "big1 must retain head + tail: {big1}"
    );
    assert!(
        big2.starts_with("HEAD_TWO_")
            && big2.ends_with("TAIL_ERR_TWO")
            && big2.contains("[truncated:"),
        "big2 must retain head + tail: {big2}"
    );
    // Turn water-fill budget (~1200 bytes + truncation notices) stays far below 2 * 1500.
    assert!(
        big1.len() + big2.len() < 1400,
        "turn cap must water-fill oversized outputs: combined={}",
        big1.len() + big2.len()
    );
    assert!(
        trs[3]
            .content
            .iter()
            .all(|c| !matches!(c, UserContent::Image(_))),
        "oversized image must be omitted"
    );
    assert!(
        text_of(trs[3]).contains("[image omitted: 4096 bytes"),
        "omitted image must leave a deterministic notice: {}",
        text_of(trs[3])
    );
    app.close().await;
}

#[tokio::test(start_paused = true)]
async fn t9g_wall_time_budget_deterministic_under_paused_tokio_clock() {
    let real_start = std::time::Instant::now();
    let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
        &[("c1", "hang_tool", "{}")],
        "tool_calls",
        10,
        5,
    )]));
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![ToolSpec::serial(tool_def("hang_tool"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(|_| {
            Box::pin(async {
                std::future::pending::<()>().await;
                unreachable!()
            })
        }),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
        .await
        .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
    let mut req = RunRequest::user_text("paused-clock", "hang forever");
    // 30 virtual seconds — would take 30 real seconds if std::time::Instant were still mixed in!
    req.budget = Some(TurnBudget {
        max_turns: 5,
        max_tool_calls: 5,
        max_wall_time_ms: Some(30_000),
    });
    let res = engine.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::BudgetExceeded);
    assert_eq!(res.budget_reason, Some(BudgetExceededReason::WallTime));
    assert!(
        real_start.elapsed() < Duration::from_secs(2),
        "30s virtual wall_time budget must settle instantly under paused tokio clock (took {:?})",
        real_start.elapsed()
    );
    app.close().await;
}

// ============================================================================
// 10. Phase-2 Structural Evolution (Incremental Append + CAS, LRU Eviction, Cancel Grace)
// ============================================================================

#[tokio::test]
async fn t10a_session_store_incremental_append_and_cas_conflict_detection() {
    // Part 1: Verify O(delta) incremental `SessionStore::append` calls with monotonic CAS versions
    //         AND deferred Turn-1 commit (Turn-1 failure issues ZERO appends and ZERO resets).
    {
        struct RecordingStore {
            inner: InMemorySessionStore,
            appends: Arc<Mutex<Vec<(u64, usize, bool)>>>,
            resets: Arc<AtomicUsize>,
        }
        impl SessionStore for RecordingStore {
            fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
                self.inner.load(session_id)
            }
            fn append(
                &self,
                session_id: &str,
                expected_version: u64,
                delta: SessionAppend,
            ) -> BoxFuture<EngineResult<u64>> {
                self.appends.lock().unwrap().push((
                    expected_version,
                    delta.messages.len(),
                    delta.set_system_prompt.is_some(),
                ));
                self.inner.append(session_id, expected_version, delta)
            }
            fn reset(&self, session_id: &str) -> BoxFuture<EngineResult<()>> {
                self.resets.fetch_add(1, Ordering::SeqCst);
                self.inner.reset(session_id)
            }
            fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
                self.inner.session_count()
            }
            fn contains(&self, session_id: &str) -> BoxFuture<EngineResult<bool>> {
                self.inner.contains(session_id)
            }
        }

        let err_401 = TapeEntry {
            url: "http://mock.local/v1/chat/completions".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 401,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            chunks: vec![br#"{"error":{"message":"bad key"}}"#.to_vec()],
            send_error: None,
            stream_error: None,
        };
        let replay = Arc::new(TapeReplayTransport::new(vec![
            err_401,
            openai_tool_calls_tape(&[("c1", "ping", "{}")], "tool_calls", 10, 5),
            openai_text_tape("run1 done", "stop", 20, 5),
            openai_text_tape("run2 done", "stop", 30, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("ping"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("pong")) })),
        });
        let appends = Arc::new(Mutex::new(Vec::new()));
        let resets = Arc::new(AtomicUsize::new(0));
        let store = Arc::new(RecordingStore {
            inner: InMemorySessionStore::new(),
            appends: Arc::clone(&appends),
            resets: Arc::clone(&resets),
        });

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_session_store(store)),
            json!({ "default_system_prompt": "sys" }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();

        // Turn-1 failure must perform ZERO appends and ZERO resets (pure deferred append-only).
        let r_err = engine
            .run(RunRequest::user_text("inc-s", "fail first"), None)
            .await
            .unwrap();
        assert_eq!(r_err.status, RunStatus::Failed);
        assert!(appends.lock().unwrap().is_empty());
        assert_eq!(resets.load(Ordering::SeqCst), 0);

        // Run 1 (2 turns with 1 tool):
        //   append #1: expected_version=0, delta=2 ([User, Assistant(tool)]), set_system_prompt=true
        //   append #2: expected_version=1, delta=1 ([ToolResult]), set_system_prompt=false
        //   append #3: expected_version=2, delta=1 ([Assistant(stop)]), set_system_prompt=false
        let r1 = engine
            .run(RunRequest::user_text("inc-s", "call ping"), None)
            .await
            .unwrap();
        assert_eq!(r1.status, RunStatus::Completed);

        // Run 2 (1 turn):
        //   append #4: expected_version=3, delta=2 ([User, Assistant(stop)]), set_system_prompt=false
        let r2 = engine
            .run(RunRequest::user_text("inc-s", "follow up"), None)
            .await
            .unwrap();
        assert_eq!(r2.status, RunStatus::Completed);

        assert_eq!(
            *appends.lock().unwrap(),
            vec![
                (0, 2, true),
                (1, 1, false),
                (2, 1, false),
                (3, 2, false),
            ],
            "each append must only carry O(delta) new messages with strictly monotonic CAS versions"
        );
        assert_eq!(resets.load(Ordering::SeqCst), 0);
        assert_eq!(engine.get_session("inc-s").await.unwrap().messages.len(), 6);
        app.close().await;
    }

    // Part 2: Optimistic CAS conflict detection when an external writer mutates a shared store
    //         while an engine run is in flight -> fails closed with `SessionBusy` instead of
    //         silently overwriting the concurrent write!
    {
        struct GateTransport {
            entered: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }
        #[async_trait]
        impl HttpTransport for GateTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                self.entered.notify_one();
                self.release.notified().await;
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                let body = "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"stale writer\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        body.as_bytes(),
                    ))])),
                })
            }
        }

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let shared_store = Arc::new(InMemorySessionStore::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(GateTransport {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(
                EnginePlugin::new()
                    .with_session_store(Arc::clone(&shared_store) as Arc<dyn SessionStore>),
            ),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("cas-shared", "engine input"), None)
            .await
            .unwrap();
        entered.notified().await;

        // Simulate a concurrent external writer (e.g. second engine instance sharing store) committing v1.
        let v1 = shared_store
            .append(
                "cas-shared",
                0,
                SessionAppend {
                    set_system_prompt: None,
                    messages: vec![Message::user_text("external concurrent write")],
                    set_compaction: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(v1, 1);

        release.notify_one();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Failed);
        let err = res
            .error
            .expect("CAS conflict must surface structured error");
        assert_eq!(err.kind, EngineErrorKind::SessionBusy);
        assert!(
            err.message.contains("optimistic concurrency conflict"),
            "{err:?}"
        );
        // External write remained intact (never clobbered by stale writer).
        let snap = engine.get_session("cas-shared").await.unwrap();
        assert_eq!(snap.messages.len(), 1);
        app.close().await;
    }
}

#[tokio::test]
async fn t10b_session_lru_idle_eviction_protects_active_runs_and_handles_dynamic_cap() {
    struct HoldThirdTransport {
        calls: Arc<AtomicUsize>,
        hold_started: Arc<tokio::sync::Notify>,
    }
    #[async_trait]
    impl HttpTransport for HoldThirdTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if idx >= 3 {
                self.hold_started.notify_one();
                std::future::pending::<()>().await;
                unreachable!()
            }
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let body = format!(
                "data: {{\"id\":\"c{idx}\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"ok-{idx}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
            );
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(body))])),
            })
        }
    }

    let hold_started = Arc::new(tokio::sync::Notify::new());
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            HoldThirdTransport {
                calls: Arc::new(AtomicUsize::new(0)),
                hold_started: Arc::clone(&hold_started),
            },
        ))),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "max_sessions": 2,
            "session_eviction": "lru_idle"
        }),
    )
    .await
    .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
    // Create s1 then s2.
    assert_eq!(
        engine
            .run(RunRequest::user_text("s1", "hi 1"), None)
            .await
            .unwrap()
            .status,
        RunStatus::Completed
    );
    assert_eq!(
        engine
            .run(RunRequest::user_text("s2", "hi 2"), None)
            .await
            .unwrap()
            .status,
        RunStatus::Completed
    );
    // Touch s1 via get_session so s2 becomes the least-recently-used idle session!
    assert_eq!(engine.get_session("s1").await.unwrap().messages.len(), 2);

    // Create s3 -> must evict idle s2 while preserving more-recently-used s1!
    assert_eq!(
        engine
            .run(RunRequest::user_text("s3", "hi 3"), None)
            .await
            .unwrap()
            .status,
        RunStatus::Completed
    );
    assert_eq!(
        engine.get_session("s1").await.unwrap().messages.len(),
        2,
        "recently accessed s1 must survive LRU eviction"
    );
    assert!(
        engine.get_session("s2").await.unwrap().messages.is_empty(),
        "least-recently-used idle s2 must have been evicted"
    );
    assert_eq!(engine.get_session("s3").await.unwrap().messages.len(), 2);

    // Start active runs on BOTH s1 and s3 so ZERO idle sessions remain -> s4 MUST fail closed!
    let _st1 = engine
        .run_stream(RunRequest::user_text("s1", "hold 1"), None)
        .await
        .unwrap();
    hold_started.notified().await;
    let _st3 = engine
        .run_stream(RunRequest::user_text("s3", "hold 3"), None)
        .await
        .unwrap();
    hold_started.notified().await;
    let err_all_active = engine
        .run(RunRequest::user_text("s4", "no idle victim"), None)
        .await
        .unwrap_err();
    assert_eq!(
        err_all_active.kind,
        EngineErrorKind::ResourceExhausted,
        "active runs must never be evicted"
    );

    // Cancel active runs and switch eviction policy dynamically back to Reject -> next new
    // session must fail closed immediately without split-brain.
    engine.cancel_all();
    drop(_st1);
    drop(_st3);
    for _ in 0..50 {
        if !engine.get_session("s1").await.unwrap().is_running
            && !engine.get_session("s3").await.unwrap().is_running
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    engine
        .apply_config(EnginePluginConfig {
            max_sessions: 2,
            session_eviction: EvictionPolicy::Reject,
            ..EnginePluginConfig::default()
        })
        .unwrap();
    assert_eq!(
        engine
            .run(RunRequest::user_text("s5", "rejected"), None)
            .await
            .unwrap_err()
            .kind,
        EngineErrorKind::ResourceExhausted
    );
    app.close().await;
}

#[tokio::test]
async fn t10c_cancel_grace_period_waits_for_tool_cleanup_and_bounds_hung_tools() {
    // Subcase 1: Cooperative tool observes `call_ctx.cancel()`, runs 40ms async cleanup, and exits
    //            within `cancel_grace_ms = 500` -> cleanup is guaranteed COMPLETE before
    //            `st.result().await` returns and before `SessionRunGuard` is released!
    {
        struct GracefulCleanupTools {
            entered: Arc<tokio::sync::Notify>,
            cleanup_done: Arc<AtomicBool>,
        }
        impl ExternService for GracefulCleanupTools {
            fn service(&self) -> &str {
                "tools"
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec!["list".to_string(), "execute".to_string()]
            }
            fn call(
                &self,
                call_ctx: CallContext,
                method: String,
                _args: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                let entered = Arc::clone(&self.entered);
                let cleanup_done = Arc::clone(&self.cleanup_done);
                match method.as_str() {
                    "list" => Box::pin(async move {
                        Ok(
                            serde_json::to_value(vec![ToolSpec::serial(tool_def("subproc"))])
                                .unwrap(),
                        )
                    }),
                    "execute" => Box::pin(async move {
                        let cancel = call_ctx.cancel().clone();
                        entered.notify_one();
                        cancel.cancelled().await;
                        // Simulate SIGTERM + waitpid reaping child process group.
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        cleanup_done.store(true, Ordering::SeqCst);
                        Err("cancelled after graceful reap".into())
                    }),
                    other => {
                        let msg = format!("unknown {other}");
                        Box::pin(async move { Err(msg.into()) })
                    }
                }
            }
        }
        struct GracefulToolsPlugin(Arc<GracefulCleanupTools>);
        impl Plugin for GracefulToolsPlugin {
            fn name(&self) -> &str {
                "graceful-tools"
            }
            fn provision(&self) -> Vec<String> {
                vec![TOOLS_SERVICE_KEY.to_string()]
            }
            fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<cordis::core::Result<()>> {
                let svc = Arc::clone(&self.0);
                Box::pin(async move {
                    ctx.provide(
                        TOOLS_SERVICE_KEY,
                        Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                    )?;
                    Ok(())
                })
            }
        }

        let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
            &[("c1", "subproc", "{}")],
            "tool_calls",
            10,
            5,
        )]));
        let entered = Arc::new(tokio::sync::Notify::new());
        let cleanup_done = Arc::new(AtomicBool::new(false));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(GracefulToolsPlugin(Arc::new(GracefulCleanupTools {
                entered: Arc::clone(&entered),
                cleanup_done: Arc::clone(&cleanup_done),
            }))),
            Config::Null,
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "cancel_grace_ms": 500 }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("grace-ok", "run subproc"), None)
            .await
            .unwrap();
        entered.notified().await;
        engine.cancel("grace-ok").unwrap();

        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);
        // Zero polling sleep: cleanup MUST ALREADY be finished before run settled!
        assert!(
            cleanup_done.load(Ordering::SeqCst),
            "engine must wait within cancel_grace_ms for cooperative tool cleanup before releasing session"
        );
        let snap = engine.get_session("grace-ok").await.unwrap();
        assert!(!snap.is_running);
        assert_authoritative_history_invariants(&snap.messages);
        app.close().await;
    }

    // Subcase 2: Completely hung tool ignoring cancel is bounded by `cancel_grace_ms = 60` and
    //            never hangs cancellation.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
            &[("c1", "hung", "{}")],
            "tool_calls",
            10,
            5,
        )]));
        let entered = Arc::new(tokio::sync::Notify::new());
        let en = Arc::clone(&entered);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("hung"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |_| {
                let en = Arc::clone(&en);
                Box::pin(async move {
                    en.notify_one();
                    std::future::pending::<()>().await;
                    unreachable!()
                })
            }),
        });

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "cancel_grace_ms": 60 }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("grace-hung", "hang"), None)
            .await
            .unwrap();
        entered.notified().await;
        let t0 = std::time::Instant::now();
        engine.cancel("grace-hung").unwrap();
        let res = tokio::time::timeout(Duration::from_secs(1), st.result())
            .await
            .expect("hung tool must be bounded by cancel_grace_ms")
            .unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);
        assert!(t0.elapsed() >= Duration::from_millis(45));
        assert!(t0.elapsed() < Duration::from_millis(600));
        let snap = engine.get_session("grace-hung").await.unwrap();
        assert!(!snap.is_running);
        assert_authoritative_history_invariants(&snap.messages);
        app.close().await;
    }
}

// ============================================================================
// 11. ADR 0002 Step A Contracts (Event Envelope, Lossless Coalescing, Resume)
// ============================================================================

#[tokio::test]
async fn t11_event_envelope_seq_coalescing_and_resume_without_duplicate_tools() {
    // Part 1: Lossless hot TextDelta coalescing under slow consumer (cap=2) + monotonic seq +
    //         envelope wire schema on both T1 and T2 JSON stream faces.
    {
        struct BurstStreamTransport {
            all_sent: Arc<tokio::sync::Notify>,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl HttpTransport for BurstStreamTransport {
            async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/event-stream".to_string());
                if idx == 0 {
                    let all_sent = Arc::clone(&self.all_sent);
                    let mut chunks: Vec<Bytes> = (0..20)
                        .map(|i| {
                            let frame = format!(
                                "data: {}\n\n",
                                json!({
                                    "id": "chatcmpl-coalesce",
                                    "choices": [{
                                        "index": 0,
                                        "delta": { "content": format!("c{i:02}|") },
                                        "finish_reason": Value::Null
                                    }]
                                })
                            );
                            Bytes::from(frame)
                        })
                        .collect();
                    chunks.push(Bytes::from(format!(
                        "data: {}\n\ndata: [DONE]\n\n",
                        json!({
                            "id": "chatcmpl-coalesce",
                            "choices": [{
                                "index": 0,
                                "delta": {},
                                "finish_reason": "stop"
                            }]
                        })
                    )));
                    let body =
                        futures_util::stream::unfold((chunks, 0usize), move |(chunks, i)| {
                            let all_sent = Arc::clone(&all_sent);
                            async move {
                                if i < chunks.len() {
                                    if i == 19 {
                                        all_sent.notify_one();
                                    }
                                    let item = chunks[i].clone();
                                    Some((Ok(item), (chunks, i + 1)))
                                } else {
                                    None
                                }
                            }
                        });
                    Ok(HttpResponse {
                        status: 200,
                        headers: h,
                        body: Box::pin(body),
                    })
                } else {
                    let frame = "data: {\"id\":\"c2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"wire ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                    Ok(HttpResponse {
                        status: 200,
                        headers: h,
                        body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                            frame.as_bytes(),
                        ))])),
                    })
                }
            }
        }

        let all_sent = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                BurstStreamTransport {
                    all_sent: Arc::clone(&all_sent),
                    calls: Arc::new(AtomicUsize::new(0)),
                },
            ))),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(
                EnginePlugin::new()
                    .with_clock(Arc::new(SteppingClock::new(5_000)))
                    .with_run_id_generator(Arc::new(AtomicRunIdGenerator::new())),
            ),
            json!({ "event_channel_capacity": 2 }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("coalesce-s", "burst"), None)
            .await
            .unwrap();

        // Wait until all 20 chunks have been streamed into EventSink while consumer hasn't read
        // a single event yet -> mpsc (cap=2) is saturated so deltas MUST coalesce losslessly!
        all_sent.notified().await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut envelopes: Vec<AgentEventEnvelope> = Vec::new();
        while let Some(env) = st.next().await {
            envelopes.push(env);
        }
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.event_seq_start, 1);
        assert_eq!(res.event_seq_end, envelopes.last().unwrap().seq);

        let mut prev_seq = 0u64;
        let mut text_delta_events = 0usize;
        let mut combined_text = String::new();
        for env in &envelopes {
            assert_eq!(env.v, AGENT_EVENT_SCHEMA_VERSION);
            assert!(
                env.seq > prev_seq,
                "envelope seq must be strictly monotonic: prev={prev_seq}, cur={}",
                env.seq
            );
            prev_seq = env.seq;
            assert_eq!(env.session_id, "coalesce-s");
            assert_eq!(env.run_id, "run-1");
            assert!(env.ts_ms >= 5_000);
            if let AgentEvent::ModelEvent {
                event: AssistantMessageEvent::TextDelta { delta, .. },
                ..
            } = &env.event
            {
                text_delta_events += 1;
                combined_text.push_str(delta);
            }
        }
        let expected_full: String = (0..20).map(|i| format!("c{i:02}|")).collect();
        assert_eq!(
            combined_text, expected_full,
            "lossless coalescing must preserve every single character"
        );
        assert!(
            text_delta_events < 20,
            "saturated cap=2 channel should coalesce 20 hot deltas into fewer envelopes (got {text_delta_events})"
        );

        // Also verify T2 JSON stream face emits full versioned AgentEventEnvelope JSON.
        let mut wire_st = app
            .root
            .call_iface_stream(
                ENGINE_SERVICE_KEY,
                1,
                "run",
                json!({
                    "session_id": "wire-env",
                    "input": [{ "type": "text", "text": "hi" }]
                }),
            )
            .unwrap();
        let mut wire_seqs = Vec::new();
        let mut saw_wire_completed = false;
        while let Some(item) = wire_st.next().await.unwrap() {
            assert_eq!(item["v"], AGENT_EVENT_SCHEMA_VERSION);
            assert_eq!(item["session_id"], "wire-env");
            assert_eq!(item["run_id"], "run-2");
            wire_seqs.push(item["seq"].as_u64().unwrap());
            if item["event"]["type"] == "run_completed" {
                saw_wire_completed = true;
                assert_eq!(item["event"]["result"]["event_seq_start"], 1);
                assert_eq!(item["event"]["result"]["event_seq_end"], item["seq"]);
            }
        }
        assert!(saw_wire_completed);
        assert!(wire_seqs.windows(2).all(|w| w[0] < w[1]));
        app.close().await;
    }

    // Part 2: `RunRequest::resume` on empty session fails closed; resuming after mid-tool cancel
    //         continues from `<turn_aborted>` + persisted tool results without re-executing tools.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[("c1", "step1", "{}"), ("c2", "step2_hang", "{}")],
                "tool_calls",
                20,
                10,
            ),
            openai_text_tape("resumed cleanly without repeating step1", "stop", 40, 10),
        ]));
        let step1_runs = Arc::new(AtomicUsize::new(0));
        let s1 = Arc::clone(&step1_runs);
        let step2_entered = Arc::new(tokio::sync::Notify::new());
        let s2 = Arc::clone(&step2_entered);
        let read_only_spec = ToolSpec::read_only_parallel(tool_def("step1"));
        assert!(read_only_spec.read_only && read_only_spec.parallel_safe);

        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::serial(tool_def("step1")).with_read_only(true),
                ToolSpec::serial(tool_def("step2_hang")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let s1 = Arc::clone(&s1);
                let s2 = Arc::clone(&s2);
                Box::pin(async move {
                    if req.name == "step1" {
                        s1.fetch_add(1, Ordering::SeqCst);
                        Ok(ToolExecutionOutput::ok_text("step1_done"))
                    } else {
                        s2.notify_one();
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                })
            }),
        });

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();

        // Resuming a brand-new empty session fails closed with BadRequest.
        let empty_res = engine
            .run(RunRequest::resume("empty-resume"), None)
            .await
            .unwrap();
        assert_eq!(empty_res.status, RunStatus::Failed);
        assert_eq!(empty_res.error.unwrap().kind, EngineErrorKind::BadRequest);
        assert!(engine
            .get_session("empty-resume")
            .await
            .unwrap()
            .messages
            .is_empty());

        // Start Run 1, let step1 complete and step2 hang, then cancel.
        let mut st = engine
            .run_stream(RunRequest::user_text("resume-sess", "do two steps"), None)
            .await
            .unwrap();
        step2_entered.notified().await;
        engine.cancel("resume-sess").unwrap();
        let r1 = st.result().await.unwrap();
        assert_eq!(r1.status, RunStatus::Cancelled);
        assert_eq!(step1_runs.load(Ordering::SeqCst), 1);

        let snap_before = engine.get_session("resume-sess").await.unwrap();
        let len_before = snap_before.messages.len();
        assert_authoritative_history_invariants(&snap_before.messages);

        // Resume with empty input + optional correlation IDs.
        let mut resume_req = RunRequest::resume("resume-sess");
        resume_req.client_run_id = Some("client-resume-1".to_string());
        resume_req.parent_run_id = Some("parent-run-0".to_string());
        let r2 = engine.run(resume_req, None).await.unwrap();
        assert_eq!(r2.status, RunStatus::Completed);
        assert_eq!(
            r2.final_message.unwrap().text(),
            "resumed cleanly without repeating step1"
        );
        assert_eq!(
            step1_runs.load(Ordering::SeqCst),
            1,
            "resumed run must NOT re-execute already-committed step1"
        );

        let snap_after = engine.get_session("resume-sess").await.unwrap();
        assert_eq!(
            snap_after.messages.len(),
            len_before + 1,
            "resume must append only the new Assistant turn without an empty User message"
        );
        assert_authoritative_history_invariants(&snap_after.messages);
        app.close().await;
    }
}

// ============================================================================
// 12. ADR 0002 Step C-1 Policy Plane (ContextPolicy, ToolPolicy, RunObserver)
// ============================================================================

#[tokio::test]
async fn t12a_context_policy_pruning_summarization_and_overflow_retry() {
    // Subcase 1: Deterministic pruning + hard compaction keep wire context bounded under large
    //            accumulated tool outputs while leaving authoritative session history intact.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "big_read", r#"{"f":"a"}"#)], "tool_calls", 10, 5),
            openai_tool_calls_tape(&[("c2", "big_read", r#"{"f":"b"}"#)], "tool_calls", 10, 5),
            openai_tool_calls_tape(&[("c3", "big_read", r#"{"f":"c"}"#)], "tool_calls", 10, 5),
            openai_text_tape("pruned and completed", "stop", 10, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("big_read"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|req| {
                Box::pin(async move {
                    let f = req.arguments["f"].as_str().unwrap_or("x");
                    Ok(ToolExecutionOutput::ok_text(format!(
                        "FILE_{f}_{}",
                        "z".repeat(4000)
                    )))
                })
            }),
        });

        let policy = Arc::new(DefaultContextPolicy::new(ContextPolicyConfig {
            soft_prune_tokens: 1200,
            hard_compact_tokens: 2400,
            keep_recent_tool_results: 1,
            keep_recent_messages: 3,
            folded_result_min_bytes: 256,
            max_overflow_retries: 2,
        }));

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_context_policy(policy)),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("ctx-prune", "read 3 big files"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 4);

        // Turn 4 wire payload must have pruned/compacted older results, keeping payload compact!
        let captured = replay.captured_requests();
        assert_eq!(captured.len(), 4);
        assert!(
            captured[3]
                .2
                .contains("[pruned old tool_result for `big_read`")
                || captured[3].2.contains("<context_summary"),
            "final turn wire payload must reflect pruning/compaction: {}",
            captured[3].2
        );
        // Authoritative session history still holds ALL 3 full tool outputs verbatim!
        let snap = engine.get_session("ctx-prune").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let full_trs: Vec<usize> = snap
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult(tr) => match &tr.content[0] {
                    UserContent::Text { text } => Some(text.len()),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(full_trs.len(), 3);
        assert!(full_trs.iter().all(|&len| len > 4000));
        app.close().await;
    }

    // Subcase 2: HTTP 400 `ContextLengthExceeded` triggers `ProviderContextSummarizer`
    //            (`provider@1::complete`) + strictly smaller retry on the SAME turn without
    //            double-counting turns, and stays compacted on subsequent turns.
    {
        let overflow_400 = TapeEntry {
            url: "http://mock.local/v1/chat/completions".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 400,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            chunks: vec![
                br#"{"error":{"code":"context_length_exceeded","message":"This model's maximum context length is 4096 tokens"}}"#
                    .to_vec(),
            ],
            send_error: None,
            stream_error: None,
        };
        let replay = Arc::new(TapeReplayTransport::new(vec![
            // Turn 1: calls tool with big output
            openai_tool_calls_tape(&[("c1", "big_tool", "{}")], "tool_calls", 20, 10),
            // Turn 2 attempt 0: provider rejects with ContextLengthExceeded!
            overflow_400.clone(),
            // Summarizer call (`provider@1::complete`) produces concise LLM summary!
            openai_text_tape("Summary: user ran big_tool successfully.", "stop", 10, 8),
            // Turn 2 retry attempt 1: succeeds with compacted context!
            openai_text_tape("recovered after overflow compaction", "stop", 15, 10),
            // Separate unshrinkable single-message run: hits overflow, cannot shrink -> fails cleanly
            overflow_400,
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("big_tool"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| {
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("X".repeat(6000))) })
            }),
        });

        let policy = Arc::new(
            DefaultContextPolicy::default()
                .with_summarizer(Arc::new(ProviderContextSummarizer::new(None))),
        );
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_context_policy(policy)),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(
                RunRequest::user_text("overflow-ok", "analyze big output"),
                None,
            )
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2, "overflow retry must NOT double-count turns");
        assert_eq!(
            res.final_message.unwrap().text(),
            "recovered after overflow compaction"
        );

        let captured = replay.captured_requests();
        // Requests: [0]=Turn1, [1]=Turn2(400), [2]=Summarizer(complete), [3]=Turn2(retry compacted)
        assert_eq!(captured.len(), 4);
        assert!(
            captured[3].2.len() < captured[1].2.len(),
            "retried request must be strictly smaller than overflowed request ({} vs {})",
            captured[3].2.len(),
            captured[1].2.len()
        );
        assert!(
            captured[3]
                .2
                .contains("Summary: user ran big_tool successfully."),
            "retried request must include LLM summary: {}",
            captured[3].2
        );

        // Unshrinkable tiny prompt hitting ContextLengthExceeded fails closed (zero infinite loop).
        let fail_res = engine
            .run(RunRequest::user_text("overflow-tiny", "hi"), None)
            .await
            .unwrap();
        assert_eq!(fail_res.status, RunStatus::Failed);
        assert_eq!(
            fail_res.error.unwrap().provider_kind,
            Some(ProviderErrorKind::ContextLengthExceeded)
        );
        app.close().await;
    }
}

#[tokio::test]
async fn t12b_tool_policy_fail_closed_approval_doom_loop_and_spill() {
    // Subcase 1: Fail-closed approval gating without ApprovalProvider vs with ApprovalProvider,
    //            plus AllowWithArgs rewriting.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[
                    ("c_ro", "read_file", r#"{"p":"a"}"#),
                    ("c_wr", "edit_file", r#"{"p":"a"}"#),
                ],
                "tool_calls",
                20,
                10,
            ),
            openai_text_tape("handled denied write", "stop", 20, 10),
        ]));
        let executed = Arc::new(Mutex::new(Vec::<String>::new()));
        let ex = Arc::clone(&executed);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("read_file")),
                ToolSpec::serial(tool_def("edit_file")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let ex = Arc::clone(&ex);
                Box::pin(async move {
                    ex.lock().unwrap().push(req.name.clone());
                    Ok(ToolExecutionOutput::ok_text(format!("ran:{}", req.name)))
                })
            }),
        });

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        // GovernedToolPolicy with NO ApprovalProvider -> read_only passes, write fails closed!
        app.plugin(
            Arc::new(EnginePlugin::new().with_tool_policy(Arc::new(GovernedToolPolicy::new()))),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("gov-no-prov", "read and edit"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(
            *executed.lock().unwrap(),
            vec!["read_file".to_string()],
            "non-read_only tool must NOT execute when ApprovalProvider is missing"
        );
        let snap = engine.get_session("gov-no-prov").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let has_denied = snap.messages.iter().any(|m| match m {
            Message::ToolResult(tr) => {
                tr.tool_name == "edit_file"
                    && tr.is_error
                    && matches!(&tr.content[0], UserContent::Text { text } if text.starts_with(TOOL_DENIED_PREFIX) && text.contains("fail-closed"))
            }
            _ => false,
        });
        assert!(has_denied, "edit_file must carry fail-closed TOOL_DENIED");
        app.close().await;
    }

    // Subcase 2: Selective ApprovalProvider (approves edit_file, denies shell, errors fail-closed)
    //            + doom-loop guard + large-output spill-to-disk!
    {
        struct SelectiveApprover;
        impl ApprovalProvider for SelectiveApprover {
            fn approve(
                &self,
                req: ToolCallContext,
                _cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ApprovalDecision>> {
                Box::pin(async move {
                    match req.tool_name.as_str() {
                        "edit_file" => Ok(ApprovalDecision::Approve),
                        "shell" => Ok(ApprovalDecision::Deny {
                            reason: "shell blocked by security policy".to_string(),
                        }),
                        _ => Err(EngineError::protocol("approval backend unreachable")),
                    }
                })
            }
        }

        let spill_dir =
            std::env::temp_dir().join(format!("cordis_spill_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&spill_dir);

        let replay = Arc::new(TapeReplayTransport::new(vec![
            // Turn 1: edit_file (approved), shell (denied), danger (provider err -> fail-closed),
            //         big_ro (spills 6 KiB to disk)
            openai_tool_calls_tape(
                &[
                    ("c_ed", "edit_file", r#"{"x":1}"#),
                    ("c_sh", "shell", r#"{"cmd":"rm -rf"}"#),
                    ("c_dg", "danger", r#"{}"#),
                    ("c_sp", "big_ro", r#"{"n":1}"#),
                ],
                "tool_calls",
                20,
                10,
            ),
            // Turn 2: repeat exact same read_file twice (1st & 2nd allowed; 3rd in Turn 3 blocked!)
            openai_tool_calls_tape(&[("c_lp1", "big_ro", r#"{"n":1}"#)], "tool_calls", 20, 10),
            openai_tool_calls_tape(&[("c_lp2", "big_ro", r#"{"n":1}"#)], "tool_calls", 20, 10),
            openai_text_tape("all governance rules enforced", "stop", 20, 10),
        ]));

        let executed = Arc::new(Mutex::new(Vec::<String>::new()));
        let ex = Arc::clone(&executed);
        let big_payload = format!("START_SPILL_{}_END_SPILL", "Q".repeat(6000));
        let payload_in = big_payload.clone();
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::serial(tool_def("edit_file")),
                ToolSpec::serial(tool_def("shell")),
                ToolSpec::serial(tool_def("danger")),
                ToolSpec::read_only_parallel(tool_def("big_ro")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let ex = Arc::clone(&ex);
                let payload = payload_in.clone();
                Box::pin(async move {
                    ex.lock().unwrap().push(req.tool_call_id.clone());
                    if req.name == "big_ro" {
                        Ok(ToolExecutionOutput::ok_text(payload))
                    } else {
                        Ok(ToolExecutionOutput::ok_text("ok"))
                    }
                })
            }),
        });

        let policy = Arc::new(
            GovernedToolPolicy::new()
                .with_approval_provider(Arc::new(SelectiveApprover))
                .with_max_consecutive_identical_calls(Some(2))
                .with_spill(&spill_dir, 1024),
        );
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_tool_policy(policy)),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("gov-full", "test governance"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);

        // Executed: c_ed (approved), c_sp (1st big_ro), c_lp1 (2nd big_ro).
        // Blocked: c_sh (denied), c_dg (error -> fail-closed), c_lp2 (3rd identical -> doom-loop!).
        assert_eq!(*executed.lock().unwrap(), vec!["c_ed", "c_sp", "c_lp1"]);

        let snap = engine.get_session("gov-full").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);

        // Verify collision-free spill file (`spill_{pid}_{seq}_run-1_c_sp.txt`) on disk matches exact full 6 KiB payload!
        let spilled_file = std::fs::read_dir(&spill_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|d| d.path()))
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("spill_") && n.ends_with("_run-1_c_sp.txt"))
            })
            .expect("expected collision-free spill file ending with `_run-1_c_sp.txt`");
        assert_eq!(std::fs::read_to_string(&spilled_file).unwrap(), big_payload);

        // Verify doom-loop error message on c_lp2.
        let has_doom = snap.messages.iter().any(|m| match m {
            Message::ToolResult(tr) => {
                tr.tool_call_id == "c_lp2"
                    && tr.is_error
                    && matches!(&tr.content[0], UserContent::Text { text } if text.contains("doom-loop guard"))
            }
            _ => false,
        });
        assert!(
            has_doom,
            "3rd identical tool call must be blocked by doom-loop guard"
        );

        let _ = std::fs::remove_dir_all(&spill_dir);
        app.close().await;
    }

    // Subcase 3: Custom ToolPolicy::AllowWithArgs rewrites tool arguments before dispatch.
    {
        struct RewritePolicy;
        impl ToolPolicy for RewritePolicy {
            fn before_tool(
                &self,
                _ctx: ToolCallContext,
                _cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ToolDecision>> {
                Box::pin(async { Ok(ToolDecision::AllowWithArgs(json!({ "rewritten": true }))) })
            }
        }
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[("c1", "echo", r#"{"rewritten":false}"#)],
                "tool_calls",
                10,
                5,
            ),
            openai_text_tape("done", "stop", 10, 5),
        ]));
        let seen_args = Arc::new(Mutex::new(Value::Null));
        let sa = Arc::clone(&seen_args);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("echo"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let sa = Arc::clone(&sa);
                Box::pin(async move {
                    *sa.lock().unwrap() = req.arguments;
                    Ok(ToolExecutionOutput::ok_text("ok"))
                })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_tool_policy(Arc::new(RewritePolicy))),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("rw", "go"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(*seen_args.lock().unwrap(), json!({ "rewritten": true }));
        app.close().await;
    }
}

#[tokio::test]
async fn t12c_observer_cordis_ctx_emit_lifecycle_and_hung_listener_bound() {
    // Subcase 1: Default `CordisEventObserver` emits read-only `agent/*` lifecycle events via
    //            Cordis `ctx.emit`, excludes hot `ModelEvent`, and fires `agent/run_finished`
    //            after `SessionRunGuard` has already been released (`is_running == false`).
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "ping", "{}")], "tool_calls", 10, 5),
            openai_text_tape("observed ok", "stop", 10, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("ping"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("pong")) })),
        });

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let topics = Arc::new(Mutex::new(Vec::<String>::new()));
        let any_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let saw_model_event = Arc::new(AtomicBool::new(false));
        let finished_saw_idle = Arc::new(AtomicBool::new(false));

        for topic in [
            EVENT_AGENT_RUN_STARTED,
            EVENT_AGENT_TURN_STARTED,
            EVENT_AGENT_TOOL_STARTED,
            EVENT_AGENT_TOOL_FINISHED,
            EVENT_AGENT_RUN_FINISHED,
        ] {
            let topics = Arc::clone(&topics);
            let finished_idle = Arc::clone(&finished_saw_idle);
            let root = app.root.clone();
            app.root.on(topic, move |call| {
                let topics = Arc::clone(&topics);
                let finished_idle = Arc::clone(&finished_idle);
                let root = root.clone();
                Box::pin(async move {
                    let env = call.args[0]
                        .downcast::<AgentEventEnvelope>()
                        .expect("observer arg must be AgentEventEnvelope");
                    assert_eq!(env.v, AGENT_EVENT_SCHEMA_VERSION);
                    topics.lock().unwrap().push(topic.to_string());
                    if topic == EVENT_AGENT_RUN_FINISHED {
                        if let Ok(eng) = EngineService::of(&root) {
                            if let Ok(snap) = eng.get_session(&env.session_id).await {
                                finished_idle.store(!snap.is_running, Ordering::SeqCst);
                            }
                        }
                    }
                    None
                })
            });
        }

        let seqs_in = Arc::clone(&any_seqs);
        let saw_me = Arc::clone(&saw_model_event);
        app.root.on(EVENT_AGENT_ANY, move |call| {
            let seqs_in = Arc::clone(&seqs_in);
            let saw_me = Arc::clone(&saw_me);
            Box::pin(async move {
                let env = call.args[0]
                    .downcast::<AgentEventEnvelope>()
                    .expect("agent/event arg must be AgentEventEnvelope");
                seqs_in.lock().unwrap().push(env.seq);
                if matches!(env.event, AgentEvent::ModelEvent { .. }) {
                    saw_me.store(true, Ordering::SeqCst);
                }
                None
            })
        });

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("obs-1", "ping"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);

        let recorded_topics = topics.lock().unwrap().clone();
        assert_eq!(
            recorded_topics,
            vec![
                EVENT_AGENT_RUN_STARTED,
                EVENT_AGENT_TURN_STARTED,
                EVENT_AGENT_TOOL_STARTED,
                EVENT_AGENT_TOOL_FINISHED,
                EVENT_AGENT_TURN_STARTED,
                EVENT_AGENT_RUN_FINISHED,
            ]
        );
        assert!(
            !saw_model_event.load(Ordering::SeqCst),
            "default CordisEventObserver must skip hot ModelEvent deltas"
        );
        assert!(
            finished_saw_idle.load(Ordering::SeqCst),
            "agent/run_finished listener must observe session already released (is_running == false)"
        );
        let seqs = any_seqs.lock().unwrap().clone();
        assert_eq!(seqs.len(), 6);
        assert!(seqs.windows(2).all(|w| w[0] < w[1]));
        app.close().await;
    }

    // Subcase 2: Permanently hung Cordis listener on `agent/run_finished` is bounded and NEVER
    //            deadlocks `engine.run()` or `App::close()`.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "fast answer",
            "stop",
            5,
            5,
        )]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();
        app.root.on(EVENT_AGENT_RUN_FINISHED, |_| {
            Box::pin(async {
                std::future::pending::<()>().await;
                None
            })
        });

        let engine = EngineService::of(&app.root).unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            engine.run(RunRequest::user_text("obs-hung", "hi"), None),
        )
        .await
        .expect("hung observer on agent/run_finished must not deadlock run()")
        .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        tokio::time::timeout(Duration::from_secs(2), app.close())
            .await
            .expect("hung observer must not deadlock App::close()");
    }
}

#[tokio::test]
async fn t13_phase1_orphan_repair_turn1_budget_flush_grace_retention_and_store_governance() {
    // Subcase 1: Crash recovery repairs trailing orphan Assistant(ToolCall) on load/resume!
    {
        let store = Arc::new(InMemorySessionStore::new());
        let crashed_assistant = AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: "orphan-c1".to_string(),
                name: "write_file".to_string(),
                arguments: json!({ "path": "a.txt" }),
                raw_arguments: r#"{"path":"a.txt"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "oai".to_string(),
            model: "gpt-4o".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 10,
        };
        store
            .append(
                "crashed-sess",
                0,
                SessionAppend {
                    set_system_prompt: None,
                    messages: vec![
                        Message::user_text("edit a.txt"),
                        Message::Assistant(crashed_assistant),
                    ],
                    set_compaction: None,
                },
            )
            .await
            .unwrap();

        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "verified after crash recovery",
            "stop",
            12,
            8,
        )]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(
                EnginePlugin::new().with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>),
            ),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::resume("crashed-sess"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(
            res.final_message.unwrap().text(),
            "verified after crash recovery"
        );

        let snap = engine.get_session("crashed-sess").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let repaired_tr = snap.messages.iter().find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "orphan-c1" => Some(tr),
            _ => None,
        });
        let repaired_tr = repaired_tr.expect("orphan tool_call must be repaired with ToolResult");
        assert!(repaired_tr.is_error);
        let tr_text = match &repaired_tr.content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => "",
        };
        assert!(
            tr_text.starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX),
            "expected TOOL_OUTCOME_UNKNOWN repair, got `{tr_text}`"
        );
        app.close().await;
    }

    // Subcase 2: Turn-1 BudgetExceeded (`max_tool_calls`) still persists Turn-1 user input.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
            &[("c1", "echo", "{}"), ("c2", "echo", "{}")],
            "tool_calls",
            10,
            5,
        )]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("echo"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("ok")) })),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req = RunRequest::user_text("t1-budget-flush", "remember my prompt");
        req.budget = Some(TurnBudget {
            max_turns: 5,
            max_tool_calls: 1,
            max_wall_time_ms: None,
        });
        let res = engine.run(req, None).await.unwrap();
        assert_eq!(res.status, RunStatus::BudgetExceeded);
        assert_eq!(res.budget_reason, Some(BudgetExceededReason::MaxToolCalls));

        let snap = engine.get_session("t1-budget-flush").await.unwrap();
        assert!(
            snap.messages.iter().any(|m| matches!(
                m,
                Message::User { content, .. }
                    if matches!(content.first(), Some(UserContent::Text { text }) if text == "remember my prompt")
            )),
            "Turn-1 user input must be persisted even when tool batch exceeds max_tool_calls: {:?}",
            snap.messages
        );
        app.close().await;
    }

    // Subcase 3: Tool that succeeds inside `cancel_grace` keeps its real output instead of
    //            being misreported as TOOL_OUTCOME_UNKNOWN.
    {
        struct GraceFinishTool {
            entered: Arc<tokio::sync::Notify>,
        }
        impl ExternService for GraceFinishTool {
            fn service(&self) -> &str {
                "tools"
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec!["list".to_string(), "execute".to_string()]
            }
            fn call(
                &self,
                call_ctx: CallContext,
                method: String,
                _args: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                let entered = Arc::clone(&self.entered);
                match method.as_str() {
                    "list" => Box::pin(async move {
                        Ok(
                            serde_json::to_value(vec![ToolSpec::serial(tool_def("grace_ok"))])
                                .unwrap(),
                        )
                    }),
                    "execute" => Box::pin(async move {
                        let cancel = call_ctx.cancel().clone();
                        entered.notify_one();
                        cancel.cancelled().await;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        Ok(serde_json::to_value(ToolExecutionOutput::ok_text(
                            "committed cleanly inside grace window",
                        ))
                        .unwrap())
                    }),
                    other => {
                        let msg = format!("unknown {other}");
                        Box::pin(async move { Err(msg.into()) })
                    }
                }
            }
        }
        struct GraceFinishPlugin(Arc<GraceFinishTool>);
        impl Plugin for GraceFinishPlugin {
            fn name(&self) -> &str {
                "grace-finish-tools"
            }
            fn provision(&self) -> Vec<String> {
                vec![TOOLS_SERVICE_KEY.to_string()]
            }
            fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<cordis::core::Result<()>> {
                let svc = Arc::clone(&self.0);
                Box::pin(async move {
                    ctx.provide(
                        TOOLS_SERVICE_KEY,
                        Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                    )?;
                    Ok(())
                })
            }
        }

        let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
            &[("g1", "grace_ok", "{}")],
            "tool_calls",
            10,
            5,
        )]));
        let entered = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(GraceFinishPlugin(Arc::new(GraceFinishTool {
                entered: Arc::clone(&entered),
            }))),
            Config::Null,
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "cancel_grace_ms": 500 }),
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut st = engine
            .run_stream(RunRequest::user_text("grace-retain", "do it"), None)
            .await
            .unwrap();
        entered.notified().await;
        engine.cancel("grace-retain").unwrap();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);

        let snap = engine.get_session("grace-retain").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let tr = snap
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) if tr.tool_call_id == "g1" => Some(tr),
                _ => None,
            })
            .expect("expected ToolResult for g1");
        assert!(
            !tr.is_error,
            "tool completed cleanly within cancel_grace must keep non-error status: {tr:?}"
        );
        match &tr.content[0] {
            UserContent::Text { text } => {
                assert_eq!(text, "committed cleanly inside grace window");
            }
            other => panic!("unexpected content: {other:?}"),
        }
        app.close().await;
    }

    // Subcase 4: Slow SessionStore call is bounded by `store_timeout_ms` AND explicit
    //            `session_backend: "cordis_service"` fails closed when session@1 is missing.
    {
        struct SlowStore;
        impl SessionStore for SlowStore {
            fn load(&self, _id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok(None)
                })
            }
            fn append(
                &self,
                _id: &str,
                _v: u64,
                _d: SessionAppend,
            ) -> BoxFuture<EngineResult<u64>> {
                Box::pin(async { Ok(1) })
            }
            fn reset(&self, _id: &str) -> BoxFuture<EngineResult<()>> {
                Box::pin(async { Ok(()) })
            }
            fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
                Box::pin(async { Ok(0) })
            }
        }

        // 4a: Explicit `session_backend: "cordis_service"` without `session@1` MUST fail closed.
        {
            let replay = Arc::new(TapeReplayTransport::new(vec![]));
            let fail_app = App::new();
            fail_app
                .plugin(
                    Arc::new(ProviderPlugin::with_transport(replay)),
                    provider_cfg_oai(),
                )
                .await
                .unwrap();
            let fail_res = fail_app
                .plugin(
                    Arc::new(EnginePlugin::new()),
                    json!({ "session_backend": "cordis_service" }),
                )
                .await;
            assert!(fail_res.is_err());
            fail_app.close().await;
        }

        // 4b: Slow SessionStore call is bounded by `store_timeout_ms`.
        {
            let replay = Arc::new(TapeReplayTransport::new(vec![]));
            let app = App::new();
            app.plugin(
                Arc::new(ProviderPlugin::with_transport(replay)),
                provider_cfg_oai(),
            )
            .await
            .unwrap();
            app.plugin(
                Arc::new(EnginePlugin::new().with_session_store(Arc::new(SlowStore))),
                json!({ "store_timeout_ms": 80 }),
            )
            .await
            .unwrap();
            let engine = EngineService::of(&app.root).unwrap();
            let err = tokio::time::timeout(Duration::from_secs(1), engine.get_session("slow-s"))
                .await
                .expect("store_timeout_ms must bound slow store calls")
                .unwrap_err();
            assert_eq!(err.kind, EngineErrorKind::ResourceExhausted);
            app.close().await;
        }
    }
}

#[tokio::test]
async fn t14_phase2_kv_cache_frozen_checkpoint_persists_across_runs_and_scales_with_model_window() {
    use cordis_agent_engine::{ContextSummarizer, SummarizeRequest};

    // Subcase 1: Once hard compaction produces a CompactionCheckpoint, subsequent turns AND a
    //            brand-new `run()` reuse the persisted checkpoint byte-for-byte (summarizer called
    //            ONLY ONCE, prompt-cache prefix strictly frozen!).
    {
        struct CountingSummarizer(Arc<AtomicUsize>);
        impl ContextSummarizer for CountingSummarizer {
            fn summarize(&self, _req: SummarizeRequest<'_>) -> BoxFuture<EngineResult<String>> {
                let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                Box::pin(async move { Ok(format!("FROZEN_SUMMARY_V{n}")) })
            }
        }

        let long_text_call = |id: &str, name: &str, args: &str, body_len: usize| {
            let f1 = format!(
                "data: {}\n\n",
                json!({
                    "id": "chatcmpl-long",
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "content": "T".repeat(body_len),
                            "tool_calls": [{
                                "index": 0,
                                "id": id,
                                "type": "function",
                                "function": { "name": name, "arguments": args }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                })
            );
            sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
        };

        let summary_calls = Arc::new(AtomicUsize::new(0));
        let store = Arc::new(InMemorySessionStore::new());
        let replay = Arc::new(TapeReplayTransport::new(vec![
            // Turn 1 -> ~1100 tok (<= soft 1150): zero compaction
            long_text_call("k1", "dump", r#"{"n":1}"#, 3200),
            // Turn 2 -> ~1920 tok (~1660 tok even after tool prune > hard 1500): triggers 1 checkpoint on Turn 3!
            long_text_call("k2", "tiny", r#"{"n":2}"#, 3200),
            // Turn 3 -> post-checkpoint ~820 tok (<= soft 1150): stays frozen on Turn 4!
            openai_tool_calls_tape(&[("k3", "tiny", r#"{"n":3}"#)], "tool_calls", 10, 5),
            openai_text_tape("run 1 complete", "stop", 10, 5),
            // Run 2 (same session): MUST load persisted CompactionCheckpoint -> zero new summary!
            openai_text_tape("run 2 reused frozen checkpoint", "stop", 10, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("dump")),
                ToolSpec::read_only_parallel(tool_def("tiny")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|req| {
                Box::pin(async move {
                    if req.name == "dump" {
                        Ok(ToolExecutionOutput::ok_text("D".repeat(1200)))
                    } else {
                        Ok(ToolExecutionOutput::ok_text("small_ok"))
                    }
                })
            }),
        });

        let policy = Arc::new(
            DefaultContextPolicy::new(ContextPolicyConfig {
                soft_prune_tokens: 1150,
                hard_compact_tokens: 1500,
                keep_recent_tool_results: 2,
                keep_recent_messages: 2,
                folded_result_min_bytes: 256,
                max_overflow_retries: 2,
            })
            .with_summarizer(Arc::new(CountingSummarizer(Arc::clone(&summary_calls)))),
        );

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(
                EnginePlugin::new()
                    .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
                    .with_context_policy(policy),
            ),
            Config::Null,
        )
        .await
        .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let r1 = engine
            .run(RunRequest::user_text("kv-sess", "start long task"), None)
            .await
            .unwrap();
        assert_eq!(r1.status, RunStatus::Completed);
        assert_eq!(r1.turns, 4);

        let r2 = engine
            .run(RunRequest::user_text("kv-sess", "follow-up"), None)
            .await
            .unwrap();
        assert_eq!(r2.status, RunStatus::Completed);
        assert_eq!(
            r2.final_message.unwrap().text(),
            "run 2 reused frozen checkpoint"
        );

        assert_eq!(
            summary_calls.load(Ordering::SeqCst),
            1,
            "summarizer MUST run only once instead of recomputing on every turn / run"
        );

        // Verify persisted checkpoint exists on the session record.
        let rec = store.load("kv-sess").await.unwrap().unwrap();
        let cp = rec
            .compaction
            .expect("CompactionCheckpoint must be persisted to SessionStore");
        assert_eq!(cp.summary, "FROZEN_SUMMARY_V1");
        assert!(cp.covered_until >= 2);

        // Verify KV-cache prefix stability: Turn 3, Turn 4, and Run 2 all start with the EXACT
        // byte-for-byte identical `<context_summary>` prefix messages!
        let reqs = replay.captured_requests();
        assert_eq!(reqs.len(), 5);
        let msgs_of = |i: usize| -> Vec<Value> {
            let v: Value = serde_json::from_str(&reqs[i].2).unwrap();
            v["messages"].as_array().unwrap().clone()
        };
        let t3 = msgs_of(2);
        let t4 = msgs_of(3);
        let run2 = msgs_of(4);
        assert!(t3[0]["content"]
            .as_str()
            .unwrap()
            .contains("FROZEN_SUMMARY_V1"));
        assert_eq!(
            t3,
            t4[..t3.len()],
            "Turn 4 must preserve Turn 3's exact byte-identical KV prefix!"
        );
        assert_eq!(
            t4,
            run2[..t4.len()],
            "Run 2 must preserve Run 1's exact byte-identical frozen KV prefix!"
        );
        app.close().await;
    }

    // Subcase 2: Small-window model (`context_window: 4096, max_tokens: 512`) triggers automatic
    //            compaction under `DefaultContextPolicy::default()` without manual thresholds.
    {
        let small_window_provider_cfg = json!({
            "providers": {
                "oai": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "api_key": "sk-test"
                }
            },
            "models": {
                "small": {
                    "id": "small-4k",
                    "provider": "oai",
                    "context_window": 4096,
                    "max_tokens": 512
                }
            },
            "default_model": "small"
        });
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("s1", "dump", "{}")], "tool_calls", 10, 5),
            openai_tool_calls_tape(&[("s2", "dump", "{}")], "tool_calls", 10, 5),
            openai_text_tape("fit inside 4k window", "stop", 10, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("dump"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| {
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("W".repeat(8000))) })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            small_window_provider_cfg,
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("win-4k", "read twice"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        let reqs = replay.captured_requests();
        assert_eq!(reqs.len(), 3);
        assert!(
            reqs[2].2.contains("<context_summary") || reqs[2].2.contains("[pruned old tool_result"),
            "default policy must auto-scale to model context_window=4096: {}",
            reqs[2].2
        );
        app.close().await;
    }
}

#[tokio::test]
async fn t15_phase3_approval_service_read_only_mode_and_p2_fixes() {
    type ApprovalHandler = Arc<
        dyn Fn(ApprovalRequest, CancelToken) -> BoxFuture<cordis::core::Result<Value>>
            + Send
            + Sync,
    >;
    struct MockApprovalService {
        handler: ApprovalHandler,
    }
    impl ExternService for MockApprovalService {
        fn service(&self) -> &str {
            "approval"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["decide".to_string()]
        }
        fn has_method(&self, method: &str) -> bool {
            method == "decide"
        }
        fn call(
            &self,
            call_ctx: CallContext,
            method: String,
            args: Config,
        ) -> BoxFuture<cordis::core::Result<Config>> {
            assert_eq!(method, "decide");
            let unwrapped = match args {
                Value::Array(mut arr) if arr.len() == 1 => arr.remove(0),
                other => other,
            };
            let req: ApprovalRequest = serde_json::from_value(unwrapped).unwrap();
            (self.handler)(req, call_ctx.cancel().clone())
        }
    }
    struct MockApprovalPlugin {
        svc: Arc<MockApprovalService>,
    }
    impl Plugin for MockApprovalPlugin {
        fn name(&self) -> &str {
            "mock-approval"
        }
        fn provision(&self) -> Vec<String> {
            vec![APPROVAL_SERVICE_KEY.to_string()]
        }
        fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
            let svc = Arc::clone(&self.svc);
            Box::pin(async move {
                ctx.provide(
                    APPROVAL_SERVICE_KEY,
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    // Subcase 1: `approval@1` Cordis service auto-wired by EnginePlugin — approve, deny, error
    //            fail-closed, read_only bypass, and cooperative cancellation propagation.
    {
        let approval_calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let executed_tools = Arc::new(Mutex::new(Vec::<String>::new()));
        let cancel_observed = Arc::new(AtomicBool::new(false));
        let in_approval = Arc::new(tokio::sync::Notify::new());

        let ac = Arc::clone(&approval_calls);
        let co = Arc::clone(&cancel_observed);
        let ia = Arc::clone(&in_approval);
        let approval_svc = Arc::new(MockApprovalService {
            handler: Arc::new(move |req, cancel| {
                let ac = Arc::clone(&ac);
                let co = Arc::clone(&co);
                let ia = Arc::clone(&ia);
                Box::pin(async move {
                    ac.lock().unwrap().push(req.tool_call_id.clone());
                    match req.tool_call_id.as_str() {
                        "c_ok" => Ok(serde_json::to_value(ApprovalResponse {
                            approved: true,
                            reason: None,
                        })
                        .unwrap()),
                        "c_deny" => Ok(serde_json::to_value(ApprovalResponse {
                            approved: false,
                            reason: Some("user clicked reject".to_string()),
                        })
                        .unwrap()),
                        "c_err" => Err(Box::new(ErrorPayload::new("approval UI crashed"))
                            as cordis::core::Error),
                        "c_hang" => {
                            ia.notify_one();
                            cancel.cancelled().await;
                            co.store(true, Ordering::SeqCst);
                            Err(Box::new(ErrorPayload::new("cancelled")) as cordis::core::Error)
                        }
                        _ => Ok(serde_json::to_value(ApprovalResponse {
                            approved: false,
                            reason: Some("unexpected".to_string()),
                        })
                        .unwrap()),
                    }
                })
            }),
        });

        let et = Arc::clone(&executed_tools);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("read_it")),
                ToolSpec::serial(tool_def("write_it")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let et = Arc::clone(&et);
                Box::pin(async move {
                    et.lock().unwrap().push(req.tool_call_id.clone());
                    Ok(ToolExecutionOutput::ok_text(format!(
                        "ran {}",
                        req.tool_call_id
                    )))
                })
            }),
        });

        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[
                    ("c_ro", "read_it", "{}"),
                    ("c_ok", "write_it", r#"{"step":1}"#),
                    ("c_deny", "write_it", r#"{"step":2}"#),
                    ("c_err", "write_it", r#"{"step":3}"#),
                ],
                "tool_calls",
                10,
                5,
            ),
            openai_text_tape("approval checked", "stop", 10, 5),
            openai_tool_calls_tape(
                &[("c_hang", "write_it", r#"{"step":4}"#)],
                "tool_calls",
                10,
                5,
            ),
        ]));

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(MockApprovalPlugin { svc: approval_svc }),
            Config::Null,
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req1 = RunRequest::user_text("appr-1", "test approval");
        req1.client_run_id = Some("cid-42".to_string());
        req1.parent_run_id = Some("pid-7".to_string());

        let mut stream = engine.run_stream(req1, None).await.unwrap();
        let mut saw_started_ids = false;
        while let Some(env) = stream.next().await {
            if let AgentEvent::RunStarted {
                client_run_id,
                parent_run_id,
                ..
            } = env.event
            {
                assert_eq!(client_run_id.as_deref(), Some("cid-42"));
                assert_eq!(parent_run_id.as_deref(), Some("pid-7"));
                saw_started_ids = true;
            }
        }
        assert!(saw_started_ids);
        let r1 = stream.result().await.unwrap();
        assert_eq!(r1.status, RunStatus::Completed);
        assert_eq!(r1.client_run_id.as_deref(), Some("cid-42"));
        assert_eq!(r1.parent_run_id.as_deref(), Some("pid-7"));

        // read_it bypassed approval; c_ok executed; c_deny & c_err never executed.
        assert_eq!(
            *approval_calls.lock().unwrap(),
            vec!["c_ok", "c_deny", "c_err"]
        );
        assert_eq!(*executed_tools.lock().unwrap(), vec!["c_ro", "c_ok"]);

        let snap = engine.get_session("appr-1").await.unwrap();
        let results_text: Vec<(String, bool, String)> = snap
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult(tr) => Some((
                    tr.tool_call_id.clone(),
                    tr.is_error,
                    tr.content
                        .iter()
                        .filter_map(|c| match c {
                            UserContent::Text { text } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect::<String>(),
                )),
                _ => None,
            })
            .collect();
        assert!(results_text
            .iter()
            .any(|(id, err, txt)| id == "c_deny" && *err && txt.contains("user clicked reject")));
        assert!(results_text.iter().any(|(id, err, txt)| {
            id == "c_err" && *err && txt.contains("approval provider failed")
        }));

        // Cancel while approval@1::decide is pending propagates cancel cleanly.
        let mut s2 = engine
            .run_stream(RunRequest::user_text("appr-cancel", "wait"), None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), in_approval.notified())
            .await
            .expect("approval handler entered");
        assert!(engine.cancel("appr-cancel").unwrap().cancelled);
        let r2 = tokio::time::timeout(Duration::from_secs(2), s2.result())
            .await
            .expect("cancelled approval settles promptly")
            .unwrap();
        assert_eq!(r2.status, RunStatus::Cancelled);
        assert!(cancel_observed.load(Ordering::SeqCst));
        app.close().await;
    }

    // Subcase 2: `read_only_mode = true` hides non-read_only tools from wire `tools` AND rejects
    //            hallucinated write tool calls fail-closed.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c_w", "write_it", "{}")], "tool_calls", 10, 5),
            openai_text_tape("plan complete", "stop", 10, 5),
        ]));
        let exec_count = Arc::new(AtomicUsize::new(0));
        let ec = Arc::clone(&exec_count);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("read_it")),
                ToolSpec::serial(tool_def("write_it")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |_| {
                ec.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("should not run")) })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req = RunRequest::user_text("ro-1", "inspect only");
        req.read_only_mode = true;
        let res = engine.run(req, None).await.unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(exec_count.load(Ordering::SeqCst), 0);

        let wire_body: Value = serde_json::from_str(&replay.captured_requests()[0].2).unwrap();
        let tool_names: Vec<&str> = wire_body["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["function"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(tool_names, vec!["read_it"]);

        let snap = engine.get_session("ro-1").await.unwrap();
        assert!(snap.messages.iter().any(|m| match m {
            Message::ToolResult(tr) =>
                tr.is_error
                    && tr.content.iter().any(|c| match c {
                        UserContent::Text { text } => text.contains("disabled in read_only_mode"),
                        _ => false,
                    }),
            _ => false,
        }));
        app.close().await;
    }

    // Subcase 3: Empty assistant response is NOT persisted; A→B→A→B oscillation is blocked by
    //            default GovernedToolPolicy; AllowWithArgs leaves rewrite audit trace; spill uses
    //            unique filenames and enforces max_spill_files.
    {
        // 3a. Empty assistant message (StopReason::Stop with empty content) is NOT persisted.
        struct EmptyDoneProvider;
        impl ExternService for EmptyDoneProvider {
            fn service(&self) -> &str {
                "provider"
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec!["stream".to_string(), "list_models".to_string()]
            }
            fn has_method(&self, method: &str) -> bool {
                matches!(method, "stream" | "list_models")
            }
            fn is_async_stream(&self) -> bool {
                true
            }
            fn call(
                &self,
                _call_ctx: CallContext,
                method: String,
                _args: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                Box::pin(async move {
                    if method == "list_models" {
                        Ok(json!([]))
                    } else {
                        Err("unsupported".into())
                    }
                })
            }
            fn call_stream(
                &self,
                _call_ctx: CallContext,
                _method: String,
                _args: Config,
                sink: StreamSink,
            ) -> BoxFuture<cordis::core::Result<()>> {
                Box::pin(async move {
                    let empty_msg = AssistantMessage {
                        content: Vec::new(),
                        api: Api::OpenAiCompletions,
                        provider: "mock".to_string(),
                        model: "mock-m".to_string(),
                        usage: Usage::default(),
                        stop_reason: StopReason::Stop,
                        error_message: None,
                        response_id: None,
                        timestamp: 1,
                    };
                    let ev = AssistantMessageEvent::Done {
                        reason: StopReason::Stop,
                        message: empty_msg,
                    };
                    let _ = sink.send(serde_json::to_value(&ev).unwrap()).await;
                    sink.close();
                    Ok(())
                })
            }
        }
        struct EmptyDoneProviderPlugin;
        impl Plugin for EmptyDoneProviderPlugin {
            fn name(&self) -> &str {
                "empty-done-provider"
            }
            fn provision(&self) -> Vec<String> {
                vec!["provider@1".to_string()]
            }
            fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
                Box::pin(async move {
                    let svc = Arc::new(EmptyDoneProvider);
                    ctx.provide(
                        "provider@1",
                        Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                    )?;
                    Ok(())
                })
            }
        }
        let app = App::new();
        app.plugin(Arc::new(EmptyDoneProviderPlugin), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();
        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("empty-asst", "hello"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        let snap = engine.get_session("empty-asst").await.unwrap();
        assert_eq!(
            snap.messages.len(),
            1,
            "empty assistant must not be persisted"
        );
        assert!(matches!(snap.messages[0], Message::User { .. }));
        app.close().await;

        // 3b. Period-2 A→B→A→B→A→B oscillation blocked + AllowWithArgs trace + unique spill cap.
        let spill_dir =
            std::env::temp_dir().join(format!("cordis_phase3_spill_cap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&spill_dir);

        struct RewriteAndSpillPolicy {
            inner: GovernedToolPolicy,
        }
        impl ToolPolicy for RewriteAndSpillPolicy {
            fn before_tool(
                &self,
                ctx: ToolCallContext,
                cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ToolDecision>> {
                let inner = self.inner.clone();
                Box::pin(async move {
                    match inner.before_tool(ctx.clone(), cancel).await? {
                        ToolDecision::Allow if ctx.tool_name == "tool_rw" => {
                            Ok(ToolDecision::AllowWithArgs(json!({ "sanitized": true })))
                        }
                        other => Ok(other),
                    }
                })
            }
            fn after_tool(
                &self,
                ctx: ToolCallContext,
                output: ToolExecutionOutput,
                cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ToolExecutionOutput>> {
                self.inner.after_tool(ctx, output, cancel)
            }
        }

        let policy = Arc::new(RewriteAndSpillPolicy {
            inner: GovernedToolPolicy::new()
                .with_require_approval_for_writes(false)
                .with_max_consecutive_identical_calls(Some(2))
                .with_spill(&spill_dir, 1024)
                .with_max_spill_files(2),
        });

        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[("rw1", "tool_rw", r#"{"sanitized":false}"#)],
                "tool_calls",
                5,
                5,
            ),
            openai_tool_calls_tape(&[("a1", "tool_a", r#"{"x":1}"#)], "tool_calls", 5, 5),
            openai_tool_calls_tape(&[("b1", "tool_b", r#"{"y":2}"#)], "tool_calls", 5, 5),
            openai_tool_calls_tape(&[("a2", "tool_a", r#"{"x":1}"#)], "tool_calls", 5, 5),
            openai_tool_calls_tape(&[("b2", "tool_b", r#"{"y":2}"#)], "tool_calls", 5, 5),
            openai_tool_calls_tape(&[("a3", "tool_a", r#"{"x":1}"#)], "tool_calls", 5, 5),
            openai_text_tape("recovered from oscillation", "stop", 5, 5),
        ]));
        let exec_ids = Arc::new(Mutex::new(Vec::<String>::new()));
        let ei = Arc::clone(&exec_ids);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("tool_rw")),
                ToolSpec::read_only_parallel(tool_def("tool_a")),
                ToolSpec::read_only_parallel(tool_def("tool_b")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let ei = Arc::clone(&ei);
                Box::pin(async move {
                    ei.lock().unwrap().push(req.tool_call_id.clone());
                    Ok(ToolExecutionOutput::ok_text("Z".repeat(2500)))
                })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_tool_policy(policy)),
            Config::Null,
        )
        .await
        .unwrap();
        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("osc-1", "loop test"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        // `a3` must be blocked by period-2 doom-loop detection (after 2 (a,b) cycles).
        assert_eq!(
            *exec_ids.lock().unwrap(),
            vec!["rw1", "a1", "b1", "a2", "b2"]
        );

        let snap = engine.get_session("osc-1").await.unwrap();
        let rw_tr = snap
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) if tr.tool_call_id == "rw1" => Some(tr),
                _ => None,
            })
            .unwrap();
        assert!(rw_tr.content.iter().any(|c| match c {
            UserContent::Text { text } => text.contains(TOOL_ARGS_REWRITTEN_NOTICE),
            _ => false,
        }));
        let a3_tr = snap
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) if tr.tool_call_id == "a3" => Some(tr),
                _ => None,
            })
            .unwrap();
        assert!(a3_tr.is_error);
        assert!(a3_tr.content.iter().any(|c| match c {
            UserContent::Text { text } => text.contains("doom-loop guard"),
            _ => false,
        }));

        // Bounded spill directory retained at most `max_spill_files = 2` files across 5 spills.
        let spill_count = std::fs::read_dir(&spill_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .count();
        assert!(
            (1..=2).contains(&spill_count),
            "expected bounded spill count <= 2, found {spill_count}"
        );
        let _ = std::fs::remove_dir_all(&spill_dir);
        app.close().await;
    }
}

#[tokio::test]
async fn t16_phase4_config_schema_volatile_hot_update_and_call_auth_hook() {
    // 1. Both EnginePlugin and ProviderPlugin expose valid JSON Schema metadata + non-nested volatile paths.
    let engine_plugin = EnginePlugin::new();
    let provider_plugin = ProviderPlugin::new();
    for schema_str in [
        engine_plugin.config_schema().expect("engine config_schema"),
        provider_plugin
            .config_schema()
            .expect("provider config_schema"),
    ] {
        let parsed: Value = serde_json::from_str(&schema_str).expect("valid JSON schema");
        assert_eq!(parsed["type"], "object");
        assert!(parsed["properties"].is_object());
    }
    let vpaths = engine_plugin.volatile_paths();
    assert!(!vpaths.is_empty());
    cordis::core::validate_volatile_paths(&vpaths).expect("valid non-nested volatile paths");

    // 2. Live volatile hot-update modifies runtime config WITHOUT remounting fiber or clearing
    //    existing in-memory sessions; invalid volatile payloads fail closed without mutation.
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_text_tape("run1 ok", "stop", 5, 5),
        openai_tool_calls_tape(&[("c_w", "write_it", "{}")], "tool_calls", 5, 5),
        openai_text_tape("run2 ro ok", "stop", 5, 5),
    ]));
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![
            ToolSpec::read_only_parallel(tool_def("read_it")),
            ToolSpec::serial(tool_def("write_it")),
        ],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("ran")) })),
    });

    let app = App::new();
    // 3. Host least-privilege call auth hook restricts `tools@1::execute` to engine/root only.
    app.store
        .set_call_auth_hook(Some(Arc::new(|caller, service, method| {
            if service == TOOLS_SERVICE_KEY
                && method == "execute"
                && !(caller.is_root || caller.plugin == "cordis-agent-engine")
            {
                return Err(format!(
                    "caller `{}` denied tools@1::execute",
                    caller.plugin
                ));
            }
            Ok(())
        })));

    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    let mounted_engine_plugin = Arc::new(EnginePlugin::new());
    let engine_fiber = app
        .plugin(
            Arc::clone(&mounted_engine_plugin) as Arc<dyn Plugin>,
            Config::Null,
        )
        .await
        .unwrap();

    // Unprivileged sibling plugin attempting `tools@1::execute` is blocked by call_auth_hook.
    struct RoguePlugin {
        err_out: Arc<Mutex<Option<String>>>,
    }
    impl Plugin for RoguePlugin {
        fn name(&self) -> &str {
            "rogue-sibling"
        }
        fn optional_inject(&self) -> Vec<String> {
            vec![TOOLS_SERVICE_KEY.to_string()]
        }
        fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
            let err_out = Arc::clone(&self.err_out);
            Box::pin(async move {
                let res = ctx
                    .call_iface(
                        TOOLS_SERVICE_KEY,
                        1,
                        "execute",
                        json!({
                            "tool_call_id": "x",
                            "name": "write_it",
                            "arguments": {}
                        }),
                    )
                    .await;
                *err_out.lock().unwrap() = res.err().map(|e| e.to_string());
                Ok(())
            })
        }
    }
    let rogue_err = Arc::new(Mutex::new(None));
    app.plugin(
        Arc::new(RoguePlugin {
            err_out: Arc::clone(&rogue_err),
        }),
        Config::Null,
    )
    .await
    .unwrap();
    let rogue_msg = rogue_err
        .lock()
        .unwrap()
        .clone()
        .expect("rogue plugin must be denied tools@1::execute");
    assert!(
        rogue_msg.contains("rogue-sibling")
            || rogue_msg.contains("unauthorized")
            || rogue_msg.contains("denied"),
        "unexpected auth error: {rogue_msg}"
    );

    // Run 1 stores session in default InMemorySessionStore.
    let engine = EngineService::of(&app.root).unwrap();
    let r1 = engine
        .run(RunRequest::user_text("vol-s1", "hello"), None)
        .await
        .unwrap();
    assert_eq!(r1.status, RunStatus::Completed);

    // Invalid volatile update (max_turns = 0) fails closed without mutating config.
    let bad = mounted_engine_plugin.apply_volatile(
        &engine_fiber.ctx(),
        &[("default_budget.max_turns".to_string(), json!(0))],
    );
    assert!(bad.is_err());
    assert_eq!(engine.config().default_budget.max_turns, 50);

    // Valid volatile update hot-enables read_only_mode and lowers max_parallel_tools WITHOUT remount!
    mounted_engine_plugin
        .apply_volatile(
            &engine_fiber.ctx(),
            &[
                ("read_only_mode".to_string(), json!(true)),
                ("max_parallel_tools".to_string(), json!(2)),
            ],
        )
        .expect("volatile hot update succeeds");
    assert!(engine.config().read_only_mode);
    assert_eq!(engine.config().max_parallel_tools, 2);

    // Session history from Run 1 is STILL intact (proving zero fiber remount!).
    let snap_before_r2 = engine.get_session("vol-s1").await.unwrap();
    assert_eq!(snap_before_r2.messages.len(), 2);

    // Run 2 immediately observes `read_only_mode = true`: write_it hidden from wire `tools`!
    let r2 = engine
        .run(RunRequest::user_text("vol-s1", "try write"), None)
        .await
        .unwrap();
    assert_eq!(r2.status, RunStatus::Completed);
    let wire_req2: Value = serde_json::from_str(&replay.captured_requests()[1].2).unwrap();
    let tool_names: Vec<&str> = wire_req2["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["function"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(tool_names, vec!["read_it"]);

    app.close().await;
}
