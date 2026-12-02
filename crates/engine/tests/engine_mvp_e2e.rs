use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::{
    scope_correlation, App, BoxFuture, Config, Ctx, Dyn, ExternService, Inject, Outcome, Plugin,
    StreamSink, TraceRecord, TraceSink,
};
use cordis_agent_engine::{
    AgentEvent, AtomicRunIdGenerator, BudgetExceededReason, Clock, ContentBlock, EngineError,
    EngineErrorKind, EnginePlugin, EnginePluginConfig, EngineResult, EngineService,
    InMemorySessionStore, Message, ProviderErrorKind, RunRequest, RunStatus, SessionRecord,
    SessionStore, SteerRequest, StopReason, ToolDefinition, ToolExecutionOutput,
    ToolExecutionRequest, ToolSpec, TurnBudget, UserContent, ENGINE_SERVICE_KEY, TOOLS_SERVICE_KEY,
    TOOL_NOT_STARTED_PREFIX, TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use cordis_agent_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeEntry, TapeReplayTransport,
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
        _caller_meta: Option<Config>,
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
    let snap = engine.get_session("sess-1").unwrap();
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
    assert!(engine.get_session("s-dup").unwrap().messages.is_empty());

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
        let snap = engine.get_session("no-tools").unwrap();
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

        let snap = engine.get_session("heal").unwrap();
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
            &engine.get_session("compat-stop").unwrap().messages,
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
            .unwrap();
        let mut failed_err = None;
        while let Some(ev) = st.next().await {
            if let AgentEvent::RunFailed { error, result, .. } = ev {
                assert_eq!(result.status, RunStatus::Failed);
                assert_eq!(result.error.as_ref(), Some(&error));
                failed_err = Some(error);
            }
        }
        let failed_err = failed_err.expect("expected RunFailed event");
        assert_eq!(failed_err.kind, EngineErrorKind::ProviderError);
        assert_eq!(failed_err.provider_kind, Some(ProviderErrorKind::Protocol));
        // Turn-1 rollback left no orphan User message.
        assert!(engine.get_session("empty-tu").unwrap().messages.is_empty());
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
        let snap = engine.get_session("len-recover").unwrap();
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
                _: Option<Config>,
                _: String,
                _: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                Box::pin(async { Ok(Config::Null) })
            }
            fn call_stream(
                &self,
                _: Option<Config>,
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
        assert!(engine.get_session("eof-prov").unwrap().messages.is_empty());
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
        let snap = engine.get_session("cancel-stream").unwrap();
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
            .unwrap();
        hang_started.notified().await;
        engine.cancel("cancel-tools").unwrap();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);
        assert!(!after_called.load(Ordering::SeqCst));

        let snap = engine.get_session("cancel-tools").unwrap();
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
        assert!(engine.get_session("rb").unwrap().messages.is_empty());

        // Run 2 commits Turn 1 + tool, fails on Turn 2 -> Turn 1 retained!
        let r2 = engine
            .run(RunRequest::user_text("rb", "try 2"), None)
            .await
            .unwrap();
        assert_eq!(r2.status, RunStatus::Failed);
        let snap = engine.get_session("rb").unwrap();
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
        assert_eq!(ev0["type"], "run_started");
        first_started.notified().await;
        drop(st);

        // Wait briefly for scoped loop task to release SessionRunGuard.
        let engine = EngineService::of(&app.root).unwrap();
        for _ in 0..50 {
            if !engine.get_session("drop-stream").unwrap().is_running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !engine.get_session("drop-stream").unwrap().is_running,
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
            match ev {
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

        let snap = engine.get_session("steer-batch").unwrap();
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
        let snap = engine.get_session("b-wall").unwrap();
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
            .call(None, "nope".to_string(), json!({}))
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
    assert_eq!(engine.get_session("ephemeral").unwrap().messages.len(), 2);

    // Restarting required dependency `provider@1` restarts engine fiber and clears default memory store.
    prov_fiber.restart().await.unwrap();
    engine_fiber.settle().await;
    let engine2 = EngineService::of(&app.root).unwrap();
    assert!(
        engine2
            .get_session("ephemeral")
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
        .unwrap();
    started.notified().await;
    assert_eq!(
        eng.run_stream(RunRequest::user_text("busy-s", "second"), None)
            .err()
            .expect("concurrent run must fail")
            .kind,
        EngineErrorKind::SessionBusy
    );
    assert_eq!(
        eng.reset_session("busy-s")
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
                events.last(),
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
                _ctx: Option<Config>,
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

    // Case 4: Failing `SessionStore::save()` propagates explicitly as `RunFailed` (never swallowed).
    {
        struct FailOnSecondSaveStore {
            inner: InMemorySessionStore,
            saves: AtomicUsize,
        }
        impl SessionStore for FailOnSecondSaveStore {
            fn load(&self, session_id: &str) -> EngineResult<Option<SessionRecord>> {
                self.inner.load(session_id)
            }
            fn save(&self, session_id: &str, record: SessionRecord) -> EngineResult<()> {
                let n = self.saves.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 2 {
                    return Err(EngineError::new(
                        EngineErrorKind::ResourceExhausted,
                        "disk full on assistant commit",
                    ));
                }
                self.inner.save(session_id, record)
            }
            fn reset(&self, session_id: &str) -> EngineResult<()> {
                self.inner.reset(session_id)
            }
            fn session_count(&self) -> usize {
                self.inner.session_count()
            }
        }

        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "should fail on persist",
            "stop",
            10,
            5,
        )]));
        let store = Arc::new(FailOnSecondSaveStore {
            inner: InMemorySessionStore::new(),
            saves: AtomicUsize::new(0),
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
        assert_eq!(engine.get_session("s2").unwrap().messages.len(), 2);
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

    // Case 7: Direct `EngineService::with_ctx` on a non-root plugin fiber works with `tools@1`
    //         without manual `fiber.add_optional_inject("tools@1")`.
    {
        struct DirectEnginePlugin;
        impl Plugin for DirectEnginePlugin {
            fn name(&self) -> &str {
                "direct-engine-wrapper"
            }
            fn inject(&self) -> Inject {
                Inject::of(&["provider@1"])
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
