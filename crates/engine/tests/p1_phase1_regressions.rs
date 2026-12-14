mod common;

use async_trait::async_trait;
use bytes::Bytes;
use common::{
    allow_all_cfg, mount_engine, openai_text_tape, openai_tool_calls_tape, provider_cfg_oai,
    tool_def, MockToolsPlugin, MockToolsService,
};
use corin::core::sync::Mutex;
use corin::core::{App, BoxFuture, CancelToken, Ctx};
use elfin_engine::{
    AgentEvent, AgentEventEnvelope, AssistantMessage, CompactionCheckpoint, CompactionDecision,
    CompactionStage, Context, ContextPolicy, ContextView, EnginePlugin, EngineResult,
    InMemorySessionStore, Message, PreparedContext, RunObserver, RunRequest, RunStatus,
    SessionAppend, SessionStore, SteerRequest, StopReason, ToolCallContext, ToolDecision,
    ToolExecutionOutput, ToolPolicy, ToolSpec, TurnBudget, Usage, UserContent, WireStreamOptions,
};
use elfin_ir::{Api, ContentBlock, ImageContent, ToolResultDetails, UsageCost};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeReplayTransport,
};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

// ============================================================================
// TOP-05: `/compact` active model resolution, real capabilities, active tools,
// summarizer_usage billing, and ContextCompacted.summarizer_degraded event.
// ============================================================================
#[tokio::test]
async fn top05_compact_session_resolves_active_model_tools_bills_usage_and_emits_degraded() {
    #[derive(Default)]
    struct CapturedCompactView {
        model_alias: Option<String>,
        context_window: Option<u32>,
        max_output_tokens: Option<u32>,
        model_reasoning: bool,
        tool_names: Vec<String>,
    }

    struct CapturingCompactPolicy {
        captured: Arc<Mutex<Option<CapturedCompactView>>>,
    }

    impl ContextPolicy for CapturingCompactPolicy {
        fn prepare_context(
            &self,
            view: ContextView<'_>,
        ) -> BoxFuture<EngineResult<PreparedContext>> {
            let ctx = Context {
                system_prompt: view.system_prompt.map(str::to_string),
                messages: view.messages.to_vec(),
                tools: view.tools.to_vec(),
                tool_choice: view.tool_choice.cloned(),
            };
            Box::pin(async move {
                Ok(PreparedContext {
                    context: ctx,
                    new_checkpoint: None,
                    decision: CompactionDecision::default(),
                    summarizer_usage: None,
                })
            })
        }

        fn compact_context(
            &self,
            view: ContextView<'_>,
        ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
            *self.captured.lock() = Some(CapturedCompactView {
                model_alias: view.model_alias.map(str::to_string),
                context_window: view.model_context_window,
                max_output_tokens: view.model_max_output_tokens,
                model_reasoning: view.model_reasoning,
                tool_names: view.tools.iter().map(|t| t.name.clone()).collect(),
            });
            let ctx = Context {
                system_prompt: view.system_prompt.map(str::to_string),
                messages: view.messages.to_vec(),
                tools: view.tools.to_vec(),
                tool_choice: None,
            };
            Box::pin(async move {
                Ok(Some(PreparedContext {
                    context: ctx,
                    new_checkpoint: Some(CompactionCheckpoint {
                        covered_until: 2,
                        pruned_until: 2,
                        summary: "degraded digest".to_string(),
                        created_at_ms: 100,
                        folded_min_bytes: None,
                    }),
                    decision: CompactionDecision {
                        stage: CompactionStage::HardCompact,
                        cut_at: Some(2),
                        tokens_before: 12_000,
                        tokens_after: 1_500,
                        compaction_level: 1,
                        summarizer_degraded: true,
                    },
                    summarizer_usage: Some(Usage {
                        input: 800,
                        output: 120,
                        cost: Some(UsageCost {
                            total: 0.0125,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                }))
            })
        }
    }

    struct RecordingObserver {
        events: Arc<Mutex<Vec<AgentEvent>>>,
    }
    impl RunObserver for RecordingObserver {
        fn on_event<'a>(&'a self, _ctx: &'a Ctx, env: &'a AgentEventEnvelope) -> BoxFuture<()> {
            self.events.lock().push(env.event.clone());
            Box::pin(async {})
        }
    }

    let app = App::new();
    let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
        "hello from reasoning model",
        "stop",
        50,
        10,
    )]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        json!({
            "providers": {
                "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": {
                "fast": {
                    "id": "gpt-4o",
                    "provider": "oai",
                    "reasoning": false,
                    "context_window": 128000,
                    "max_tokens": 8192
                },
                "deep": {
                    "id": "o3",
                    "provider": "oai",
                    "reasoning": true,
                    "context_window": 200000,
                    "max_tokens": 32768
                }
            },
            "default_model": "fast"
        }),
    )
    .await
    .unwrap();

    let tools_svc = Arc::new(MockToolsService {
        specs: vec![ToolSpec::read_only_parallel(tool_def("read_file"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("ok")) })),
    });
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), json!({}))
        .await
        .unwrap();

    let captured = Arc::new(Mutex::new(None));
    let events = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(InMemorySessionStore::new());
    let engine = mount_engine(
        &app,
        EnginePlugin::new()
            .with_session_store(store)
            .with_context_policy(Arc::new(CapturingCompactPolicy {
                captured: Arc::clone(&captured),
            }))
            .with_observer(Arc::new(RecordingObserver {
                events: Arc::clone(&events),
            })),
        allow_all_cfg(),
    )
    .await;

    // Run session using non-default reasoning model `deep`.
    let mut req = RunRequest::user_text("s-compact-active", "analyze");
    req.model = Some("deep".to_string());
    let res = engine.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);

    // Trigger manual `/compact`.
    let summary = engine.compact_session("s-compact-active").await.unwrap();
    assert!(
        summary.contains("summarizer degraded"),
        "summary must surface degraded state: {summary}"
    );
    assert!(
        summary.contains("800in/120out"),
        "summary must surface billed summarizer usage: {summary}"
    );

    let view = captured
        .lock()
        .take()
        .expect("compact_context must be called");
    assert_eq!(view.model_alias.as_deref(), Some("deep"));
    assert_eq!(view.context_window, Some(200_000));
    assert_eq!(view.max_output_tokens, Some(32_768));
    assert!(view.model_reasoning);
    assert_eq!(view.tool_names, vec!["read_file".to_string()]);

    let billed = engine.session_compaction_usage("s-compact-active");
    assert_eq!(billed.input, 800);
    assert_eq!(billed.output, 120);
    assert!(
        (billed.cost.as_ref().unwrap().total - 0.0125).abs() < 1e-9,
        "summarizer USD cost must be recorded"
    );

    let saw_degraded_event = events.lock().iter().any(|ev| {
        matches!(
            ev,
            AgentEvent::ContextCompacted {
                summarizer_degraded: true,
                tokens_before: 12_000,
                tokens_after: 1_500,
                ..
            }
        )
    });
    assert!(
        saw_degraded_event,
        "observer must receive ContextCompacted with summarizer_degraded=true"
    );

    app.close().await;
}

// ============================================================================
// TOP-06: Persistent SessionRecoveryState (StripImages & StripReasoning),
// disable_reasoning threading, duplicate notice guard, model-switch clear,
// and UsageCheckpoint unblocked!
// ============================================================================
#[tokio::test]
async fn top06_persistent_recovery_state_disable_reasoning_and_unblocked_usage_checkpoint() {
    struct RecoveryMockTransport {
        requests: Arc<Mutex<Vec<Value>>>,
    }
    #[async_trait]
    impl HttpTransport for RecoveryMockTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let body_json: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            self.requests.lock().push(body_json.clone());
            let body_str = String::from_utf8_lossy(&req.body);
            let mut h = BTreeMap::new();
            let model = body_json.get("model").and_then(Value::as_str).unwrap_or("");
            if model == "no-vision" && body_str.contains("image_url") {
                h.insert("content-type".to_string(), "application/json".to_string());
                return Ok(HttpResponse {
                    status: 400,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        br#"{"error":{"message":"image input not supported by this model"}}"#,
                    ))])),
                });
            }
            if model == "no-reason" && body_json.get("reasoning_effort").is_some() {
                h.insert("content-type".to_string(), "application/json".to_string());
                return Ok(HttpResponse {
                    status: 400,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        br#"{"error":{"message":"invalid signature in thinking block"}}"#,
                    ))])),
                });
            }

            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let resp = json!({
                "id": "chatcmpl-rec",
                "choices": [{ "index": 0, "delta": { "role": "assistant", "content": "recovered ok" }, "finish_reason": "stop" }],
                "usage": { "prompt_tokens": 1234, "completion_tokens": 12 }
            });
            let payload = format!("data: {resp}\n\ndata: [DONE]\n\n");
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    payload.into_bytes(),
                ))])),
            })
        }
    }

    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            RecoveryMockTransport {
                requests: Arc::clone(&requests),
            },
        ))),
        json!({
            "providers": {
                "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": {
                "nv": { "id": "no-vision", "provider": "oai" },
                "vis": { "id": "gpt-4o", "provider": "oai" },
                "nr": { "id": "no-reason", "provider": "oai", "reasoning": true }
            },
            "default_model": "nv"
        }),
    )
    .await
    .unwrap();

    let store = Arc::new(InMemorySessionStore::new());
    let engine = mount_engine(
        &app,
        EnginePlugin::new().with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>),
        allow_all_cfg(),
    )
    .await;

    let img = UserContent::Image(ImageContent {
        mime_type: "image/png".to_string(),
        data: "iVBORw0KGgo=".to_string(),
        is_url: false,
    });

    // Run 1 on `nv` with an image: hits HTTP 400 once, activates StripImages, retries and succeeds.
    let mut r1 = RunRequest::user_text("s-rec-img", "see");
    r1.input.push(img.clone());
    r1.model = Some("nv".to_string());
    let res1 = engine.run(r1, None).await.unwrap();
    assert_eq!(res1.status, RunStatus::Completed);
    assert_eq!(requests.lock().len(), 2, "Run 1 should 400 once then retry");

    // Verify recovery state AND UsageCheckpoint persisted!
    let rec1 = store.load("s-rec-img").await.unwrap().unwrap();
    assert!(
        rec1.recovery.should_strip_images("oai:no-vision"),
        "StripImages must persist in SessionRecord.recovery: {:?}",
        rec1.recovery
    );
    let uc1 = rec1
        .usage_checkpoint
        .expect("UsageCheckpoint must NOT be permanently disabled when strip_images is active");
    assert_eq!(uc1.measured_prompt_tokens, 1234);

    // Run 2 on SAME session + SAME model `nv` with another image:
    // MUST strip upfront on attempt 1 (only 1 HTTP request, ZERO HTTP 400, ZERO duplicate notice)!
    requests.lock().clear();
    let mut r2 = RunRequest::user_text("s-rec-img", "see2");
    r2.input.push(img.clone());
    r2.model = Some("nv".to_string());
    let res2 = engine.run(r2, None).await.unwrap();
    assert_eq!(res2.status, RunStatus::Completed);
    assert_eq!(
        requests.lock().len(),
        1,
        "Run 2 must not re-hit HTTP 400 once StripImages is persisted"
    );
    let rec2 = store.load("s-rec-img").await.unwrap().unwrap();
    let notice_count = rec2
        .messages
        .iter()
        .filter(|m| {
            matches!(
                m,
                Message::User { synthetic: true, content, .. }
                    if content.iter().any(|c| matches!(c, UserContent::Text { text } if text.contains("kind=\"image_strip\"")))
            )
        })
        .count();
    assert_eq!(
        notice_count, 1,
        "must never append duplicate <harness_notice kind=\"image_strip\">"
    );

    // Run 3 on SAME session switched to vision model `vis`:
    // stale StripImages flag MUST clear automatically and image MUST reach provider!
    requests.lock().clear();
    let mut r3 = RunRequest::user_text("s-rec-img", "see3");
    r3.input.push(img.clone());
    r3.model = Some("vis".to_string());
    let res3 = engine.run(r3, None).await.unwrap();
    assert_eq!(res3.status, RunStatus::Completed);
    let req3_str = serde_json::to_string(&requests.lock()[0]).unwrap();
    assert!(
        req3_str.contains("image_url"),
        "model switch must clear stale StripImages flag and send image"
    );
    let rec3 = store.load("s-rec-img").await.unwrap().unwrap();
    assert!(rec3.recovery.is_empty());

    // Part B: StripReasoning persists & threads `disable_reasoning: true` and keeps UsageCheckpoint!
    requests.lock().clear();
    let mut rr1 = RunRequest::user_text("s-rec-reason", "think");
    rr1.model = Some("nr".to_string());
    rr1.provider_options = WireStreamOptions {
        reasoning_effort: Some(elfin_ir::ReasoningEffort::High),
        ..WireStreamOptions::default()
    };
    let rres1 = engine.run(rr1, None).await.unwrap();
    assert_eq!(rres1.status, RunStatus::Completed);
    assert_eq!(requests.lock().len(), 2);
    let rrec1 = store.load("s-rec-reason").await.unwrap().unwrap();
    assert!(rrec1.recovery.should_strip_reasoning("oai:no-reason"));
    assert_eq!(
        rrec1
            .usage_checkpoint
            .as_ref()
            .unwrap()
            .measured_prompt_tokens,
        1234
    );

    // Run 2 on `nr`: reasoning_effort suppressed immediately on attempt 1 (zero 400 retry).
    requests.lock().clear();
    let mut rr2 = RunRequest::user_text("s-rec-reason", "think again");
    rr2.model = Some("nr".to_string());
    rr2.provider_options = WireStreamOptions {
        reasoning_effort: Some(elfin_ir::ReasoningEffort::High),
        ..WireStreamOptions::default()
    };
    let rres2 = engine.run(rr2, None).await.unwrap();
    assert_eq!(rres2.status, RunStatus::Completed);
    assert_eq!(
        requests.lock().len(),
        1,
        "Run 2 on `nr` must suppress reasoning immediately from persisted recovery"
    );

    app.close().await;
}

// ============================================================================
// TOP-13a: `before_tool` decoupled from per-tool timeout & `after_tool` gets
// dedicated 5s grace window instead of reusing expired execution deadline.
// ============================================================================
#[tokio::test]
async fn top13_before_tool_decoupled_and_after_tool_has_grace_window() {
    struct SlowHooksPolicy {
        before_delay: Duration,
        after_delay: Duration,
    }
    impl ToolPolicy for SlowHooksPolicy {
        fn before_tool(
            &self,
            _ctx: ToolCallContext,
            _cancel: CancelToken,
        ) -> BoxFuture<EngineResult<ToolDecision>> {
            let d = self.before_delay;
            Box::pin(async move {
                tokio::time::sleep(d).await;
                Ok(ToolDecision::Allow)
            })
        }

        fn after_tool(
            &self,
            _ctx: ToolCallContext,
            output: ToolExecutionOutput,
            _cancel: CancelToken,
        ) -> BoxFuture<EngineResult<ToolExecutionOutput>> {
            let d = self.after_delay;
            Box::pin(async move {
                tokio::time::sleep(d).await;
                Ok(output)
            })
        }
    }

    let app = App::new();
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(&[("c1", "slow_finish", "{}")], "tool_calls", 10, 5),
        openai_text_tape("all good", "stop", 20, 5),
    ]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();

    // Tool takes 50ms inside a 65ms effective_timeout; before_tool takes 90ms (exceeds 65ms
    // effective_timeout!), and after_tool takes 70ms (pushes total well past 65ms!).
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![ToolSpec::read_only_parallel(tool_def("slow_finish"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(|_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(ToolExecutionOutput::ok_text("real tool output"))
            })
        }),
    });
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), json!({}))
        .await
        .unwrap();

    let engine = mount_engine(
        &app,
        EnginePlugin::new().with_tool_policy(Arc::new(SlowHooksPolicy {
            before_delay: Duration::from_millis(90),
            after_delay: Duration::from_millis(70),
        })),
        allow_all_cfg(),
    )
    .await;

    let mut req = RunRequest::user_text("s-hooks", "run tool");
    req.tool_timeout_ms = Some(65);
    let mut st = engine.run_stream(req, None).await.unwrap();
    let mut tool_text = None;
    while let Some(ev) = st.next().await {
        if let AgentEvent::ToolCallFinished { result, .. } = ev.event {
            if let Some(UserContent::Text { text }) = result.content.first() {
                tool_text = Some(text.clone());
            }
        }
    }
    let res = st.result().await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(
        tool_text.as_deref(),
        Some("real tool output"),
        "before_tool must not expire on effective_timeout and after_tool must use dedicated grace window"
    );

    app.close().await;
}

// ============================================================================
// TOP-13b: `max_tool_calls` not burned on policy denial or ContextRequired,
// and `check_tool_batch` emits paired ToolCallStarted + ToolCallFinished.
// ============================================================================
#[tokio::test]
async fn top13_budget_not_burned_on_denial_or_context_required_and_batch_reject_pairs_events() {
    struct SelectiveDenyPolicy;
    impl ToolPolicy for SelectiveDenyPolicy {
        fn before_tool(
            &self,
            ctx: ToolCallContext,
            _cancel: CancelToken,
        ) -> BoxFuture<EngineResult<ToolDecision>> {
            Box::pin(async move {
                if ctx.tool_name == "denied_tool" {
                    Ok(ToolDecision::Deny {
                        reason: "blocked by policy".to_string(),
                    })
                } else {
                    Ok(ToolDecision::Allow)
                }
            })
        }
    }

    let app = App::new();
    let replay = Arc::new(TapeReplayTransport::new(vec![
        // Turn 1: denied by policy (must NOT consume max_tool_calls=1)
        openai_tool_calls_tape(&[("c_deny", "denied_tool", "{}")], "tool_calls", 10, 5),
        // Turn 2: ContextRequired rejection (must NOT consume max_tool_calls=1)
        openai_tool_calls_tape(&[("c_ctx", "ctx_req_tool", "{}")], "tool_calls", 15, 5),
        // Turn 3: real allowed execution (consumes the 1 allowed tool call!)
        openai_tool_calls_tape(&[("c_real", "real_tool", "{}")], "tool_calls", 20, 5),
        // Turn 4: final answer
        openai_text_tape("completed after denials", "stop", 25, 5),
        // Run 2: 2-tool batch exceeding max_tool_calls=1 -> must emit paired Started+Finished
        openai_tool_calls_tape(
            &[("b1", "real_tool", "{}"), ("b2", "real_tool", "{}")],
            "tool_calls",
            10,
            5,
        ),
    ]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();

    let tools_svc = Arc::new(MockToolsService {
        specs: vec![
            ToolSpec::serial(tool_def("denied_tool")),
            ToolSpec::serial(tool_def("ctx_req_tool")),
            ToolSpec::read_only_parallel(tool_def("real_tool")),
        ],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(|req| {
            Box::pin(async move {
                if req.name == "ctx_req_tool" {
                    let mut out = ToolExecutionOutput::err_text("read file first");
                    out.metadata = serde_json::to_value(ToolResultDetails::ContextRequired).ok();
                    Ok(out)
                } else {
                    Ok(ToolExecutionOutput::ok_text("real ok"))
                }
            })
        }),
    });
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), json!({}))
        .await
        .unwrap();

    let engine = mount_engine(
        &app,
        EnginePlugin::new().with_tool_policy(Arc::new(SelectiveDenyPolicy)),
        allow_all_cfg(),
    )
    .await;

    // Run 1: budget max_tool_calls=1 survives denial + ContextRequired and executes `real_tool`.
    let mut r1 = RunRequest::user_text("s-budget-clean", "go");
    r1.budget = Some(TurnBudget {
        max_turns: Some(10),
        max_tool_calls: Some(1),
        max_wall_time_ms: None,
        max_cost_usd: None,
    });
    let res1 = engine.run(r1, None).await.unwrap();
    assert_eq!(res1.status, RunStatus::Completed);
    assert_eq!(res1.tool_calls, 1);
    assert_eq!(
        res1.final_message.unwrap().text(),
        "completed after denials"
    );

    // Run 2: batch rejection emits matching ToolCallStarted before every ToolCallFinished!
    let mut r2 = RunRequest::user_text("s-batch-pair", "two tools");
    r2.budget = Some(TurnBudget {
        max_turns: Some(10),
        max_tool_calls: Some(1),
        max_wall_time_ms: None,
        max_cost_usd: None,
    });
    let mut st2 = engine.run_stream(r2, None).await.unwrap();
    let mut started_ids = Vec::new();
    let mut finished_ids = Vec::new();
    while let Some(ev) = st2.next().await {
        match ev.event {
            AgentEvent::ToolCallStarted { tool_call_id, .. } => started_ids.push(tool_call_id),
            AgentEvent::ToolCallFinished { result, .. } => finished_ids.push(result.tool_call_id),
            _ => {}
        }
    }
    let res2 = st2.result().await.unwrap();
    assert_eq!(res2.status, RunStatus::BudgetExceeded);
    assert_eq!(started_ids, vec!["b1".to_string(), "b2".to_string()]);
    assert_eq!(finished_ids, vec!["b1".to_string(), "b2".to_string()]);

    app.close().await;
}

// ============================================================================
// TOP-13c + TOP-22: Immediate mid-stream steer wakeup & TurnWithdrawn emission
// on both steer and cancel.
// ============================================================================
#[tokio::test]
async fn top13_and_top22_mid_stream_steer_interrupts_immediately_and_emits_turn_withdrawn() {
    struct RunawayStreamTransport {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl HttpTransport for RunawayStreamTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            if idx == 0 || idx == 2 {
                // Emit one partial chunk, then stall forever (simulating runaway CoT stream).
                let first = Bytes::from_static(
                    b"data: {\"id\":\"s1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"runaway text\"}}]}\n\n",
                );
                let body = futures_util::stream::once(async move { Ok(first) })
                    .chain(futures_util::stream::pending());
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(body),
                })
            } else {
                let done = "data: {\"id\":\"s2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"steered answer\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        done.as_bytes(),
                    ))])),
                })
            }
        }
    }

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            RunawayStreamTransport {
                calls: Arc::new(AtomicUsize::new(0)),
            },
        ))),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    let engine = mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;

    // Part 1: Mid-stream steer interrupts stalled stream immediately and emits TurnWithdrawn!
    let mut st = engine
        .run_stream(RunRequest::user_text("s-mid-steer", "go"), None)
        .await
        .unwrap();
    let mut steered = false;
    let mut withdrawn = None;
    let res = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = st.next().await {
            match ev.event {
                AgentEvent::ModelEvent {
                    event: elfin_ir::AssistantMessageEvent::TextDelta { .. },
                    ..
                } if !steered => {
                    steered = true;
                    engine
                        .steer(SteerRequest::user_text("s-mid-steer", "pivot now"))
                        .unwrap();
                }
                AgentEvent::TurnWithdrawn {
                    turn,
                    reason,
                    withdrawn_chars,
                } => {
                    withdrawn = Some((turn, reason, withdrawn_chars));
                }
                _ => {}
            }
        }
        st.result().await.unwrap()
    })
    .await
    .expect("mid-stream steer must interrupt runaway stream immediately");

    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(res.final_message.unwrap().text(), "steered answer");
    assert_eq!(
        withdrawn,
        Some((1, "steered".to_string(), "runaway text".len()))
    );

    // Part 2: Mid-stream cancel also emits TurnWithdrawn with reason="cancelled"!
    let mut st2 = engine
        .run_stream(RunRequest::user_text("s-mid-cancel", "go2"), None)
        .await
        .unwrap();
    let mut cancelled = false;
    let mut withdrawn2 = None;
    while let Some(ev) = st2.next().await {
        match ev.event {
            AgentEvent::ModelEvent {
                event: elfin_ir::AssistantMessageEvent::TextDelta { .. },
                ..
            } if !cancelled => {
                cancelled = true;
                engine.cancel("s-mid-cancel").unwrap();
            }
            AgentEvent::TurnWithdrawn {
                turn,
                reason,
                withdrawn_chars,
            } => {
                withdrawn2 = Some((turn, reason, withdrawn_chars));
            }
            _ => {}
        }
    }
    let res2 = st2.result().await.unwrap();
    assert_eq!(res2.status, RunStatus::Cancelled);
    assert_eq!(
        withdrawn2,
        Some((1, "cancelled".to_string(), "runaway text".len()))
    );

    app.close().await;
}

// ============================================================================
// TOP-05 fallback: `/compact` uses `lookup_known_model` when provider@1 does
// not list the session's model.
// ============================================================================
#[tokio::test]
async fn top05_compact_session_falls_back_to_catalog_lookup_known_model() {
    #[derive(Debug, PartialEq, Eq)]
    struct CapturedCaps {
        window: Option<u32>,
        max_out: Option<u32>,
        reasoning: bool,
    }
    struct InspectPolicy {
        captured: Arc<Mutex<Option<CapturedCaps>>>,
    }
    impl ContextPolicy for InspectPolicy {
        fn prepare_context(
            &self,
            view: ContextView<'_>,
        ) -> BoxFuture<EngineResult<PreparedContext>> {
            let ctx = Context {
                system_prompt: view.system_prompt.map(str::to_string),
                messages: view.messages.to_vec(),
                tools: view.tools.to_vec(),
                tool_choice: view.tool_choice.cloned(),
            };
            Box::pin(async move {
                Ok(PreparedContext {
                    context: ctx,
                    new_checkpoint: None,
                    decision: CompactionDecision::default(),
                    summarizer_usage: None,
                })
            })
        }
        fn compact_context(
            &self,
            view: ContextView<'_>,
        ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
            *self.captured.lock() = Some(CapturedCaps {
                window: view.model_context_window,
                max_out: view.model_max_output_tokens,
                reasoning: view.model_reasoning,
            });
            Box::pin(async { Ok(None) })
        }
    }

    let app = App::new();
    let replay = Arc::new(TapeReplayTransport::new(vec![]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    let store = Arc::new(InMemorySessionStore::new());
    // Seed a session whose last assistant message used `o3` (not registered in provider_cfg_oai).
    store
        .append(
            "s-cat",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![
                    Message::user_text("hi"),
                    Message::Assistant(AssistantMessage {
                        content: vec![ContentBlock::Text {
                            text: "ok".to_string(),
                            phase: None,
                            item_id: None,
                            is_refusal: false,
                        }],
                        api: Api::OpenAiCompletions,
                        provider: "openai".to_string(),
                        model: "o3".to_string(),
                        usage: Usage::default(),
                        stop_reason: StopReason::Stop,
                        error_message: None,
                        response_id: None,
                        timestamp: 1,
                    }),
                ],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .await
        .unwrap();

    let captured = Arc::new(Mutex::new(None));
    let engine = mount_engine(
        &app,
        EnginePlugin::new()
            .with_session_store(store)
            .with_context_policy(Arc::new(InspectPolicy {
                captured: Arc::clone(&captured),
            })),
        allow_all_cfg(),
    )
    .await;

    let _ = engine.compact_session("s-cat").await.unwrap();
    let known_o3 = elfin_ir::catalog::lookup_known_model("o3").expect("o3 in catalog");
    assert_eq!(
        *captured.lock(),
        Some(CapturedCaps {
            window: Some(known_o3.context_window),
            max_out: Some(known_o3.max_tokens),
            reasoning: known_o3.reasoning,
        })
    );
    app.close().await;
}
