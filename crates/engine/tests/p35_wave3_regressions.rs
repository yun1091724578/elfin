mod common;

use async_trait::async_trait;
use bytes::Bytes;
use common::{mount_engine, openai_text_tape, provider_cfg_oai, Latch};
use corin::core::{App, BoxFuture};
use elfin_engine::{
    AgentEvent, AgentEventEnvelope, CompactionDecision, CompactionStage, Context, ContextPolicy,
    ContextView, EnginePlugin, EngineResult, Message, PreparedContext, RunRequest, RunStatus,
    SteerRequest, TurnBudget, UserContent, EVENT_AGENT_ANY, EVENT_AGENT_RUN_FINISHED,
    EVENT_AGENT_RUN_STARTED, EVENT_AGENT_TURN_STARTED,
};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeReplayTransport,
};
use futures_util::StreamExt;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test(start_paused = true)]
async fn latch_open_before_subscribe_is_visible_to_future_waiters() {
    let latch = Latch::new();
    latch.open();
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(1), latch.wait())
            .await
            .expect("open must survive an interval without waiters");
    }
}

#[tokio::test]
async fn final_tool_turn_returns_steers_at_turn_limit() {
    check_final_tool_steers(
        TurnBudget {
            max_turns: Some(1),
            ..Default::default()
        },
        elfin_engine::BudgetExceededReason::MaxTurns,
    )
    .await;
}

#[tokio::test]
async fn final_tool_turn_returns_steers_at_cost_limit() {
    check_final_tool_steers(
        TurnBudget {
            max_cost_usd: Some(0.000001),
            ..Default::default()
        },
        elfin_engine::BudgetExceededReason::MaxCostUsd,
    )
    .await;
}

async fn check_final_tool_steers(budget: TurnBudget, reason: elfin_engine::BudgetExceededReason) {
    use common::{
        mount_allow_all_engine, openai_tool_calls_tape, tool_def, MockToolsPlugin, MockToolsService,
    };
    use elfin_engine::{ToolExecutionOutput, ToolSpec};
    use tokio::sync::Notify;

    let app = App::new();
    let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
        &[("c1", "step", "{}")],
        "tool_calls",
        10,
        5,
    )]));
    let mut cfg = provider_cfg_oai();
    cfg["models"]["m"]["cost"] =
        json!({"input":1.0,"output":1.0,"cache_read":0.0,"cache_write":0.0});
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        cfg,
    )
    .await
    .unwrap();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered = started.clone();
    let released = release.clone();
    let svc = Arc::new(MockToolsService {
        specs: vec![ToolSpec::serial(tool_def("step"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(move |_| {
            let released = released.clone();
            entered.notify_one();
            Box::pin(async move {
                released.notified().await;
                Ok(ToolExecutionOutput::ok_text("done"))
            })
        }),
    });
    app.plugin(Arc::new(MockToolsPlugin { svc }), serde_json::Value::Null)
        .await
        .unwrap();
    let engine = mount_allow_all_engine(&app).await;
    let mut req = RunRequest::user_text("last-tool", "start");
    req.budget = Some(budget);
    let mut stream = engine.run_stream(req, None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .unwrap();
    let mut expected = Vec::new();
    for text in ["first", "second"] {
        let steer = SteerRequest::user_text("last-tool", text);
        expected.push(steer.content.clone());
        assert!(engine.steer(steer).unwrap().accepted);
    }
    release.notify_one();
    let mut applied = false;
    while let Some(ev) = stream.next().await {
        applied |= matches!(ev.event, AgentEvent::SteerApplied { .. });
    }
    let result = stream.result().await.unwrap();
    let snapshot = engine.get_session("last-tool").await.unwrap();
    app.close().await;
    assert_eq!(result.status, RunStatus::BudgetExceeded);
    assert_eq!(result.budget_reason, Some(reason));
    assert_eq!(result.unconsumed_steers, expected);
    assert!(!applied);
    assert_eq!(replay.captured_requests().len(), 1);
    common::assert_authoritative_history_invariants(&snapshot.messages);
    assert!(matches!(snapshot.messages.last(), Some(Message::ToolResult(r)) if !r.is_error));
}

// ============================================================================
// 1. Pre-stream steer MUST NOT call record_turn_completed() when 0 LLM calls occurred
// ============================================================================
#[tokio::test]
async fn pre_stream_steer_does_not_consume_turn_budget() {
    struct PausingContextPolicy {
        entered: Arc<Latch>,
        release: Arc<Latch>,
        calls: Arc<AtomicUsize>,
    }

    impl ContextPolicy for PausingContextPolicy {
        fn prepare_context(
            &self,
            view: ContextView<'_>,
        ) -> BoxFuture<EngineResult<PreparedContext>> {
            let call_idx = self.calls.fetch_add(1, Ordering::SeqCst);
            let entered = Arc::clone(&self.entered);
            let release = Arc::clone(&self.release);
            let context = Context {
                system_prompt: view.system_prompt.map(str::to_string),
                messages: view.messages.to_vec(),
                tools: view.tools.to_vec(),
                tool_choice: view.tool_choice.cloned(),
            };
            let level = view.compaction_level;
            Box::pin(async move {
                if call_idx == 0 {
                    entered.open();
                    release.wait().await;
                }
                Ok(PreparedContext {
                    context,
                    new_checkpoint: None,
                    decision: CompactionDecision {
                        stage: CompactionStage::None,
                        cut_at: None,
                        tokens_before: 0,
                        tokens_after: 0,
                        heuristic_tokens_after: 0,
                        compaction_level: level,
                        summarizer_degraded: false,
                        thresholds: None,
                        boundary_deferred: false,
                    },
                    summarizer_usage: None,
                })
            })
        }
    }

    struct CountingTransport {
        calls: Arc<AtomicUsize>,
        bodies: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl HttpTransport for CountingTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.bodies
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&req.body).to_string());
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let body = "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"answered with steer\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                    body.as_bytes(),
                ))])),
            })
        }
    }

    let entered = Arc::new(Latch::new());
    let release = Arc::new(Latch::new());
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            CountingTransport {
                calls: Arc::clone(&provider_calls),
                bodies: Arc::clone(&bodies),
            },
        ))),
        provider_cfg_oai(),
    )
    .await
    .unwrap();

    let engine = mount_engine(
        &app,
        EnginePlugin::new().with_context_policy(Arc::new(PausingContextPolicy {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            calls: Arc::new(AtomicUsize::new(0)),
        })),
        json!({ "approval_mode": "allow_all" }),
    )
    .await;

    let mut req = RunRequest::user_text("pre-steer-1", "initial question");
    req.budget = Some(TurnBudget {
        max_turns: Some(1),
        max_tool_calls: Some(10),
        max_wall_time_ms: None,
        max_cost_usd: None,
    });
    let mut stream = engine.run_stream(req, None).await.unwrap();

    // Wait until turn 1 is inside prepare_context (BEFORE open_provider_stream), enqueue steer,
    // then release prepare_context. Zero LLM calls have occurred yet.
    entered.wait().await;
    engine
        .steer(SteerRequest::user_text(
            "pre-steer-1",
            "pivot before first llm call",
        ))
        .unwrap();
    release.open();

    let mut saw_steer_applied = false;
    let mut saw_withdrawn = false;
    while let Some(ev) = stream.next().await {
        match ev.event {
            AgentEvent::SteerApplied { .. } => saw_steer_applied = true,
            AgentEvent::TurnWithdrawn { .. } => saw_withdrawn = true,
            _ => {}
        }
    }
    let res = stream.result().await.unwrap();

    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(
        res.turns, 1,
        "pre-stream steer with 0 LLM calls must NOT burn a turn"
    );
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
    assert!(saw_steer_applied);
    assert!(!saw_withdrawn);
    assert_eq!(res.final_message.unwrap().text(), "answered with steer");
    {
        let sent = bodies.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(
            sent[0].contains("pivot before first llm call"),
            "first LLM call must include the pre-stream steer: {}",
            sent[0]
        );
    }
    let snap = engine.get_session("pre-steer-1").await.unwrap();
    assert!(snap.messages.iter().any(|m| matches!(
        m,
        Message::User { content, .. }
            if matches!(content.first(), Some(UserContent::Text { text }) if text == "pivot before first llm call")
    )));
    app.close().await;
}

// ============================================================================
// 2. Tool-call-only stream emits TurnWithdrawn with non-zero withdrawn_chars
// ============================================================================
#[tokio::test]
async fn tool_call_only_stream_steer_and_cancel_emit_turn_withdrawn() {
    struct ToolOnlyRunawayTransport {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl HttpTransport for ToolOnlyRunawayTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            if idx == 0 || idx == 2 {
                // Emit ONLY tool_calls delta (no text or thinking), then stall forever.
                let chunk = Bytes::from_static(
                    b"data: {\"id\":\"tc1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"src/lib.rs\\\"}\"}}]}}]}\n\n",
                );
                let body = futures_util::stream::once(async move { Ok(chunk) })
                    .chain(futures_util::stream::pending());
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(body),
                })
            } else {
                let done = "data: {\"id\":\"tc2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"pivoted ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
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
            ToolOnlyRunawayTransport {
                calls: Arc::new(AtomicUsize::new(0)),
            },
        ))),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    let engine = mount_engine(
        &app,
        EnginePlugin::new(),
        json!({ "approval_mode": "allow_all" }),
    )
    .await;
    let expected_arg_chars = r#"{"path":"src/lib.rs"}"#.chars().count();

    // Part A: Mid-stream steer during tool-call-only stream emits TurnWithdrawn with non-zero chars.
    let mut st = engine
        .run_stream(RunRequest::user_text("tc-steer", "go"), None)
        .await
        .unwrap();
    let mut steered = false;
    let mut withdrawn = None;
    let res = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = st.next().await {
            match ev.event {
                AgentEvent::ModelEvent {
                    event: elfin_ir::AssistantMessageEvent::ToolCallDelta { .. },
                    ..
                } if !steered => {
                    steered = true;
                    engine
                        .steer(SteerRequest::user_text("tc-steer", "stop calling tools"))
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
    .expect("tool-call-only steer must interrupt promptly");

    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(res.final_message.unwrap().text(), "pivoted ok");
    assert_eq!(
        withdrawn,
        Some((1, "steered".to_string(), expected_arg_chars))
    );

    // Part B: Mid-stream cancel during tool-call-only stream also emits TurnWithdrawn.
    let mut st2 = engine
        .run_stream(RunRequest::user_text("tc-cancel", "go2"), None)
        .await
        .unwrap();
    let mut cancelled = false;
    let mut withdrawn2 = None;
    let res2 = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = st2.next().await {
            match ev.event {
                AgentEvent::ModelEvent {
                    event: elfin_ir::AssistantMessageEvent::ToolCallDelta { .. },
                    ..
                } if !cancelled => {
                    cancelled = true;
                    engine.cancel("tc-cancel").unwrap();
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
        st2.result().await.unwrap()
    })
    .await
    .expect("tool-call-only cancel must interrupt promptly");

    assert_eq!(res2.status, RunStatus::Cancelled);
    assert_eq!(
        withdrawn2,
        Some((1, "cancelled".to_string(), expected_arg_chars))
    );
    app.close().await;
}

// ============================================================================
// 3. CorinEventObserver is opt-in (disabled by default; enabled via config or builder)
// ============================================================================
#[tokio::test]
async fn corin_event_observer_is_opt_in_by_default_and_works_when_enabled() {
    // Subcase A: Default config (`emit_corin_events = false`) emits ZERO Corin bus events.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "silent bus",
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
        let engine = mount_engine(
            &app,
            EnginePlugin::new(),
            json!({ "approval_mode": "allow_all" }),
        )
        .await;

        let bus_count = Arc::new(AtomicUsize::new(0));
        for topic in [
            EVENT_AGENT_ANY,
            EVENT_AGENT_RUN_STARTED,
            EVENT_AGENT_TURN_STARTED,
            EVENT_AGENT_RUN_FINISHED,
        ] {
            let count = Arc::clone(&bus_count);
            app.root.on(topic, move |_| {
                let count = Arc::clone(&count);
                Box::pin(async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    None
                })
            });
        }

        let res = engine
            .run(RunRequest::user_text("opt-out-default", "hi"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(
            bus_count.load(Ordering::SeqCst),
            0,
            "default EnginePlugin must NOT emit Corin bus events unless opted in"
        );
        app.close().await;
    }

    // Subcase B: Opt-in via `EnginePluginConfig::emit_corin_events = true`.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "opted in via cfg",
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
        let engine = mount_engine(
            &app,
            EnginePlugin::new(),
            json!({ "approval_mode": "allow_all", "emit_corin_events": true }),
        )
        .await;

        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        for topic in [
            EVENT_AGENT_RUN_STARTED,
            EVENT_AGENT_TURN_STARTED,
            EVENT_AGENT_RUN_FINISHED,
        ] {
            let seen = Arc::clone(&seen);
            app.root.on(topic, move |call| {
                let seen = Arc::clone(&seen);
                Box::pin(async move {
                    let _ = call.args[0]
                        .downcast::<AgentEventEnvelope>()
                        .expect("AgentEventEnvelope");
                    seen.lock().unwrap().push(topic.to_string());
                    None
                })
            });
        }

        let res = engine
            .run(RunRequest::user_text("opt-in-cfg", "hi"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                EVENT_AGENT_RUN_STARTED,
                EVENT_AGENT_TURN_STARTED,
                EVENT_AGENT_RUN_FINISHED,
            ]
        );
        app.close().await;
    }

    // Subcase C: Opt-in via `EnginePlugin::new().with_corin_events(true)`.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "opted in via builder",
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
        let engine = mount_engine(
            &app,
            EnginePlugin::new().with_corin_events(true),
            json!({ "approval_mode": "allow_all" }),
        )
        .await;

        let any_count = Arc::new(AtomicUsize::new(0));
        let any_in = Arc::clone(&any_count);
        app.root.on(EVENT_AGENT_ANY, move |_| {
            let any_in = Arc::clone(&any_in);
            Box::pin(async move {
                any_in.fetch_add(1, Ordering::SeqCst);
                None
            })
        });

        let res = engine
            .run(RunRequest::user_text("opt-in-builder", "hi"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(any_count.load(Ordering::SeqCst), 3);
        app.close().await;
    }
}

// ============================================================================
// 4. Mid-stream Idle timeout during reasoning withdraws partial turn & retries cleanly
// ============================================================================
#[tokio::test]
async fn mid_stream_idle_timeout_withdraws_and_retries_turn_cleanly() {
    replay_idle(false).await;
}

#[tokio::test]
async fn mid_stream_retry_does_not_repeat_an_already_committed_tool() {
    replay_idle(true).await;
}

async fn replay_idle(after_tool: bool) {
    struct MidStreamIdleThenOkTransport {
        after_tool: bool,
        attempts: Arc<AtomicUsize>,
        request_bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    #[async_trait]
    impl HttpTransport for MidStreamIdleThenOkTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.request_bodies.lock().unwrap().push(req.body.to_vec());
            let idx = self.attempts.fetch_add(1, Ordering::SeqCst);
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_string(), "text/event-stream".to_string());
            if self.after_tool && idx == 0 {
                let payload = concat!(
                    "data: {\"id\":\"first\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"write_once\",\"type\":\"function\",\"function\":{\"name\":\"commit_once\",\"arguments\":\"{}\"}}]}}]}\n\n",
                    "data: {\"id\":\"first\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: [DONE]\n\n"
                );
                return Ok(HttpResponse {
                    status: 200,
                    headers,
                    body: Box::pin(futures_util::stream::once(async {
                        Ok(Bytes::from_static(payload.as_bytes()))
                    })),
                });
            }
            if idx == usize::from(self.after_tool) {
                // Attempt 1 emits a reasoning_content delta and then stalls past idle timeout.
                let body = Box::pin(futures_util::stream::unfold(0u8, |step| async move {
                    match step {
                        0 => {
                            let chunk = "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"deep reasoning...\"}}]}\n\n";
                            Some((Ok(Bytes::from_static(chunk.as_bytes())), 1))
                        }
                        1 => {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            None
                        }
                        _ => None,
                    }
                }));
                Ok(HttpResponse {
                    status: 200,
                    headers,
                    body,
                })
            } else {
                // Attempt 2 completes cleanly.
                let payload = concat!(
                    "data: {\"id\":\"cmpl-2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"recovered cleanly\"}}]}\n\n",
                    "data: {\"id\":\"cmpl-2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
                    "data: [DONE]\n\n"
                );
                let body = Box::pin(futures_util::stream::once(async move {
                    Ok(Bytes::from_static(payload.as_bytes()))
                }));
                Ok(HttpResponse {
                    status: 200,
                    headers,
                    body,
                })
            }
        }
    }

    let attempts = Arc::new(AtomicUsize::new(0));
    let request_bodies = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(MidStreamIdleThenOkTransport {
        after_tool,
        attempts: Arc::clone(&attempts),
        request_bodies: Arc::clone(&request_bodies),
    });

    let app = App::new();
    let writes = Arc::new(AtomicUsize::new(0));
    if after_tool {
        let count = Arc::clone(&writes);
        let svc = Arc::new(common::MockToolsService {
            specs: vec![elfin_ir::ToolSpec::serial(common::tool_def("commit_once"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                assert_eq!(req.tool_call_id, "write_once");
                count.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(elfin_ir::ToolExecutionOutput::ok_text("committed")) })
            }),
        });
        app.plugin(Arc::new(common::MockToolsPlugin { svc }), json!({}))
            .await
            .unwrap();
    }
    let mut cfg = provider_cfg_oai();
    cfg["default_timeouts"] = json!({
        "first_chunk": { "secs": 5, "nanos": 0 },
        "idle": { "secs": 0, "nanos": 150_000_000 },
        "total": { "secs": 10, "nanos": 0 }
    });
    app.plugin(Arc::new(ProviderPlugin::with_transport(transport)), cfg)
        .await
        .unwrap();
    let engine = mount_engine(
        &app,
        EnginePlugin::new(),
        json!({ "approval_mode": "allow_all" }),
    )
    .await;

    let mut st = engine
        .run_stream(RunRequest::user_text("idle-retry-sess", "solve it"), None)
        .await
        .unwrap();
    let mut withdrawn = None;
    let mut terminal_count = 0;
    let res = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = st.next().await {
            terminal_count += usize::from(ev.event.is_terminal());
            if let AgentEvent::TurnWithdrawn {
                turn,
                reason,
                withdrawn_chars,
            } = ev.event
            {
                assert!(withdrawn.replace((turn, reason, withdrawn_chars)).is_none());
            }
        }
        st.result().await.unwrap()
    })
    .await
    .expect("mid-stream idle retry must finish well within 10s");

    assert_eq!(terminal_count, 1);
    assert_eq!(res.status, RunStatus::Completed, "result: {res:?}");
    assert_eq!(
        res.final_message.as_ref().map(|m| m.text()),
        Some("recovered cleanly".to_string())
    );
    let offset = usize::from(after_tool);
    assert_eq!(attempts.load(Ordering::SeqCst), 2 + offset);
    assert_eq!(writes.load(Ordering::SeqCst), offset);
    assert_eq!(
        withdrawn,
        Some((
            1 + u32::from(after_tool),
            "transient_stream_retry".to_string(),
            "deep reasoning...".len()
        ))
    );
    // Both attempts sent byte-identical request payloads (KV-cache prefix preserved!).
    {
        let bodies = request_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2 + offset);
        assert_eq!(bodies[offset], bodies[offset + 1]);
    }

    // No leaked partial or duplicate tool pair.
    let snap = engine.get_session("idle-retry-sess").await.unwrap();
    assert_eq!(snap.messages.len(), 2 + 2 * offset);
    common::assert_authoritative_history_invariants(&snap.messages);
    app.close().await;
}
