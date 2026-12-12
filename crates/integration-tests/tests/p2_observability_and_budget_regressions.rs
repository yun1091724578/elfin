use bytes::Bytes;
use corin::core::{
    App, BoxFuture, CallInterceptor, CallInvocation, CancelToken, Config, Ctx, ErrorPayload,
    InterceptDecision, Level, Outcome, TraceRecord, TraceSink,
};
use elfin_engine::{
    AgentEvent, AgentEventEnvelope, AtomicRunIdGenerator, EnginePlugin, EnginePluginConfig,
    EnginePolicies, EngineService, InMemorySessionStore, RunIdGenerator, RunObserver, RunRequest,
    RunStatus, SessionSlotState, SystemClock, TurnBudget,
};
use elfin_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use elfin_tools::ToolsPlugin;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn p2_atomic_run_id_generator_default_starts_at_run_1() {
    let gen_default = AtomicRunIdGenerator::default();
    let gen_new = AtomicRunIdGenerator::new();
    assert_eq!(gen_default.next_run_id(), "run-1");
    assert_eq!(gen_new.next_run_id(), "run-1");
}

struct HungObserver;
impl RunObserver for HungObserver {
    fn on_event(&self, _ctx: &Ctx, _envelope: &AgentEventEnvelope) -> BoxFuture<()> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
    }
}

struct CountingObserver(Arc<AtomicUsize>);
impl RunObserver for CountingObserver {
    fn on_event(&self, _ctx: &Ctx, envelope: &AgentEventEnvelope) -> BoxFuture<()> {
        let count = Arc::clone(&self.0);
        let is_started_or_finished = matches!(
            envelope.event,
            AgentEvent::RunStarted { .. } | AgentEvent::RunCompleted { .. }
        );
        Box::pin(async move {
            if is_started_or_finished {
                count.fetch_add(1, Ordering::Relaxed);
            }
        })
    }
}

#[tokio::test]
async fn p2_hung_observer_does_not_starve_subsequent_observer() {
    let tape = TapeReplayTransport::new(vec![TapeEntry {
        url: "http://mock.local/v1/chat/completions".into(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
        chunks: vec![
            format!(
                "data: {}\n\n",
                json!({
                    "choices": [{ "delta": { "content": "hi" }, "finish_reason": "stop" }]
                })
            )
            .into_bytes(),
            Bytes::from("data: [DONE]\n\n").to_vec(),
        ],
        send_error: None,
        stream_error: None,
    }]);

    let app = App::new();
    let warn_logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let warn_logs_sink = Arc::clone(&warn_logs);
    app.root.store.set_log_sink(Arc::new(move |level, _, msg| {
        if matches!(level, Level::Warn) {
            warn_logs_sink.lock().unwrap().push(msg.to_string());
        }
    }));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(tape))),
        json!({
            "providers": {
                "openai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": { "gpt-4o": { "id": "gpt-4o", "provider": "openai" } },
            "default_model": "gpt-4o"
        }),
    )
    .await
    .expect("provider");

    let seen = Arc::new(AtomicUsize::new(0));
    let policies = EnginePolicies {
        observers: vec![
            Arc::new(HungObserver),
            Arc::new(CountingObserver(Arc::clone(&seen))),
        ],
        ..Default::default()
    };
    let svc = EngineService::with_dependencies_and_policies(
        &app.root,
        EnginePluginConfig {
            default_model: Some("gpt-4o".into()),
            ..EnginePluginConfig::default()
        },
        Arc::new(InMemorySessionStore::new()),
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
        policies,
    )
    .expect("engine");

    let res = svc
        .run(RunRequest::user_text("s-obs", "hello"), None)
        .await
        .expect("run");
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(
        seen.load(Ordering::Relaxed),
        2,
        "second observer must still receive RunStarted and RunCompleted"
    );
    let warns = warn_logs.lock().unwrap().clone();
    assert!(
        warns
            .iter()
            .any(|m| m.contains("observer[0] timed out") && m.contains("terminal settlement")),
        "expected Corin warn log for terminal observer timeout, got: {warns:?}"
    );
    let snap = svc.get_session("s-obs").await.expect("snapshot");
    assert_eq!(snap.slot_state, SessionSlotState::Idle);
    assert!(snap.can_accept_run());
}

struct SlowRunStartObserver;
impl RunObserver for SlowRunStartObserver {
    fn on_event(&self, _ctx: &Ctx, envelope: &AgentEventEnvelope) -> BoxFuture<()> {
        let is_started = matches!(envelope.event, AgentEvent::RunStarted { .. });
        Box::pin(async move {
            if is_started {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
    }
}

#[tokio::test]
async fn p2_wall_time_expired_before_stream_returns_budget_exceeded() {
    let app = App::new();
    let warn_logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let warn_logs_sink = Arc::clone(&warn_logs);
    app.root.store.set_log_sink(Arc::new(move |level, _, msg| {
        if matches!(level, Level::Warn) {
            warn_logs_sink.lock().unwrap().push(msg.to_string());
        }
    }));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![]),
        ))),
        json!({
            "providers": {
                "openai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": { "gpt-4o": { "id": "gpt-4o", "provider": "openai" } },
            "default_model": "gpt-4o"
        }),
    )
    .await
    .expect("provider");

    let policies = EnginePolicies {
        observers: vec![Arc::new(SlowRunStartObserver)],
        ..Default::default()
    };
    let svc = EngineService::with_dependencies_and_policies(
        &app.root,
        EnginePluginConfig {
            default_model: Some("gpt-4o".into()),
            default_budget: TurnBudget {
                max_turns: Some(4),
                max_tool_calls: Some(4),
                max_wall_time_ms: Some(1),
                max_cost_usd: None,
            },
            ..EnginePluginConfig::default()
        },
        Arc::new(InMemorySessionStore::new()),
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
        policies,
    )
    .expect("engine");

    let res = svc
        .run(RunRequest::user_text("s-wall", "hello"), None)
        .await
        .expect("run");
    assert_eq!(res.status, RunStatus::BudgetExceeded);
}

struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);
impl TraceSink for TraceCollector {
    fn record(&self, record: TraceRecord) {
        self.0.lock().unwrap().push(record);
    }
}

struct DenyToolsExecuteInterceptor {
    before_calls: Arc<AtomicUsize>,
    after_calls: Arc<AtomicUsize>,
    saw_tools_execute: Arc<AtomicUsize>,
}

impl CallInterceptor for DenyToolsExecuteInterceptor {
    fn name(&self) -> &str {
        "deny-tools-execute"
    }

    fn before_call(
        &self,
        call: CallInvocation,
        _args: Config,
        _cancel: CancelToken,
    ) -> BoxFuture<std::result::Result<InterceptDecision, ErrorPayload>> {
        self.before_calls.fetch_add(1, Ordering::Relaxed);
        let is_tools_exec = call.service.as_ref() == "tools@1"
            && matches!(call.method.as_ref(), "execute" | "execute_stream");
        if is_tools_exec {
            self.saw_tools_execute.fetch_add(1, Ordering::Relaxed);
        }
        Box::pin(async move {
            if is_tools_exec {
                Ok(InterceptDecision::Deny(
                    ErrorPayload::new("blocked by test interceptor")
                        .with_code("policy.denied")
                        .with_category("business")
                        .with_certainty("not_executed")
                        .with_retry("never"),
                ))
            } else {
                Ok(InterceptDecision::Allow)
            }
        })
    }

    fn after_call(
        &self,
        _call: &CallInvocation,
        _outcome: &Outcome,
        _duration: std::time::Duration,
    ) {
        self.after_calls.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn p2_adr0014_span_tree_and_call_interceptor_cover_engine_provider_and_tools() {
    let ws = std::env::temp_dir().join(format!("elfin_p2_adr0014_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws).expect("create temp ws");
    std::fs::write(ws.join("note.txt"), "secret-content").expect("write note");

    let tape = TapeReplayTransport::new(vec![
        TapeEntry {
            url: "http://mock.local/v1/chat/completions".into(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 200,
            response_headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
            chunks: vec![
                format!(
                    "data: {}\n\n",
                    json!({
                        "choices": [{
                            "index": 0,
                            "delta": {
                                "tool_calls": [{
                                    "index": 0,
                                    "id": "tc-1",
                                    "type": "function",
                                    "function": {
                                        "name": "read_file",
                                        "arguments": "{\"path\":\"note.txt\"}"
                                    }
                                }]
                            },
                            "finish_reason": "tool_calls"
                        }]
                    })
                )
                .into_bytes(),
                Bytes::from("data: [DONE]\n\n").to_vec(),
            ],
            send_error: None,
            stream_error: None,
        },
        TapeEntry {
            url: "http://mock.local/v1/chat/completions".into(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 200,
            response_headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
            chunks: vec![
                format!(
                    "data: {}\n\n",
                    json!({
                        "choices": [{
                            "index": 0,
                            "delta": { "content": "done" },
                            "finish_reason": "stop"
                        }]
                    })
                )
                .into_bytes(),
                Bytes::from("data: [DONE]\n\n").to_vec(),
            ],
            send_error: None,
            stream_error: None,
        },
    ]);

    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));

    let before_calls = Arc::new(AtomicUsize::new(0));
    let after_calls = Arc::new(AtomicUsize::new(0));
    let saw_tools_execute = Arc::new(AtomicUsize::new(0));
    app.add_call_interceptor(Arc::new(DenyToolsExecuteInterceptor {
        before_calls: Arc::clone(&before_calls),
        after_calls: Arc::clone(&after_calls),
        saw_tools_execute: Arc::clone(&saw_tools_execute),
    }));

    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(tape))),
        json!({
            "providers": {
                "openai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": { "gpt-4o": { "id": "gpt-4o", "provider": "openai" } },
            "default_model": "gpt-4o"
        }),
    )
    .await
    .expect("provider");

    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.to_string_lossy(),
            "enable_shell": false
        }),
    )
    .await
    .expect("tools");

    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "gpt-4o" }),
    )
    .await
    .expect("engine");

    let raw_res = app
        .root
        .call_iface(
            "engine@1",
            1,
            "run",
            serde_json::to_value(RunRequest::user_text("s-adr0014", "read note"))
                .expect("serialize RunRequest"),
        )
        .await
        .expect("engine@1::run");
    assert_eq!(raw_res["status"], json!("completed"));

    let entered = before_calls.load(Ordering::Relaxed);
    assert!(
        entered >= 4,
        "expected engine + tools::list + provider + tools::execute, got {entered}"
    );
    assert_eq!(
        after_calls.load(Ordering::Relaxed),
        entered,
        "after_call must unwind every entered before_call"
    );
    assert_eq!(saw_tools_execute.load(Ordering::Relaxed), 1);

    let recs = traces.lock().unwrap().clone();
    let engine_span = recs
        .iter()
        .find(|r| r.name.as_ref() == "engine@1.run")
        .expect("engine@1.run trace");
    assert_ne!(engine_span.call_id, 0);
    let child_spans: Vec<&TraceRecord> = recs
        .iter()
        .filter(|r| {
            r.name.as_ref().starts_with("provider@1.") || r.name.as_ref().starts_with("tools@1.")
        })
        .collect();
    assert!(!child_spans.is_empty());
    for child in child_spans {
        assert_ne!(child.call_id, 0);
        assert_eq!(
            child.parent_call_id, engine_span.call_id,
            "child span {} must link to engine@1.run",
            child.name
        );
    }

    app.close().await;
    let _ = std::fs::remove_dir_all(&ws);
}
