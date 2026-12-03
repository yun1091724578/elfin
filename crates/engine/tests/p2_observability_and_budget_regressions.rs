use bytes::Bytes;
use cordis::core::{App, BoxFuture, Ctx};
use cordis_agent_engine::{
    AgentEvent, AgentEventEnvelope, AtomicRunIdGenerator, EnginePluginConfig, EnginePolicies,
    EngineService, InMemorySessionStore, RunIdGenerator, RunObserver, RunRequest, RunStatus,
    SystemClock, TurnBudget,
};
use cordis_agent_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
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
                max_turns: 4,
                max_tool_calls: 4,
                max_wall_time_ms: Some(1),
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
