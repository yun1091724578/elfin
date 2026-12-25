mod common;
#[path = "driver/probes.rs"]
mod driver_probes;

use corin::core::{
    App, BoxFuture, CallContext, CancelToken, Config, Ctx, Dyn, ExternService, Plugin,
};
use elfin_engine::{
    AgentEvent, BudgetExceededReason, Clock, ContentBlock, EngineErrorKind, EnginePlugin,
    EnginePluginConfig, EngineResult, InMemorySessionStore, Message, RunObserver, RunRequest,
    RunStatus, SessionAppend, SessionRecord, SessionStore, SteerRequest, ToolDefinition,
    ToolExecutionOutput, ToolSpec, TurnBudget, UserContent, MAX_SAFE_TIMEOUT_MS, TOOLS_SERVICE_KEY,
};
use elfin_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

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

fn openai_tool_calls_tape(calls: &[(&str, &str, &str)]) -> TapeEntry {
    let tc: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(idx, (id, name, args))| {
            json!({
                "index": idx,
                "id": id,
                "type": "function",
                "function": { "name": name, "arguments": args }
            })
        })
        .collect();
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-tc",
            "choices": [{ "index": 0, "delta": { "role": "assistant", "tool_calls": tc } }]
        })
    );
    let f2 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-tc",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
        })
    );
    sse_tape_entry(&[f1, f2, "data: [DONE]\n\n".to_string()])
}

fn openai_text_tape(text: &str) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-text",
            "choices": [{ "index": 0, "delta": { "role": "assistant", "content": text } }]
        })
    );
    let f2 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-text",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
        })
    );
    sse_tape_entry(&[f1, f2, "data: [DONE]\n\n".to_string()])
}

fn mock_provider_config() -> Value {
    json!({
        "providers": {
            "mock": {
                "api": "openai-completions",
                "base_url": "http://mock.local",
                "api_key": "test-key"
            }
        },
        "models": {
            "m1": { "provider": "mock", "id": "mock-model" }
        },
        "default_model": "m1"
    })
}

fn tool_def(name: &str) -> ToolDefinition {
    ToolDefinition {
        name: name.to_string(),
        description: format!("tool {name}"),
        parameters: json!({ "type": "object" }),
        strict: None,
    }
}

fn assert_authoritative_history_invariants(messages: &[Message]) {
    let mut i = 0usize;
    while i < messages.len() {
        match &messages[i] {
            Message::Assistant(asst) => {
                let mut expected_ids = Vec::new();
                for block in &asst.content {
                    if let ContentBlock::ToolCall { id, incomplete, .. } = block {
                        assert!(
                            !incomplete,
                            "persisted history must not contain incomplete ToolCall"
                        );
                        expected_ids.push(id.clone());
                    }
                }
                i += 1;
                for expected_id in expected_ids {
                    match messages.get(i) {
                        Some(Message::ToolResult(tr)) => {
                            assert_eq!(tr.tool_call_id, expected_id);
                            i += 1;
                        }
                        other => panic!("dangling ToolCall `{expected_id}`: next msg is {other:?}"),
                    }
                }
            }
            Message::ToolResult(tr) => {
                panic!(
                    "orphan ToolResult `{}` without preceding Assistant",
                    tr.tool_call_id
                );
            }
            Message::User { .. } => i += 1,
        }
    }
}

use common::Latch;

#[derive(Default)]
struct ControllableStore {
    inner: InMemorySessionStore,
    persistent: bool,
    append_count: AtomicUsize,
    block_on_append_n: AtomicUsize,
    append_entered: Arc<Latch>,
    append_release: Arc<Latch>,
    block_reset: AtomicBool,
    reset_entered: Arc<Latch>,
    reset_release: Arc<Latch>,
}

impl ControllableStore {
    fn persistent() -> Self {
        Self {
            persistent: true,
            ..Default::default()
        }
    }
}

impl SessionStore for ControllableStore {
    fn is_persistent(&self) -> bool {
        self.persistent
    }

    fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
        self.inner.load(session_id)
    }

    fn append(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
    ) -> BoxFuture<EngineResult<u64>> {
        let n = self.append_count.fetch_add(1, Ordering::SeqCst) + 1;
        let target = self.block_on_append_n.load(Ordering::SeqCst);
        let block = target > 0 && n == target;
        let entered = Arc::clone(&self.append_entered);
        let release = Arc::clone(&self.append_release);
        let fut = self.inner.append(session_id, expected_version, delta);
        Box::pin(async move {
            if block {
                entered.open();
                release.wait().await;
            }
            fut.await
        })
    }

    fn reset(&self, session_id: &str) -> BoxFuture<EngineResult<()>> {
        let block = self.block_reset.load(Ordering::SeqCst);
        let entered = Arc::clone(&self.reset_entered);
        let release = Arc::clone(&self.reset_release);
        let fut = self.inner.reset(session_id);
        Box::pin(async move {
            if block {
                entered.open();
                release.wait().await;
            }
            fut.await
        })
    }

    fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
        self.inner.session_count()
    }

    fn contains(&self, session_id: &str) -> BoxFuture<EngineResult<bool>> {
        self.inner.contains(session_id)
    }

    fn evict_idle(&self, protected_ids: &HashSet<String>) -> BoxFuture<EngineResult<bool>> {
        self.inner.evict_idle(protected_ids)
    }
}

type ExecHook = Arc<dyn Fn(&str) -> BoxFuture<ToolExecutionOutput> + Send + Sync>;

struct SimpleTools {
    specs: Vec<ToolSpec>,
    on_exec: ExecHook,
}

impl ExternService for SimpleTools {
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
        _call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<corin::core::Result<Config>> {
        match method.as_str() {
            "list" => {
                let specs = self.specs.clone();
                Box::pin(async move { Ok(serde_json::to_value(specs).unwrap()) })
            }
            "execute" => {
                let name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let fut = (self.on_exec)(&name);
                Box::pin(async move { Ok(serde_json::to_value(fut.await).unwrap()) })
            }
            other => {
                let msg = format!("unknown {other}");
                Box::pin(async move { Err(msg.into()) })
            }
        }
    }
}

struct SimpleToolsPlugin(Arc<SimpleTools>);
impl Plugin for SimpleToolsPlugin {
    fn name(&self) -> &str {
        "simple-tools"
    }
    fn provision(&self) -> Vec<String> {
        vec![TOOLS_SERVICE_KEY.to_string()]
    }
    fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<corin::core::Result<()>> {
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

#[tokio::test]
async fn p0_cancel_during_apply_steers_flushes_completed_tools_without_dangling_call() {
    let store = Arc::new(ControllableStore::default());
    // Append #1 = commit_and_persist_assistant; Append #2 = apply_steers.
    store.block_on_append_n.store(2, Ordering::SeqCst);

    let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(&[(
        "c1",
        "fast_tool",
        "{}",
    )])]));
    let tool_entered = Arc::new(Notify::new());
    let tool_release = Arc::new(Notify::new());
    let tools = Arc::new(SimpleTools {
        specs: vec![ToolSpec::serial(tool_def("fast_tool"))],
        on_exec: Arc::new({
            let entered = Arc::clone(&tool_entered);
            let release = Arc::clone(&tool_release);
            move |_| {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                Box::pin(async move {
                    entered.notify_one();
                    release.notified().await;
                    ToolExecutionOutput::ok_text("done_ok")
                })
            }
        }),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        mock_provider_config(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(SimpleToolsPlugin(tools)), Config::Null)
        .await
        .unwrap();
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new()
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_clock(Arc::new(SteppingClock::new(1000))),
        json!({ "approval_mode": "allow_all" }),
    )
    .await;
    let mut st = engine
        .run_stream(RunRequest::user_text("s-apply-cancel", "go"), None)
        .await
        .unwrap();

    // Queue steer while tool is executing, then let tool finish and hit append #2 (apply_steers).
    tool_entered.notified().await;
    engine
        .steer(SteerRequest::user_text("s-apply-cancel", "queued steer"))
        .unwrap();
    tool_release.notify_one();

    store.append_entered.wait().await;
    engine.cancel("s-apply-cancel").unwrap();
    store.append_release.open();

    let res = st.result().await.unwrap();
    assert_eq!(res.status, RunStatus::Cancelled);
    assert_eq!(res.unconsumed_steers.len(), 1);

    let snap = engine.get_session("s-apply-cancel").await.unwrap();
    assert_authoritative_history_invariants(&snap.messages);
    let tr = snap
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .expect("completed ToolResult must be persisted");
    assert!(!tr.is_error);
    assert!(matches!(
        snap.messages.last(),
        Some(Message::User {
            synthetic: true,
            ..
        })
    ));
    app.close().await;
}

#[tokio::test]
async fn p0_steer_does_not_mask_concurrent_cancel_or_wall_time() {
    let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(&[
        ("c1", "slow_tool", "{}"),
        ("c2", "slow_tool", "{}"),
    ])]));
    let tool_started = Arc::new(Notify::new());
    let tools = Arc::new(SimpleTools {
        specs: vec![ToolSpec::serial(tool_def("slow_tool"))],
        on_exec: Arc::new({
            let n = Arc::clone(&tool_started);
            move |_| {
                let n = Arc::clone(&n);
                Box::pin(async move {
                    n.notify_one();
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    ToolExecutionOutput::ok_text("late")
                })
            }
        }),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        mock_provider_config(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(SimpleToolsPlugin(tools)), Config::Null)
        .await
        .unwrap();
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new(),
        json!({ "cancel_grace_ms": 10, "approval_mode": "allow_all" }),
    )
    .await;
    let mut st = engine
        .run_stream(RunRequest::user_text("s-mask", "run"), None)
        .await
        .unwrap();
    tool_started.notified().await;
    engine
        .steer(SteerRequest::user_text("s-mask", "keep me"))
        .unwrap();
    engine.cancel("s-mask").unwrap();

    let res = st.result().await.unwrap();
    assert_eq!(res.status, RunStatus::Cancelled);
    assert_eq!(res.unconsumed_steers.len(), 1);
    let snap = engine.get_session("s-mask").await.unwrap();
    assert_authoritative_history_invariants(&snap.messages);
    let has_not_started_steer = snap.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => matches!(
            tr.content.first(),
            Some(UserContent::Text { text }) if text.contains("user steer")
        ),
        _ => false,
    });
    assert!(
        !has_not_started_steer,
        "Cancelled must override Steer rather than blaming user steer"
    );
    app.close().await;
}

#[tokio::test]
async fn p0_slow_store_hitting_wall_time_budget_settles_as_budget_exceeded() {
    let store = Arc::new(ControllableStore::default());
    // Block append #1 (commit_and_persist_assistant) so wall_time expires during store write.
    store.block_on_append_n.store(1, Ordering::SeqCst);

    let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape("hi")]));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        mock_provider_config(),
    )
    .await
    .unwrap();
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new().with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>),
        Config::Null,
    )
    .await;
    let mut req = RunRequest::user_text("s-wall-store", "hello");
    req.budget = Some(TurnBudget {
        max_turns: Some(5),
        max_tool_calls: Some(10),
        max_wall_time_ms: Some(40),
        max_cost_usd: None,
    });
    let res = tokio::time::timeout(Duration::from_secs(2), engine.run(req, None))
        .await
        .expect("wall_time must bound slow store")
        .unwrap();
    store.append_release.open();

    assert_eq!(res.status, RunStatus::BudgetExceeded);
    assert_eq!(res.budget_reason, Some(BudgetExceededReason::WallTime));
    app.close().await;
}

#[tokio::test]
async fn p0_in_memory_store_cancelled_with_ctx_has_zero_side_effects() {
    let store = InMemorySessionStore::new();
    let cancel = CancelToken::new();
    cancel.cancel();
    let ctx = elfin_engine::StoreCallCtx::new(cancel, None);

    let err = store
        .append_with_ctx(
            "s-lazy",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: Some(Some("sys".to_string())),
                messages: vec![Message::user_text("hi")],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
            &ctx,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, EngineErrorKind::Cancelled);
    assert!(store.load("s-lazy").await.unwrap().is_none());
    assert_eq!(store.session_count().await.unwrap(), 0);
}

#[tokio::test]
async fn p0_persistent_reset_slot_rejects_steer_and_pre_cancelled_external_token_fails_fast() {
    let store = Arc::new(ControllableStore::persistent());
    store.block_reset.store(true, Ordering::SeqCst);

    let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape("ok")]));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        mock_provider_config(),
    )
    .await
    .unwrap();
    let engine = Arc::new(
        common::mount_engine(
            &app,
            EnginePlugin::new().with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>),
            Config::Null,
        )
        .await,
    );
    let reset_fut = tokio::spawn({
        let eng = Arc::clone(&engine);
        async move { eng.reset_session("s-resetting").await }
    });
    store.reset_entered.wait().await;

    // Concurrent steer during reset must fail with SessionNotFound (never accepted & dropped).
    let steer_err = engine
        .steer(SteerRequest::user_text("s-resetting", "lost?"))
        .unwrap_err();
    assert_eq!(steer_err.kind, EngineErrorKind::SessionNotFound);
    assert!(!engine.cancel("s-resetting").unwrap().cancelled);
    assert!(!engine.get_session("s-resetting").await.unwrap().is_running);

    store.block_reset.store(false, Ordering::SeqCst);
    store.reset_release.open();
    reset_fut.await.unwrap().unwrap();

    // Pre-cancelled external token must fail fast on persistent store too.
    let pre_cancel = CancelToken::new();
    pre_cancel.cancel();
    let err = match engine
        .run_stream(
            RunRequest::user_text("s-pre-cancel", "hi"),
            Some(pre_cancel),
        )
        .await
    {
        Ok(_) => panic!("expected Cancelled"),
        Err(e) => e,
    };
    assert_eq!(err.kind, EngineErrorKind::Cancelled);
    app.close().await;
}

struct OrderedObserver {
    log: Arc<tokio::sync::Mutex<Vec<String>>>,
    delay_finished: bool,
}

impl RunObserver for OrderedObserver {
    fn on_event<'a>(
        &'a self,
        _ctx: &'a Ctx,
        env: &'a elfin_engine::AgentEventEnvelope,
    ) -> BoxFuture<()> {
        let log = Arc::clone(&self.log);
        let delay_finished = self.delay_finished;
        let event = env.event.clone();
        Box::pin(async move {
            match event {
                AgentEvent::RunStarted { run_id, .. } => {
                    log.lock().await.push(format!("start:{run_id}"));
                }
                AgentEvent::RunCompleted { result } => {
                    if delay_finished && result.run_id == "run-1" {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    }
                    log.lock().await.push(format!("finish:{}", result.run_id));
                }
                _ => {}
            }
        })
    }
}

#[tokio::test]
async fn p0_terminal_observer_completes_before_next_run_can_acquire_session() {
    let obs_log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_text_tape("one"),
        openai_text_tape("two"),
    ]));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        mock_provider_config(),
    )
    .await
    .unwrap();
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new().with_observer(Arc::new(OrderedObserver {
            log: Arc::clone(&obs_log),
            delay_finished: true,
        })),
        Config::Null,
    )
    .await;
    let r1 = engine
        .run(RunRequest::user_text("s-order", "first"), None)
        .await
        .unwrap();
    assert_eq!(r1.status, RunStatus::Completed);
    let r2 = engine
        .run(RunRequest::user_text("s-order", "second"), None)
        .await
        .unwrap();
    assert_eq!(r2.status, RunStatus::Completed);

    let log = obs_log.lock().await.clone();
    assert_eq!(
        log,
        vec!["start:run-1", "finish:run-1", "start:run-2", "finish:run-2"]
    );
    app.close().await;
}

#[test]
fn p0_engine_config_schema_matches_struct_fields_and_bounds() {
    let plugin = EnginePlugin::new();
    let raw = plugin.config_schema().expect("engine config_schema");
    let schema: Value = serde_json::from_str(&raw).expect("valid JSON schema");
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);

    let full_cfg = EnginePluginConfig {
        default_model: Some("m1".to_string()),
        default_system_prompt: Some("sys".to_string()),
        default_tool_timeout_ms: Some(1000),
        spill_dir: Some("spill".to_string()),
        ..Default::default()
    };
    let serialized = serde_json::to_value(&full_cfg).expect("serialize EnginePluginConfig");
    let struct_keys: BTreeSet<String> = serialized
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    let schema_keys: BTreeSet<String> = schema["properties"]
        .as_object()
        .expect("properties object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        struct_keys, schema_keys,
        "EnginePlugin::config_schema() properties must match EnginePluginConfig fields"
    );
    assert_eq!(
        schema["properties"]["store_timeout_ms"]["maximum"],
        json!(MAX_SAFE_TIMEOUT_MS)
    );
    assert_eq!(
        schema["properties"]["default_tool_timeout_ms"]["maximum"],
        json!(MAX_SAFE_TIMEOUT_MS)
    );
    plugin
        .validate(serialized)
        .expect("serialized EnginePluginConfig must pass EnginePlugin::validate");
}

#[tokio::test]
async fn p0_soft_budget_notices_fire_once_per_threshold_and_preserve_kv_prefix() {
    // 5-turn run (max_turns=5):
    // T1 (turns=0): tool_call -> T2 (turns=1, 20%) -> tool_call -> T3 (turns=2, 40%)
    // -> tool_call -> T4 (turns=3, 60% -> warn!) -> tool_call -> T5 (turns=4, 80% -> final!) -> text
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(&[("c1", "noop", "{}")]),
        openai_tool_calls_tape(&[("c2", "noop", "{}")]),
        openai_tool_calls_tape(&[("c3", "noop", "{}")]),
        openai_tool_calls_tape(&[("c4", "noop", "{}")]),
        openai_text_tape("wrapped up cleanly"),
    ]));
    let tools = Arc::new(SimpleTools {
        specs: vec![ToolSpec::read_only_parallel(tool_def("noop"))],
        on_exec: Arc::new(|_| Box::pin(async { ToolExecutionOutput::ok_text("ok") })),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::clone(&replay) as _)),
        mock_provider_config(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(SimpleToolsPlugin(tools)), Config::Null)
        .await
        .unwrap();
    let engine_plugin = Arc::new(EnginePlugin::new());
    let fiber = app
        .plugin(
            Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
            json!({
                "approval_mode": "allow_all",
                "enable_soft_budget_notices": true,
                "soft_budget_warn_pct": 60,
                "soft_budget_final_pct": 80
            }),
        )
        .await
        .unwrap();

    // Verify volatile hot-update validation & acceptance for soft-budget fields.
    assert!(engine_plugin
        .apply_volatile(
            &fiber.ctx(),
            &[("soft_budget_warn_pct".to_string(), json!(85))],
        )
        .is_err());
    engine_plugin
        .apply_volatile(
            &fiber.ctx(),
            &[
                ("enable_soft_budget_notices".to_string(), json!(true)),
                ("soft_budget_warn_pct".to_string(), json!(60)),
                ("soft_budget_final_pct".to_string(), json!(80)),
            ],
        )
        .unwrap();

    let engine = engine_plugin.service().unwrap();
    let mut req = RunRequest::user_text("s-soft-budget", "solve task");
    req.budget = Some(TurnBudget {
        max_turns: Some(5),
        max_tool_calls: Some(20),
        max_wall_time_ms: None,
        max_cost_usd: None,
    });
    let res = engine.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(res.turns, 5);

    let snap = engine.get_session("s-soft-budget").await.unwrap();
    assert_authoritative_history_invariants(&snap.messages);

    let notices: Vec<&str> = snap
        .messages
        .iter()
        .flat_map(|m| match m {
            Message::ToolResult(tr) => tr
                .context_blocks
                .iter()
                .filter(|b| b.contains("<budget_notice"))
                .map(String::as_str)
                .collect::<Vec<_>>(),
            Message::User {
                synthetic: true,
                content,
                ..
            } => content
                .iter()
                .filter_map(|c| match c {
                    UserContent::Text { text } if text.contains("<budget_notice") => {
                        Some(text.as_str())
                    }
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        })
        .collect();
    assert_eq!(
        notices.len(),
        2,
        "expected warn + final once each: {notices:?}"
    );
    assert!(notices[0].contains("level=\"warn\""), "{}", notices[0]);
    assert!(notices[1].contains("level=\"final\""), "{}", notices[1]);

    // Verify KV-cache prefix invariance: every turn's `messages` array is a strict prefix
    // extension of the previous turn's `messages` array.
    let reqs = replay.captured_requests();
    assert_eq!(reqs.len(), 5);
    let mut prev_msgs: Option<Vec<Value>> = None;
    for (idx, (_, _, body_str)) in reqs.iter().enumerate() {
        let body: Value = serde_json::from_str(body_str).unwrap();
        let msgs = body["messages"].as_array().unwrap().clone();
        if let Some(prev) = prev_msgs {
            assert!(
                msgs.len() > prev.len(),
                "turn {} should strictly append messages",
                idx + 1
            );
            assert_eq!(
                &msgs[..prev.len()],
                prev.as_slice(),
                "turn {} mutated historical prefix",
                idx + 1
            );
        }
        prev_msgs = Some(msgs);
    }

    app.close().await;
}

#[tokio::test]
async fn p0_reasoning_model_budget_and_convergence_notices_preserve_kv_prefix() {
    let make_reasoning_tc = |thinking: &str, id: &str, args: Value| {
        let args = args.to_string();
        let f1 = format!(
            "data: {}\n\n",
            json!({
                "id": format!("chatcmpl-{id}"),
                "choices": [{
                    "index": 0,
                    "delta": {
                        "role": "assistant",
                        "reasoning_content": thinking,
                        "tool_calls": [{
                            "index": 0,
                            "id": id,
                            "type": "function",
                            "function": { "name": "read_file", "arguments": args }
                        }]
                    }
                }]
            })
        );
        let f2 = format!(
            "data: {}\n\n",
            json!({
                "id": format!("chatcmpl-{id}"),
                "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }],
                "usage": { "prompt_tokens": 20, "completion_tokens": 10 }
            })
        );
        sse_tape_entry(&[f1, f2, "data: [DONE]\n\n".to_string()])
    };

    // 6-turn reasoning run (max_turns=6, warn@80% -> T5 = 83.3%, overlapping repeated_read ALSO
    // fires on T5!): BOTH `<budget_notice>` AND `<convergence_notice>` collide on the EXACT SAME
    // turn (T5). Both MUST attach to T5's `ToolResult.context_blocks` (never emitting a mid-loop
    // wire `role: "user"`), AND every subsequent turn MUST carry non-empty `reasoning_content` on
    // ALL prior assistant messages with 100% bit-for-bit wire prefix invariance!
    let replay = Arc::new(TapeReplayTransport::new(vec![
        make_reasoning_tc(
            "thought turn 1",
            "c1",
            json!({ "path": "same.py", "offset": 0 }),
        ),
        make_reasoning_tc(
            "thought turn 2",
            "c2",
            json!({ "path": "same.py", "offset": 10 }),
        ),
        make_reasoning_tc(
            "thought turn 3",
            "c3",
            json!({ "path": "same.py", "offset": 20 }),
        ),
        make_reasoning_tc(
            "thought turn 4",
            "c4",
            json!({ "path": "same.py", "offset": 0 }),
        ),
        make_reasoning_tc(
            "thought turn 5",
            "c5",
            json!({ "path": "same.py", "offset": 10 }),
        ),
        openai_text_tape("all done"),
    ]));
    let tools = Arc::new(SimpleTools {
        specs: vec![ToolSpec::read_only_parallel(tool_def("read_file"))],
        on_exec: Arc::new(|_| Box::pin(async { ToolExecutionOutput::ok_text("file contents") })),
    });
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::clone(&replay) as _)),
        json!({
            "providers": {
                "mock": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "api_key": "test-key",
                    "compat": { "thinking_format": "reasoning_content" }
                }
            },
            "models": {
                "mock-reasoner": {
                    "provider": "mock",
                    "id": "mock-reasoner",
                    "reasoning": true
                }
            },
            "default_model": "mock-reasoner"
        }),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(SimpleToolsPlugin(tools)), Config::Null)
        .await
        .unwrap();
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({
            "default_model": "mock-reasoner",
            "approval_mode": "allow_all",
            "enable_soft_budget_notices": true,
            "enable_convergence_notices": true,
            "soft_budget_warn_pct": 80,
            "soft_budget_final_pct": 95
        }),
    )
    .await
    .unwrap();

    let engine = engine_plugin.service().unwrap();
    let mut req = RunRequest::user_text("s-reasoner-kv", "inspect same.py");
    req.budget = Some(TurnBudget {
        max_turns: Some(6),
        max_tool_calls: Some(20),
        max_wall_time_ms: None,
        max_cost_usd: None,
    });
    let res = engine.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(res.turns, 6);

    let reqs = replay.captured_requests();
    assert_eq!(reqs.len(), 6);
    let mut prev_msgs: Option<Vec<Value>> = None;
    let mut saw_both_in_same_tool_result = false;
    for (idx, (_, _, body_str)) in reqs.iter().enumerate() {
        let body: Value = serde_json::from_str(body_str).unwrap();
        let msgs = body["messages"].as_array().unwrap().clone();
        // NEVER inject mid-loop wire `role: "user"` (which strips DeepSeek/Moonshot reasoning_content).
        let wire_user_count = msgs.iter().filter(|m| m["role"] == "user").count();
        assert_eq!(
            wire_user_count,
            1,
            "turn {} must keep exactly 1 wire user message so reasoning KV-cache stays intact: {msgs:?}",
            idx + 1
        );
        // Explicitly verify every prior assistant message actually carries its non-empty
        // `reasoning_content` on the wire (proving OpenAI-compat adapter did NOT strip it!).
        let assistant_reasonings: Vec<&str> = msgs
            .iter()
            .filter(|m| m["role"] == "assistant")
            .map(|m| m["reasoning_content"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(
            assistant_reasonings.len(),
            idx,
            "turn {} expected {idx} prior assistant messages",
            idx + 1
        );
        for (a_idx, reasoning) in assistant_reasonings.iter().enumerate() {
            assert_eq!(
                *reasoning,
                format!("thought turn {}", a_idx + 1),
                "turn {} stripped or altered reasoning_content on assistant #{}: {msgs:?}",
                idx + 1,
                a_idx + 1
            );
        }
        if let Some(prev) = prev_msgs {
            assert_eq!(
                &msgs[..prev.len()],
                prev.as_slice(),
                "turn {} broke reasoning KV-Cache prefix (stripped reasoning_content!)",
                idx + 1
            );
        }
        for m in &msgs {
            if m["role"] == "tool" {
                let text = m["content"].as_str().unwrap_or("");
                if text.contains("<convergence_notice") && text.contains("<budget_notice") {
                    saw_both_in_same_tool_result = true;
                }
            }
        }
        prev_msgs = Some(msgs);
    }
    assert!(
        saw_both_in_same_tool_result,
        "simultaneous budget_notice and convergence_notice on turn 5 must BOTH attach to role=tool without injecting wire role=user"
    );
    app.close().await;
}

#[tokio::test]
async fn p0_thinking_only_length_truncation_recovers_boundedly_without_breaking_kv_cache() {
    let make_thinking_only_length = |thinking: &str, id: &str| {
        let f1 = format!(
            "data: {}\n\n",
            json!({
                "id": format!("chatcmpl-{id}"),
                "choices": [{
                    "index": 0,
                    "delta": { "role": "assistant", "reasoning_content": thinking }
                }]
            })
        );
        let f2 = format!(
            "data: {}\n\n",
            json!({
                "id": format!("chatcmpl-{id}"),
                "choices": [{ "index": 0, "delta": {}, "finish_reason": "length" }],
                "usage": { "prompt_tokens": 30, "completion_tokens": 16384 }
            })
        );
        sse_tape_entry(&[f1, f2, "data: [DONE]\n\n".to_string()])
    };
    let make_reasoning_tc = |thinking: &str, id: &str| {
        let f1 = format!(
            "data: {}\n\n",
            json!({
                "id": format!("chatcmpl-{id}"),
                "choices": [{
                    "index": 0,
                    "delta": {
                        "role": "assistant",
                        "reasoning_content": thinking,
                        "tool_calls": [{
                            "index": 0,
                            "id": id,
                            "type": "function",
                            "function": { "name": "read_file", "arguments": r#"{"path":"a.py"}"# }
                        }]
                    }
                }]
            })
        );
        let f2 = format!(
            "data: {}\n\n",
            json!({
                "id": format!("chatcmpl-{id}"),
                "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }],
                "usage": { "prompt_tokens": 20, "completion_tokens": 10 }
            })
        );
        sse_tape_entry(&[f1, f2, "data: [DONE]\n\n".to_string()])
    };

    // Scenario A: Turn 1 calls `read_file`; Turn 2 hits `StopReason::Length` with ONLY `Thinking`
    // (0 visible text, 0 tool calls) -> engine withdraws Turn 2, injects ephemeral
    // `<thinking_truncated>` onto Turn 1's `ToolResult` (keeping `wire_user_count == 1` and
    // preserving Turn 1's `reasoning_content`!), and Turn 3 succeeds with final text!
    let replay = Arc::new(TapeReplayTransport::new(vec![
        make_reasoning_tc("thought turn 1", "c1"),
        make_thinking_only_length("long unfinished reasoning...", "len2"),
        openai_text_tape("concise recovered answer"),
    ]));
    let tools = Arc::new(SimpleTools {
        specs: vec![ToolSpec::read_only_parallel(tool_def("read_file"))],
        on_exec: Arc::new(|_| Box::pin(async { ToolExecutionOutput::ok_text("file body") })),
    });
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::clone(&replay) as _)),
        json!({
            "providers": {
                "mock": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "api_key": "test-key",
                    "compat": { "thinking_format": "reasoning_content" }
                }
            },
            "models": {
                "mock-reasoner": {
                    "provider": "mock",
                    "id": "mock-reasoner",
                    "reasoning": true
                }
            },
            "default_model": "mock-reasoner"
        }),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(SimpleToolsPlugin(tools)), Config::Null)
        .await
        .unwrap();
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({
            "default_model": "mock-reasoner",
            "approval_mode": "allow_all"
        }),
    )
    .await
    .unwrap();

    let engine = engine_plugin.service().unwrap();
    let res = engine
        .run(RunRequest::user_text("s-think-recover", "solve a.py"), None)
        .await
        .unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(res.stop_reason, Some(elfin_ir::StopReason::Stop));
    assert_eq!(res.turns, 3);
    assert_eq!(
        res.final_message.as_ref().unwrap().text(),
        "concise recovered answer"
    );

    // Inspect Turn 3 wire request: MUST keep `wire_user_count == 1`, preserve Turn 1's
    // `reasoning_content`, contain ZERO empty-content assistant messages, and carry
    // `<thinking_truncated>` inside role=tool!
    let reqs = replay.captured_requests();
    assert_eq!(reqs.len(), 3);
    let body3: Value = serde_json::from_str(&reqs[2].2).unwrap();
    let msgs3 = body3["messages"].as_array().unwrap();
    assert_eq!(msgs3.iter().filter(|m| m["role"] == "user").count(), 1);
    let assts3: Vec<&Value> = msgs3.iter().filter(|m| m["role"] == "assistant").collect();
    assert_eq!(
        assts3.len(),
        1,
        "withdrawn thinking-only turn must NOT pollute history: {msgs3:?}"
    );
    assert_eq!(assts3[0]["reasoning_content"], "thought turn 1");
    assert!(msgs3.iter().any(|m| m["role"] == "tool"
        && m["content"]
            .as_str()
            .unwrap_or("")
            .contains("<thinking_truncated>")));

    // Scenario B: 3 consecutive thinking-only Length truncations MUST terminate cleanly after
    // MAX_THINKING_TRUNCATION_RECOVERIES (2) retries with `StopReason::Length` (zero infinite loop).
    let replay2 = Arc::new(TapeReplayTransport::new(vec![
        make_thinking_only_length("t1", "b1"),
        make_thinking_only_length("t2", "b2"),
        make_thinking_only_length("t3", "b3"),
    ]));
    let app2 = App::new();
    app2.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::clone(&replay2) as _)),
        json!({
            "providers": {
                "mock": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "api_key": "test-key",
                    "compat": { "thinking_format": "reasoning_content" }
                }
            },
            "models": {
                "mock-reasoner": {
                    "provider": "mock",
                    "id": "mock-reasoner",
                    "reasoning": true
                }
            },
            "default_model": "mock-reasoner"
        }),
    )
    .await
    .unwrap();
    let engine_plugin2 = Arc::new(EnginePlugin::new());
    app2.plugin(
        Arc::clone(&engine_plugin2) as Arc<dyn Plugin>,
        json!({ "default_model": "mock-reasoner", "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();
    let res2 = engine_plugin2
        .service()
        .unwrap()
        .run(RunRequest::user_text("s-think-cap", "hard task"), None)
        .await
        .unwrap();
    assert_eq!(res2.status, RunStatus::Completed);
    assert_eq!(res2.stop_reason, Some(elfin_ir::StopReason::Length));
    assert_eq!(res2.turns, 3, "must terminate after 2 bounded recoveries");

    app2.close().await;
    app.close().await;
}
