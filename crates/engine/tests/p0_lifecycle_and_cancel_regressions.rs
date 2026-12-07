use cordis::core::{
    App, BoxFuture, CallContext, CancelToken, Config, Ctx, Dyn, ExternService, Plugin,
};
use elfin_engine::{
    AgentEvent, BudgetExceededReason, Clock, ContentBlock, EngineErrorKind, EnginePlugin,
    EnginePluginConfig, EngineResult, EngineService, InMemorySessionStore, Message, RunObserver,
    RunRequest, RunStatus, SessionAppend, SessionRecord, SessionStore, SteerRequest,
    ToolDefinition, ToolExecutionOutput, ToolSpec, TurnBudget, UserContent, MAX_SAFE_TIMEOUT_MS,
    TOOLS_SERVICE_KEY,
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

#[derive(Default)]
struct ControllableStore {
    inner: InMemorySessionStore,
    persistent: bool,
    append_count: AtomicUsize,
    block_on_append_n: AtomicUsize,
    append_entered: Arc<Notify>,
    append_release: Arc<Notify>,
    block_reset: AtomicBool,
    reset_entered: Arc<Notify>,
    reset_release: Arc<Notify>,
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
                entered.notify_waiters();
                release.notified().await;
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
                entered.notify_waiters();
                release.notified().await;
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
    ) -> BoxFuture<cordis::core::Result<Config>> {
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
    app.plugin(
        Arc::new(
            EnginePlugin::new()
                .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
                .with_clock(Arc::new(SteppingClock::new(1000))),
        ),
        json!({ "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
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

    store.append_entered.notified().await;
    engine.cancel("s-apply-cancel").unwrap();
    store.append_release.notify_waiters();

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
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "cancel_grace_ms": 10, "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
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
    app.plugin(
        Arc::new(
            EnginePlugin::new().with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>),
        ),
        Config::Null,
    )
    .await
    .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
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
    store.append_release.notify_waiters();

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
                set_system_prompt: Some(Some("sys".to_string())),
                messages: vec![Message::user_text("hi")],
                set_compaction: None,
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
    app.plugin(
        Arc::new(
            EnginePlugin::new().with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>),
        ),
        Config::Null,
    )
    .await
    .unwrap();

    let engine = Arc::new(EngineService::of(&app.root).unwrap());
    let reset_fut = tokio::spawn({
        let eng = Arc::clone(&engine);
        async move { eng.reset_session("s-resetting").await }
    });
    store.reset_entered.notified().await;

    // Concurrent steer during reset must fail with SessionNotFound (never accepted & dropped).
    let steer_err = engine
        .steer(SteerRequest::user_text("s-resetting", "lost?"))
        .unwrap_err();
    assert_eq!(steer_err.kind, EngineErrorKind::SessionNotFound);
    assert!(!engine.cancel("s-resetting").unwrap().cancelled);
    assert!(!engine.get_session("s-resetting").await.unwrap().is_running);

    store.block_reset.store(false, Ordering::SeqCst);
    store.reset_release.notify_waiters();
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
    app.plugin(
        Arc::new(EnginePlugin::new().with_observer(Arc::new(OrderedObserver {
            log: Arc::clone(&obs_log),
            delay_finished: true,
        }))),
        Config::Null,
    )
    .await
    .unwrap();

    let engine = EngineService::of(&app.root).unwrap();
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

    let engine = EngineService::of(&app.root).unwrap();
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
        .filter_map(|m| match m {
            Message::User {
                synthetic: true,
                content,
                ..
            } => match content.first() {
                Some(UserContent::Text { text }) if text.contains("<budget_notice") => {
                    Some(text.as_str())
                }
                _ => None,
            },
            _ => None,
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
