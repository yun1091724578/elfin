use async_trait::async_trait;
use bytes::Bytes;
use corin::core::{App, BoxFuture, CallContext, Config, Ctx, Dyn, ExternService, Plugin};
use elfin_contracts::EngineContractService;
use elfin_engine::{
    AgentEvent, AgentEventEnvelope, AssistantMessageEvent, AtomicRunIdGenerator, EngineErrorKind,
    EnginePlugin, EnginePluginConfig, EngineResult, EvictionPolicy, InMemorySessionStore, Message,
    RunRequest, RunStatus, SessionAppend, SessionRecord, SessionStore, ToolExecutionOutput,
    ToolSpec, AGENT_EVENT_SCHEMA_VERSION, ENGINE_SERVICE_KEY, TOOLS_SERVICE_KEY,
};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeEntry, TapeReplayTransport,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod common;
use common::*;

// ============================================================================
// 10. Phase-2 Structural Evolution (Incremental Append + CAS, LRU Eviction, Cancel Grace)
// ============================================================================

#[tokio::test]
async fn typed_provider_and_engine_streams_still_deliver_json_to_wire_callers() {
    let app = App::new();
    let tape = TapeReplayTransport::new(vec![
        openai_text_tape("provider reply", "stop", 10, 5),
        openai_text_tape("engine reply", "stop", 10, 5),
    ]);
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(tape))),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    mount_allow_all_engine(&app).await;

    let mut provider = app
        .root
        .call_iface_stream(
            elfin_ir::PROVIDER_SERVICE_KEY,
            1,
            "stream",
            json!({"context":{"messages":[Message::user_text("hi")]}}),
        )
        .unwrap();
    let mut text = String::new();
    let mut done = false;
    while let Some(frame) = provider.next().await.unwrap() {
        assert!(!done, "frame after provider terminal");
        match serde_json::from_value::<AssistantMessageEvent>(frame).unwrap() {
            AssistantMessageEvent::TextDelta { delta, .. } => text.push_str(&delta),
            AssistantMessageEvent::Done { message, .. } => {
                assert_eq!(message.text(), "provider reply");
                done = true;
            }
            _ => {}
        }
    }
    assert!(done);
    assert_eq!(text, "provider reply");

    let mut engine = app
        .root
        .call_iface_stream(
            ENGINE_SERVICE_KEY,
            1,
            "run_stream",
            json!(RunRequest::user_text("wire", "hi")),
        )
        .unwrap();
    let mut completed = false;
    let mut seq = 0;
    while let Some(frame) = engine.next().await.unwrap() {
        assert!(!completed, "frame after engine terminal");
        let event: AgentEventEnvelope = serde_json::from_value(frame).unwrap();
        assert_eq!(event.v, AGENT_EVENT_SCHEMA_VERSION);
        assert_eq!(event.session_id, "wire");
        assert!(event.seq > seq);
        seq = event.seq;
        if let Some(result) = event.terminal_result() {
            assert_eq!(result.status, RunStatus::Completed);
            assert_eq!(
                result.final_message.as_ref().unwrap().text(),
                "engine reply"
            );
            completed = true;
        }
    }
    assert!(completed);
    app.close().await;
}

#[tokio::test]
async fn missing_resume_does_not_evict_idle_history() {
    check_missing_resume_at_capacity("lru_idle").await;
}

#[tokio::test]
async fn missing_resume_is_not_a_new_session_under_reject_policy() {
    check_missing_resume_at_capacity("reject").await;
}

async fn check_missing_resume_at_capacity(policy: &str) {
    let app = App::new();
    let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
        "saved", "stop", 10, 5,
    )]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    let engine = mount_engine(
        &app,
        EnginePlugin::new(),
        json!({ "max_sessions": 1, "session_eviction": policy }),
    )
    .await;
    let first = engine
        .run(RunRequest::user_text("kept", "hi"), None)
        .await
        .unwrap();
    assert_eq!(first.status, RunStatus::Completed);
    let before = engine.get_session("kept").await.unwrap();
    assert_eq!(before.messages.len(), 2);

    let result = engine.run(RunRequest::resume("missing"), None).await;
    let after = engine.get_session("kept").await.unwrap();
    let missing = engine.get_session("missing").await.unwrap();
    app.close().await;

    assert_eq!(
        after.messages, before.messages,
        "invalid resume evicted history"
    );
    let failed = result.expect("resume must produce a failed run, not a capacity error");
    assert_eq!(failed.status, RunStatus::Failed);
    assert_eq!(failed.error.unwrap().kind, EngineErrorKind::BadRequest);
    assert!(missing.can_accept_run() && missing.messages.is_empty());
    assert_eq!(replay.captured_requests().len(), 1);
}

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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new().with_session_store(store),
            json!({ "default_system_prompt": "sys" }),
        )
        .await;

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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new()
                .with_session_store(Arc::clone(&shared_store) as Arc<dyn SessionStore>),
            allow_all_cfg(),
        )
        .await;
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
                    instance: None,
                    set_system_prompt: None,
                    messages: vec![Message::user_text("external concurrent write")],
                    set_compaction: None,
                    set_usage_checkpoint: None,
                    set_recovery: None,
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
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new(),
        json!({
            "max_sessions": 2,
            "session_eviction": "lru_idle"
        }),
    )
    .await;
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
            ) -> BoxFuture<corin::core::Result<Config>> {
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new(),
            json!({ "cancel_grace_ms": 500, "approval_mode": "allow_all" }),
        )
        .await;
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new(),
            json!({ "cancel_grace_ms": 60, "approval_mode": "allow_all" }),
        )
        .await;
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new()
                .with_clock(Arc::new(SteppingClock::new(5_000)))
                .with_run_id_generator(Arc::new(AtomicRunIdGenerator::new())),
            json!({ "event_channel_capacity": 2, "approval_mode": "allow_all" }),
        )
        .await;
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
                "run_stream",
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
        let engine = mount_allow_all_engine(&app).await;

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

#[tokio::test]
async fn engine_service_call_stream_supports_all_declared_methods() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::new()),
        json!({
            "providers": { "p": { "api": "openai-completions", "base_url": "http://127.0.0.1:9/v1", "api_key": "k" } },
            "models": { "m": { "id": "m", "provider": "p" } },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(EnginePlugin::new().with_session_store(Arc::new(InMemorySessionStore::new()))),
        json!({ "default_model": "m" }),
    )
    .await
    .unwrap();

    let svc =
        EngineContractService::adapter(EngineContractService::local_direct(&app.root).unwrap());
    let methods = svc.methods();
    assert!(methods.iter().any(|m| m == "list_sessions"));
    assert!(methods.iter().any(|m| m == "delete_session"));
    assert!(methods.iter().any(|m| m == "fork_session"));

    for m in &methods {
        assert!(svc.has_method(m), "has_method({m}) must be true");
    }

    // Call `list_sessions`, `delete_session`, and `fork_session` via `ExternService::call_stream`
    // and verify none of them are rejected as unknown methods.
    for (method, args) in [
        ("list_sessions", json!({})),
        ("delete_session", json!({ "session_id": "nonexistent" })),
        (
            "fork_session",
            json!({ "source_session_id": "nonexistent", "target_session_id": "forked" }),
        ),
    ] {
        let (sink, mut stream) = corin::core::StreamSink::new(8);
        let res = ExternService::call_stream(
            &*svc,
            CallContext::detached(None),
            method.to_string(),
            args,
            sink,
        )
        .await;
        match res {
            Ok(()) => {
                let first = stream.next().await.unwrap();
                assert!(first.is_some(), "{method} call_stream yielded empty stream");
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    !msg.contains("has no method"),
                    "{method} must be dispatched in call_stream, got: {msg}"
                );
            }
        }
    }

    app.close().await;
}
