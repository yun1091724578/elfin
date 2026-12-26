use async_trait::async_trait;
use bytes::Bytes;
use corin::core::{
    App, BoxFuture, CallContext, CallOptions, CancelToken, Config, Ctx, Dyn, ErrorPayload,
    ExternService, Outcome, Plugin,
};
use elfin_engine::{
    AgentEvent, AssistantMessageEvent, BudgetExceededReason, ContentBlock, EngineError,
    EnginePlugin, EngineResult, InMemorySessionStore, Message, RunRequest, RunStatus,
    SessionAppend, SessionRecord, SessionStore, SteerRequest, StopReason, ToolExecutionOutput,
    ToolResultMessage, ToolSpec, TurnBudget, UserContent, APPROVAL_SERVICE_KEY, ENGINE_SERVICE_KEY,
    TOOLS_SERVICE_KEY, TOOL_NOT_STARTED_PREFIX, TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeReplayTransport,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod common;
use common::*;

// ============================================================================
// 8. New Base Three-Plane Integration (Declarative Optional Inject, Trace Codes, Cancel)
// ============================================================================

#[tokio::test]
async fn t8_new_base_three_planes_optional_inject_trace_codes_and_cooperative_cancel() {
    // Plane 1: Static pre-mount capability declarations + post-mount hard sealing.
    let eng_plugin = EnginePlugin::new();
    assert_eq!(
        eng_plugin.optional_inject(),
        vec![
            TOOLS_SERVICE_KEY.to_string(),
            elfin_engine::SESSION_SERVICE_KEY.to_string(),
            elfin_ir::goal::SERVICE_KEY.to_string(),
            APPROVAL_SERVICE_KEY.to_string(),
            elfin_contracts::approval::ApprovalRuleStorage::KEY.to_string(),
            elfin_ir::PERMISSION_SERVICE_KEY.to_string(),
            elfin_ir::HOOKS_SERVICE_KEY.to_string(),
            elfin_ir::SKILLS_SERVICE_KEY.to_string(),
            elfin_engine::CONTEXT_SERVICE_KEY.to_string(),
        ],
        "EnginePlugin must declare its exact set of optional services before mounting"
    );
    assert_eq!(eng_plugin.version(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(
        ProviderPlugin::new().version(),
        Some(env!("CARGO_PKG_VERSION"))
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
        ) -> BoxFuture<corin::core::Result<Config>> {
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
                    std::future::pending::<corin::core::Result<Config>>().await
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
    let engine_plugin = Arc::new(EnginePlugin::new());
    let engine_fiber = app
        .plugin(
            Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
            allow_all_cfg(),
        )
        .await
        .unwrap();

    // Sealed inject check: declared `tools@1` is present; post-mount mutation is hard-rejected.
    assert!(engine_fiber.declares_optional_inject(TOOLS_SERVICE_KEY));
    assert!(engine_fiber.declares_optional_inject(elfin_ir::goal::SERVICE_KEY));
    assert!(engine_fiber.declares_optional_inject(elfin_ir::HOOKS_SERVICE_KEY));
    assert!(
        engine_fiber.add_optional_inject("secret@1").is_err(),
        "post-mount add_optional_inject must be hard-rejected by sealed kernel"
    );

    // Pure-chat works before `tools@1` is mounted.
    let engine = engine_plugin.service().unwrap();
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
        let engine = mount_allow_all_engine(&app).await;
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
            ) -> BoxFuture<corin::core::Result<Config>> {
                Box::pin(async { Ok(Config::Null) })
            }
            fn call_stream(
                &self,
                _ctx: CallContext,
                _method: String,
                _args: Config,
                sink: corin::core::StreamSink,
            ) -> BoxFuture<corin::core::Result<()>> {
                let n = self.turns.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let msg = if n == 0 {
                        elfin_engine::AssistantMessage {
                            content: vec![ContentBlock::ToolCall {
                                id: "   ".to_string(),
                                name: "ping".to_string(),
                                arguments: json!({}),
                                raw_arguments: "{}".to_string(),
                                parse_error: None,
                                incomplete: false,
                            }],
                            api: elfin_ir::Api::OpenAiCompletions,
                            provider: "mock".to_string(),
                            model: "mock".to_string(),
                            usage: elfin_ir::Usage::default(),
                            stop_reason: StopReason::ToolUse,
                            error_message: None,
                            response_id: None,
                            timestamp: 1,
                        }
                    } else {
                        elfin_engine::AssistantMessage {
                            content: vec![ContentBlock::Text {
                                text: "ok".to_string(),
                                phase: None,
                                item_id: None,
                                is_refusal: false,
                            }],
                            api: elfin_ir::Api::OpenAiCompletions,
                            provider: "mock".to_string(),
                            model: "mock".to_string(),
                            usage: elfin_ir::Usage::default(),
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
            fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<corin::core::Result<()>> {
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
        let engine = mount_allow_all_engine(&app).await;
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
        elfin_engine::ToolChoice::Required,
        elfin_engine::ToolChoice::Tool {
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
        let engine = mount_allow_all_engine(&app).await;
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
            elfin_engine::ToolChoice::Required => {
                assert_eq!(t1_body["tool_choice"], "required");
            }
            elfin_engine::ToolChoice::Tool { .. } => {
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
            async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        let engine = mount_allow_all_engine(&app).await;
        let mut req = RunRequest::user_text("tc-none", "no tools");
        req.tool_choice = Some(elfin_engine::ToolChoice::None);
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        let engine = mount_allow_all_engine(&app).await;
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        let engine = mount_allow_all_engine(&app).await;
        let mut req = RunRequest::user_text("max-turns-stop-steer", "hello");
        req.budget = Some(TurnBudget {
            max_turns: Some(1),
            max_tool_calls: Some(10),
            max_wall_time_ms: None,
            max_cost_usd: None,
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
                        let mut err = EngineError::new(
                            elfin_engine::EngineErrorKind::ResourceExhausted,
                            "disk full on steer persist",
                        );
                        err.remote = Some(Box::new(elfin_engine::EngineRemoteError {
                            code: "session.io".into(),
                            category: "business".into(),
                            certainty: "unknown".into(),
                            retry: "unknown".into(),
                            error: err.message.clone(),
                            detail: json!({"operation": "append"}),
                        }));
                        Err(err)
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        // Mid-stream steer interrupts Turn 1 immediately so Append #1 is `apply_steers` -> fail!
        let store = Arc::new(FailOnNthAppendStore {
            inner: InMemorySessionStore::new(),
            appends: AtomicUsize::new(0),
            fail_on: 1,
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new().with_session_store(store),
            allow_all_cfg(),
        )
        .await;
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
        let err = res.error.unwrap();
        assert!(err.message.starts_with("failed to persist session state:"));
        let payload = elfin_engine::to_abi_error_payload(&err);
        assert_eq!(payload.certainty, "unknown");
        assert_eq!(payload.code, "session.io");
        assert_eq!(payload.category, "business");
        assert_eq!(payload.retry, "unknown");
        assert_eq!(payload.error, "disk full on steer persist");
        assert_eq!(payload.detail, json!({"operation": "append"}));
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new(),
            json!({
                "event_channel_capacity": 1,
                "default_tool_timeout_ms": 110,
                "approval_mode": "allow_all"
            }),
        )
        .await;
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new(),
            json!({
                "event_channel_capacity": 1,
                "approval_mode": "allow_all"
            }),
        )
        .await;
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        let engine = mount_allow_all_engine(&app).await;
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new().with_session_store(Arc::new(AlwaysFailLoadStore)),
            allow_all_cfg(),
        )
        .await;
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
                    "img" => Ok(ToolExecutionOutput::new(
                        vec![
                            UserContent::text("shot"),
                            UserContent::Image(elfin_ir::ImageContent {
                                mime_type: "image/png".to_string(),
                                data: "Z".repeat(4096),
                                is_url: false,
                            }),
                        ],
                        false,
                    )),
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
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new(),
        json!({
            "max_tool_output_bytes": 1500,
            "max_turn_tool_output_bytes": 1200,
            "max_tool_image_bytes": 1024,
            "approval_mode": "allow_all"
        }),
    )
    .await;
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
    let engine = mount_allow_all_engine(&app).await;
    let mut req = RunRequest::user_text("paused-clock", "hang forever");
    // 30 virtual seconds — would take 30 real seconds if std::time::Instant were still mixed in!
    req.budget = Some(TurnBudget {
        max_turns: Some(5),
        max_tool_calls: Some(5),
        max_wall_time_ms: Some(30_000),
        max_cost_usd: None,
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
