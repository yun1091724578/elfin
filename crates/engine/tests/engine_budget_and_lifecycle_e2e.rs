use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::{
    scope_correlation, App, BoxFuture, CallContext, Config, Ctx, Dyn, ExternService, Inject,
    Outcome, Plugin,
};
use elfin_engine::{
    AgentEvent, BudgetExceededReason, EngineError, EngineErrorKind, EnginePlugin,
    EnginePluginConfig, EngineResult, EngineService, InMemorySessionStore, Message, RunRequest,
    RunStatus, SessionAppend, SessionRecord, SessionStore, SteerRequest, ToolExecutionOutput,
    ToolSpec, TurnBudget, UserContent, ENGINE_SERVICE_KEY, TOOLS_SERVICE_KEY,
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
            json!({ "max_steer_queue": 2, "approval_mode": "allow_all" }),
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        mount_allow_all_engine(&app).await;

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
        mount_allow_all_engine(&app).await;

        let engine = EngineService::of(&app.root).unwrap();
        let mut req1 = RunRequest::user_text("b-turns", "go");
        req1.budget = Some(TurnBudget {
            max_turns: Some(1),
            max_tool_calls: Some(10),
            max_wall_time_ms: None,
            max_cost_usd: None,
        });
        let r1 = engine.run(req1, None).await.unwrap();
        assert_eq!(r1.status, RunStatus::BudgetExceeded);
        assert_eq!(r1.budget_reason, Some(BudgetExceededReason::MaxTurns));

        let mut req2 = RunRequest::user_text("b-tools", "go");
        req2.budget = Some(TurnBudget {
            max_turns: Some(5),
            max_tool_calls: Some(1),
            max_wall_time_ms: None,
            max_cost_usd: None,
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
        mount_allow_all_engine(&app).await;

        let engine = EngineService::of(&app.root).unwrap();
        let mut req = RunRequest::user_text("b-wall", "go");
        req.budget = Some(TurnBudget {
            max_turns: Some(5),
            max_tool_calls: Some(5),
            max_wall_time_ms: Some(50),
            max_cost_usd: None,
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
                allow_all_cfg(),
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        mount_allow_all_engine(&app).await;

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
        .plugin(Arc::new(EnginePlugin::new()), allow_all_cfg())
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

    // Verify default config values (unbounded turn/tool budgets by default).
    let cfg = EnginePluginConfig::default();
    assert_eq!(cfg.default_budget.max_turns, None);
    assert_eq!(cfg.default_budget.max_tool_calls, None);
    app.close().await;

    // Verify `session_busy` rejection on concurrent `run` and `reset_session` while active.
    struct HoldTransport(Arc<tokio::sync::Notify>);
    #[async_trait]
    impl HttpTransport for HoldTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
    app2.plugin(Arc::new(EnginePlugin::new()), allow_all_cfg())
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
            json!({ "event_channel_capacity": 2, "approval_mode": "allow_all" }),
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
        mount_allow_all_engine(&app).await;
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
        mount_allow_all_engine(&app).await;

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
            allow_all_cfg(),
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
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "max_sessions": 1, "approval_mode": "allow_all" }),
        )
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

        let mut next_cfg = engine.config();
        next_cfg.max_sessions = 2;
        engine.apply_config(next_cfg).unwrap();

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
        mount_allow_all_engine(&app).await;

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
                        EngineService::with_ctx(
                            &ctx,
                            EnginePluginConfig {
                                approval_mode: elfin_engine::ApprovalMode::AllowAll,
                                ..EnginePluginConfig::default()
                            },
                        )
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
