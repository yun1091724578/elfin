use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::{
    App, BoxFuture, CallContext, Config, Ctx, Dyn, ExternService, Plugin, StreamSink,
};
use elfin_engine::{
    AgentEvent, AssistantMessage, AssistantMessageEvent, AtomicRunIdGenerator, EngineErrorKind,
    EnginePlugin, Message, ProviderErrorKind, RunRequest, RunStatus, StopReason,
    ToolExecutionOutput, ToolSpec, Usage, UserContent, AGENT_EVENT_SCHEMA_VERSION,
    TOOL_NOT_STARTED_PREFIX, TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use elfin_ir::Api;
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
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new()
            .with_clock(Arc::new(SteppingClock::new(1_000)))
            .with_run_id_generator(Arc::new(AtomicRunIdGenerator::new())),
        json!({ "default_system_prompt": "frozen sys prompt", "approval_mode": "allow_all" }),
    )
    .await;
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
    let snap = engine.get_session("sess-1").await.unwrap();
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
    let engine = mount_allow_all_engine(&app).await;
    let res = engine
        .run(RunRequest::user_text("s-dup", "hi"), None)
        .await
        .unwrap();
    assert_eq!(res.status, RunStatus::Failed);
    assert_eq!(res.turns, 0);
    // Session was not polluted when tools@1::list failed pre-turn.
    assert!(engine
        .get_session("s-dup")
        .await
        .unwrap()
        .messages
        .is_empty());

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
        let engine = mount_allow_all_engine(&app).await;
        let res = engine
            .run(RunRequest::user_text("no-tools", "hello"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2);
        let snap = engine.get_session("no-tools").await.unwrap();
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new(),
            json!({
                "max_tool_output_bytes": 1024,
                "default_tool_timeout_ms": 40,
                "approval_mode": "allow_all"
            }),
        )
        .await;
        let res = engine
            .run(RunRequest::user_text("heal", "go"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(*seen_timeout_ms.lock().unwrap(), Some(40));

        let snap = engine.get_session("heal").await.unwrap();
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
        let engine = mount_allow_all_engine(&app).await;
        let res = engine
            .run(RunRequest::user_text("compat-stop", "run"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2);
        assert_eq!(exec_count.load(Ordering::SeqCst), 1);
        assert_authoritative_history_invariants(
            &engine.get_session("compat-stop").await.unwrap().messages,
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
        let engine = mount_allow_all_engine(&app).await;
        let mut st = engine
            .run_stream(RunRequest::user_text("empty-tu", "go"), None)
            .await
            .unwrap();
        let mut failed_err = None;
        while let Some(ev) = st.next().await {
            if let AgentEvent::RunFailed { error, result, .. } = ev.event {
                assert_eq!(result.status, RunStatus::Failed);
                assert_eq!(result.error.as_ref(), Some(&error));
                failed_err = Some(error);
            }
        }
        let failed_err = failed_err.expect("expected RunFailed event");
        assert_eq!(failed_err.kind, EngineErrorKind::ProviderError);
        assert_eq!(failed_err.provider_kind, Some(ProviderErrorKind::Protocol));
        // Turn-1 rollback left no orphan User message.
        assert!(engine
            .get_session("empty-tu")
            .await
            .unwrap()
            .messages
            .is_empty());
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
        let engine = mount_allow_all_engine(&app).await;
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
        let snap = engine.get_session("len-recover").await.unwrap();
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
                _: CallContext,
                _: String,
                _: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                Box::pin(async { Ok(Config::Null) })
            }
            fn call_stream(
                &self,
                _: CallContext,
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
        let engine = mount_allow_all_engine(&app).await;
        let res = engine
            .run(RunRequest::user_text("eof-prov", "hi"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Failed);
        let error = res.error.expect("premature EOF must carry an error");
        assert_eq!(error.provider_kind, Some(ProviderErrorKind::Protocol));
        assert!(
            error
                .message
                .contains("ended (EOF) without terminal Done/Error event"),
            "EOF without an Error event must retain its original protocol failure: {error:?}"
        );
        assert!(engine
            .get_session("eof-prov")
            .await
            .unwrap()
            .messages
            .is_empty());
        app.close().await;
    }
}

#[tokio::test]
async fn provider_error_event_must_be_followed_by_structured_transport_failure() {
    struct CleanEofAfterError;
    impl ExternService for CleanEofAfterError {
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
            _: CallContext,
            _: String,
            _: Config,
        ) -> BoxFuture<cordis::core::Result<Config>> {
            Box::pin(async { Ok(Config::Null) })
        }
        fn call_stream(
            &self,
            _: CallContext,
            _: String,
            _: Config,
            sink: StreamSink,
        ) -> BoxFuture<cordis::core::Result<()>> {
            Box::pin(async move {
                let partial = AssistantMessage {
                    content: Vec::new(),
                    api: Api::OpenAiCompletions,
                    provider: "mock".into(),
                    model: "mock-m".into(),
                    usage: Usage::default(),
                    stop_reason: StopReason::Error,
                    error_message: Some("upstream disconnected".into()),
                    response_id: None,
                    timestamp: 1,
                };
                let event = AssistantMessageEvent::Error {
                    reason: StopReason::Error,
                    error: ProviderErrorKind::Network,
                    message: "upstream disconnected".into(),
                    status: None,
                    provider_code: None,
                    retry_after_ms: None,
                    partial,
                };
                let _ = sink.send(serde_json::to_value(event).unwrap()).await;
                sink.close();
                Ok(())
            })
        }
    }
    struct CleanEofAfterErrorPlugin;
    impl Plugin for CleanEofAfterErrorPlugin {
        fn name(&self) -> &str {
            "clean-eof-after-error"
        }
        fn provision(&self) -> Vec<String> {
            vec!["provider@1".to_string()]
        }
        fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<cordis::core::Result<()>> {
            Box::pin(async move {
                let svc = Arc::new(CleanEofAfterError);
                ctx.provide(
                    "provider@1",
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    let app = App::new();
    app.plugin(Arc::new(CleanEofAfterErrorPlugin), Config::Null)
        .await
        .unwrap();
    let engine = mount_allow_all_engine(&app).await;
    let result = engine
        .run(RunRequest::user_text("error-clean-eof", "hi"), None)
        .await
        .unwrap();

    assert_eq!(result.status, RunStatus::Failed);
    let error = result.error.expect("failed run must carry an error");
    assert_eq!(error.provider_kind, Some(ProviderErrorKind::Protocol));
    assert!(
        error.message.contains("closed normally after Error event"),
        "unexpected error: {error:?}"
    );
    app.close().await;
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        let engine = mount_allow_all_engine(&app).await;
        let mut st = engine
            .run_stream(RunRequest::user_text("cancel-stream", "open a PR"), None)
            .await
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
        let snap = engine.get_session("cancel-stream").await.unwrap();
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
        let engine = mount_allow_all_engine(&app).await;
        let mut st = engine
            .run_stream(RunRequest::user_text("cancel-tools", "run 3"), None)
            .await
            .unwrap();
        hang_started.notified().await;
        engine.cancel("cancel-tools").unwrap();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);
        assert!(!after_called.load(Ordering::SeqCst));

        let snap = engine.get_session("cancel-tools").await.unwrap();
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
        let engine = mount_allow_all_engine(&app).await;
        // Run 1 fails on Turn 1 -> rolled back cleanly.
        let r1 = engine
            .run(RunRequest::user_text("rb", "try 1"), None)
            .await
            .unwrap();
        assert_eq!(r1.status, RunStatus::Failed);
        assert!(engine.get_session("rb").await.unwrap().messages.is_empty());

        // Run 2 commits Turn 1 + tool, fails on Turn 2 -> Turn 1 retained!
        let r2 = engine
            .run(RunRequest::user_text("rb", "try 2"), None)
            .await
            .unwrap();
        assert_eq!(r2.status, RunStatus::Failed);
        let snap = engine.get_session("rb").await.unwrap();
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
            async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        let engine = mount_allow_all_engine(&app).await;

        let mut st = app
            .root
            .call_iface_stream(
                "engine@1",
                1,
                "run_stream",
                json!({
                    "session_id": "drop-stream",
                    "input": [{ "type": "text", "text": "first" }]
                }),
            )
            .unwrap();
        // Wait for RunStarted + upstream transport start, then drop AsyncStream abruptly.
        let ev0 = st.next().await.unwrap().unwrap();
        assert_eq!(ev0["v"], AGENT_EVENT_SCHEMA_VERSION);
        assert_eq!(ev0["seq"], 1);
        assert_eq!(ev0["session_id"], "drop-stream");
        assert_eq!(ev0["event"]["type"], "run_started");
        first_started.notified().await;
        drop(st);

        // Wait briefly for scoped loop task to release SessionRunGuard.
        for _ in 0..50 {
            if !engine.get_session("drop-stream").await.unwrap().is_running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !engine.get_session("drop-stream").await.unwrap().is_running,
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
