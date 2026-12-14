use corin::core::{
    App, BoxFuture, CallContext, CancelToken, Config, Ctx, Dyn, ExternService, Plugin,
};
use elfin_context::ContextPlugin;
use elfin_engine::{
    AgentEvent, AgentEventEnvelope, ApprovalDecision, ApprovalProvider, AssistantMessage,
    BudgetExceededReason, ContentBlock, EngineError, EngineErrorKind, EnginePlugin, EngineResult,
    GovernedToolPolicy, InMemorySessionStore, Message, ProviderErrorKind, RunRequest, RunStatus,
    SessionAppend, SessionRecord, SessionStore, StopReason, ToolCallContext, ToolDecision,
    ToolExecutionOutput, ToolPolicy, ToolSpec, TurnBudget, Usage, UserContent,
    AGENT_EVENT_SCHEMA_VERSION, EVENT_AGENT_ANY, EVENT_AGENT_RUN_FINISHED, EVENT_AGENT_RUN_STARTED,
    EVENT_AGENT_TOOL_FINISHED, EVENT_AGENT_TOOL_STARTED, EVENT_AGENT_TURN_STARTED,
    TOOLS_SERVICE_KEY, TOOL_DENIED_PREFIX, TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use elfin_provider::{Api, ProviderPlugin, TapeEntry, TapeReplayTransport};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[path = "../../engine/tests/common/mod.rs"]
mod common;
use common::*;

// ============================================================================
// 12. ADR 0002 Step C-1 Policy Plane (ContextPolicy, ToolPolicy, RunObserver)
// ============================================================================

#[tokio::test]
async fn t12a_context_policy_pruning_summarization_and_overflow_retry() {
    // Subcase 1: Deterministic pruning + hard compaction keep wire context bounded under large
    //            accumulated tool outputs while leaving authoritative session history intact.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "big_read", r#"{"f":"a"}"#)], "tool_calls", 10, 5),
            openai_tool_calls_tape(&[("c2", "big_read", r#"{"f":"b"}"#)], "tool_calls", 10, 5),
            openai_tool_calls_tape(&[("c3", "big_read", r#"{"f":"c"}"#)], "tool_calls", 10, 5),
            openai_text_tape("pruned and completed", "stop", 10, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("big_read"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|req| {
                Box::pin(async move {
                    let f = req.arguments["f"].as_str().unwrap_or("x");
                    Ok(ToolExecutionOutput::ok_text(format!(
                        "FILE_{f}_{}",
                        "z".repeat(4000)
                    )))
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
        app.plugin(
            Arc::new(elfin_context::ContextPlugin::new()),
            json!({
                "soft_prune_tokens": 1200,
                "hard_compact_tokens": 2400,
                "keep_recent_tool_results": 1,
                "keep_recent_messages": 3,
                "folded_result_min_bytes": 256,
                "max_overflow_retries": 2,
                "auto_summarize": false
            }),
        )
        .await
        .unwrap();
        let engine = common::mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;
        let mut stream = engine
            .run_stream(RunRequest::user_text("ctx-prune", "read 3 big files"), None)
            .await
            .unwrap();
        let mut saw_compacted = false;
        while let Some(ev) = stream.next().await {
            if matches!(ev.event, AgentEvent::ContextCompacted { .. }) {
                saw_compacted = true;
            }
        }
        let res = stream.result().await.unwrap();
        assert!(saw_compacted, "expected AgentEvent::ContextCompacted");
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 4);

        // Turn 4 wire payload must have pruned/compacted older results, keeping payload compact!
        let captured = replay.captured_requests();
        assert_eq!(captured.len(), 4);
        assert!(
            captured[3]
                .2
                .contains("[pruned old tool_result for `big_read`")
                || captured[3].2.contains("<context_summary"),
            "final turn wire payload must reflect pruning/compaction: {}",
            captured[3].2
        );
        // Authoritative session history still holds ALL 3 full tool outputs verbatim!
        let snap = engine.get_session("ctx-prune").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let full_trs: Vec<usize> = snap
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult(tr) => match &tr.content[0] {
                    UserContent::Text { text } => Some(text.len()),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(full_trs.len(), 3);
        assert!(full_trs.iter().all(|&len| len > 4000));
        app.close().await;
    }

    // Subcase 2: HTTP 400 `ContextLengthExceeded` triggers `ProviderContextSummarizer`
    //            (`provider@1::complete`) + strictly smaller retry on the SAME turn without
    //            double-counting turns, and stays compacted on subsequent turns.
    {
        let overflow_400 = TapeEntry {
            url: "http://mock.local/v1/chat/completions".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 400,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/json".to_string(),
            )]),
            chunks: vec![
                br#"{"error":{"code":"context_length_exceeded","message":"This model's maximum context length is 4096 tokens"}}"#
                    .to_vec(),
            ],
            send_error: None,
            stream_error: None,
        };
        let replay = Arc::new(TapeReplayTransport::new(vec![
            // Turn 1: calls tool with big output
            openai_tool_calls_tape(&[("c1", "big_tool", "{}")], "tool_calls", 20, 10),
            // Turn 2 attempt 0: provider rejects with ContextLengthExceeded!
            overflow_400.clone(),
            // Summarizer call (`provider@1::complete`) produces concise LLM summary!
            openai_text_tape("Summary: user ran big_tool successfully.", "stop", 10, 8),
            // Turn 2 retry attempt 1: succeeds with compacted context!
            openai_text_tape("recovered after overflow compaction", "stop", 15, 10),
            // Separate unshrinkable single-message run: hits overflow, cannot shrink -> fails cleanly
            overflow_400,
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("big_tool"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| {
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("X".repeat(6000))) })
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
        app.plugin(Arc::new(elfin_context::ContextPlugin::new()), json!({}))
            .await
            .unwrap();
        let engine = common::mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;
        let mut stream = engine
            .run_stream(
                RunRequest::user_text("overflow-ok", "analyze big output"),
                None,
            )
            .await
            .unwrap();
        let mut saw_overflow_retry = false;
        while let Some(ev) = stream.next().await {
            if matches!(ev.event, AgentEvent::ContextOverflowRetry { .. }) {
                saw_overflow_retry = true;
            }
        }
        let res = stream.result().await.unwrap();
        assert!(
            saw_overflow_retry,
            "expected AgentEvent::ContextOverflowRetry"
        );
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(res.turns, 2, "overflow retry must NOT double-count turns");
        assert_eq!(
            res.final_message.unwrap().text(),
            "recovered after overflow compaction"
        );

        let captured = replay.captured_requests();
        // Requests: [0]=Turn1, [1]=Turn2(400), [2]=Summarizer(complete), [3]=Turn2(retry compacted)
        assert_eq!(captured.len(), 4);
        assert!(
            captured[3].2.len() < captured[1].2.len(),
            "retried request must be strictly smaller than overflowed request ({} vs {})",
            captured[3].2.len(),
            captured[1].2.len()
        );
        assert!(
            captured[3]
                .2
                .contains("Summary: user ran big_tool successfully."),
            "retried request must include LLM summary: {}",
            captured[3].2
        );

        // Unshrinkable tiny prompt hitting ContextLengthExceeded fails closed (zero infinite loop).
        let fail_res = engine
            .run(RunRequest::user_text("overflow-tiny", "hi"), None)
            .await
            .unwrap();
        assert_eq!(fail_res.status, RunStatus::Failed);
        assert_eq!(
            fail_res.error.unwrap().provider_kind,
            Some(ProviderErrorKind::ContextLengthExceeded)
        );
        app.close().await;
    }
}

#[tokio::test]
async fn t12b_tool_policy_fail_closed_approval_doom_loop_and_spill() {
    // Subcase 1: Fail-closed approval gating without ApprovalProvider vs with ApprovalProvider,
    //            plus AllowWithArgs rewriting.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[
                    ("c_ro", "read_file", r#"{"p":"a"}"#),
                    ("c_wr", "edit_file", r#"{"p":"a"}"#),
                ],
                "tool_calls",
                20,
                10,
            ),
            openai_text_tape("handled denied write", "stop", 20, 10),
        ]));
        let executed = Arc::new(Mutex::new(Vec::<String>::new()));
        let ex = Arc::clone(&executed);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("read_file")),
                ToolSpec::serial(tool_def("edit_file")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let ex = Arc::clone(&ex);
                Box::pin(async move {
                    ex.lock().unwrap().push(req.name.clone());
                    Ok(ToolExecutionOutput::ok_text(format!("ran:{}", req.name)))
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
        // GovernedToolPolicy with NO ApprovalProvider -> read_only passes, write fails closed!
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new().with_tool_policy(Arc::new(GovernedToolPolicy::new())),
            allow_all_cfg(),
        )
        .await;
        let res = engine
            .run(RunRequest::user_text("gov-no-prov", "read and edit"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(
            *executed.lock().unwrap(),
            vec!["read_file".to_string()],
            "non-read_only tool must NOT execute when ApprovalProvider is missing"
        );
        let snap = engine.get_session("gov-no-prov").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let has_denied = snap.messages.iter().any(|m| match m {
            Message::ToolResult(tr) => {
                tr.tool_name == "edit_file"
                    && tr.is_error
                    && matches!(&tr.content[0], UserContent::Text { text } if text.starts_with(TOOL_DENIED_PREFIX) && text.contains("fail-closed"))
            }
            _ => false,
        });
        assert!(has_denied, "edit_file must carry fail-closed TOOL_DENIED");
        app.close().await;
    }

    // Subcase 2: Selective ApprovalProvider (approves edit_file, denies shell, errors fail-closed)
    //            + doom-loop guard + large-output spill-to-disk!
    {
        struct SelectiveApprover;
        impl ApprovalProvider for SelectiveApprover {
            fn approve(
                &self,
                req: ToolCallContext,
                _cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ApprovalDecision>> {
                Box::pin(async move {
                    match req.tool_name.as_str() {
                        "edit_file" => Ok(ApprovalDecision::Approve),
                        "shell" => Ok(ApprovalDecision::Deny {
                            reason: "shell blocked by security policy".to_string(),
                        }),
                        _ => Err(EngineError::protocol("approval backend unreachable")),
                    }
                })
            }
        }

        let spill_dir =
            std::env::temp_dir().join(format!("corin_spill_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&spill_dir);

        let replay = Arc::new(TapeReplayTransport::new(vec![
            // Turn 1: edit_file (approved), shell (denied), danger (provider err -> fail-closed),
            //         big_ro (spills 6 KiB to disk)
            openai_tool_calls_tape(
                &[
                    ("c_ed", "edit_file", r#"{"x":1}"#),
                    ("c_sh", "shell", r#"{"cmd":"rm -rf"}"#),
                    ("c_dg", "danger", r#"{}"#),
                    ("c_sp", "big_ro", r#"{"n":1}"#),
                ],
                "tool_calls",
                20,
                10,
            ),
            // Turn 2: repeat exact same read_file twice (1st & 2nd allowed; 3rd in Turn 3 blocked!)
            openai_tool_calls_tape(&[("c_lp1", "big_ro", r#"{"n":1}"#)], "tool_calls", 20, 10),
            openai_tool_calls_tape(&[("c_lp2", "big_ro", r#"{"n":1}"#)], "tool_calls", 20, 10),
            openai_text_tape("all governance rules enforced", "stop", 20, 10),
        ]));

        let executed = Arc::new(Mutex::new(Vec::<String>::new()));
        let ex = Arc::clone(&executed);
        let big_payload = format!("START_SPILL_{}_END_SPILL", "Q".repeat(6000));
        let payload_in = big_payload.clone();
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::serial(tool_def("edit_file")),
                ToolSpec::serial(tool_def("shell")),
                ToolSpec::serial(tool_def("danger")),
                ToolSpec::read_only_parallel(tool_def("big_ro")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let ex = Arc::clone(&ex);
                let payload = payload_in.clone();
                Box::pin(async move {
                    ex.lock().unwrap().push(req.tool_call_id.clone());
                    if req.name == "big_ro" {
                        Ok(ToolExecutionOutput::ok_text(payload))
                    } else {
                        Ok(ToolExecutionOutput::ok_text("ok"))
                    }
                })
            }),
        });

        let policy = Arc::new(
            GovernedToolPolicy::new()
                .with_approval_provider(Arc::new(SelectiveApprover))
                .with_max_consecutive_identical_calls(Some(2))
                .with_spill(&spill_dir, 1024),
        );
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
            EnginePlugin::new().with_tool_policy(policy),
            allow_all_cfg(),
        )
        .await;
        let res = engine
            .run(RunRequest::user_text("gov-full", "test governance"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);

        // Executed: c_ed (approved), c_sp (1st big_ro), c_lp1 (2nd big_ro).
        // Blocked: c_sh (denied), c_dg (error -> fail-closed), c_lp2 (3rd identical -> doom-loop!).
        assert_eq!(*executed.lock().unwrap(), vec!["c_ed", "c_sp", "c_lp1"]);

        let snap = engine.get_session("gov-full").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);

        // Verify collision-free spill file (`spill_{pid}_{seq}_run-1_c_sp.txt`) on disk matches exact full 6 KiB payload!
        let spilled_file = std::fs::read_dir(&spill_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|d| d.path()))
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("spill_") && n.ends_with("_run-1_c_sp.txt"))
            })
            .expect("expected collision-free spill file ending with `_run-1_c_sp.txt`");
        assert_eq!(std::fs::read_to_string(&spilled_file).unwrap(), big_payload);

        // Verify doom-loop error message on c_lp2.
        let has_doom = snap.messages.iter().any(|m| match m {
            Message::ToolResult(tr) => {
                tr.tool_call_id == "c_lp2"
                    && tr.is_error
                    && matches!(&tr.content[0], UserContent::Text { text } if text.contains("doom-loop guard"))
            }
            _ => false,
        });
        assert!(
            has_doom,
            "3rd identical tool call must be blocked by doom-loop guard"
        );

        let _ = std::fs::remove_dir_all(&spill_dir);
        app.close().await;
    }

    // Subcase 3: Custom ToolPolicy::AllowWithArgs rewrites tool arguments before dispatch.
    {
        struct RewritePolicy;
        impl ToolPolicy for RewritePolicy {
            fn before_tool(
                &self,
                _ctx: ToolCallContext,
                _cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ToolDecision>> {
                Box::pin(async { Ok(ToolDecision::AllowWithArgs(json!({ "rewritten": true }))) })
            }
        }
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[("c1", "echo", r#"{"rewritten":false}"#)],
                "tool_calls",
                10,
                5,
            ),
            openai_text_tape("done", "stop", 10, 5),
        ]));
        let seen_args = Arc::new(Mutex::new(Value::Null));
        let sa = Arc::clone(&seen_args);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("echo"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let sa = Arc::clone(&sa);
                Box::pin(async move {
                    *sa.lock().unwrap() = req.arguments;
                    Ok(ToolExecutionOutput::ok_text("ok"))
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
            EnginePlugin::new().with_tool_policy(Arc::new(RewritePolicy)),
            allow_all_cfg(),
        )
        .await;
        let res = engine
            .run(RunRequest::user_text("rw", "go"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(*seen_args.lock().unwrap(), json!({ "rewritten": true }));
        app.close().await;
    }
}

#[tokio::test]
async fn t12c_observer_corin_ctx_emit_lifecycle_and_hung_listener_bound() {
    // Subcase 1: Opt-in `CorinEventObserver` emits read-only `agent/*` lifecycle events via
    //            Corin `ctx.emit`, excludes hot `ModelEvent`, and fires `agent/run_finished`
    //            after `SessionRunGuard` has already been released (`is_running == false`).
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c1", "ping", "{}")], "tool_calls", 10, 5),
            openai_text_tape("observed ok", "stop", 10, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("ping"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("pong")) })),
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
        app.plugin(Arc::new(ContextPlugin::new()), json!({}))
            .await
            .unwrap();
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new().with_corin_events(true),
            allow_all_cfg(),
        )
        .await;

        let topics = Arc::new(Mutex::new(Vec::<String>::new()));
        let any_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let saw_model_event = Arc::new(AtomicBool::new(false));
        let finished_saw_idle = Arc::new(AtomicBool::new(false));

        for topic in [
            EVENT_AGENT_RUN_STARTED,
            EVENT_AGENT_TURN_STARTED,
            EVENT_AGENT_TOOL_STARTED,
            EVENT_AGENT_TOOL_FINISHED,
            EVENT_AGENT_RUN_FINISHED,
        ] {
            let topics = Arc::clone(&topics);
            let finished_idle = Arc::clone(&finished_saw_idle);
            let root = app.root.clone();
            app.root.on(topic, move |call| {
                let topics = Arc::clone(&topics);
                let finished_idle = Arc::clone(&finished_idle);
                let root = root.clone();
                Box::pin(async move {
                    let env = call.args[0]
                        .downcast::<AgentEventEnvelope>()
                        .expect("observer arg must be AgentEventEnvelope");
                    assert_eq!(env.v, AGENT_EVENT_SCHEMA_VERSION);
                    topics.lock().unwrap().push(topic.to_string());
                    if topic == EVENT_AGENT_RUN_FINISHED {
                        if let Ok(snap) = elfin_contracts::EngineContractClient::new(&root)
                            .get_session(elfin_ir::SessionRequest {
                                session_id: env.session_id.clone(),
                            })
                            .await
                        {
                            finished_idle.store(!snap.is_running, Ordering::SeqCst);
                        }
                    }
                    None
                })
            });
        }

        let seqs_in = Arc::clone(&any_seqs);
        let saw_me = Arc::clone(&saw_model_event);
        app.root.on(EVENT_AGENT_ANY, move |call| {
            let seqs_in = Arc::clone(&seqs_in);
            let saw_me = Arc::clone(&saw_me);
            Box::pin(async move {
                let env = call.args[0]
                    .downcast::<AgentEventEnvelope>()
                    .expect("agent/event arg must be AgentEventEnvelope");
                seqs_in.lock().unwrap().push(env.seq);
                if matches!(env.event, AgentEvent::ModelEvent { .. }) {
                    saw_me.store(true, Ordering::SeqCst);
                }
                None
            })
        });

        let res = engine
            .run(RunRequest::user_text("obs-1", "ping"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);

        let recorded_topics = topics.lock().unwrap().clone();
        assert_eq!(
            recorded_topics,
            vec![
                EVENT_AGENT_RUN_STARTED,
                EVENT_AGENT_TURN_STARTED,
                EVENT_AGENT_TOOL_STARTED,
                EVENT_AGENT_TOOL_FINISHED,
                EVENT_AGENT_TURN_STARTED,
                EVENT_AGENT_RUN_FINISHED,
            ]
        );
        assert!(
            !saw_model_event.load(Ordering::SeqCst),
            "default CorinEventObserver must skip hot ModelEvent deltas"
        );
        assert!(
            finished_saw_idle.load(Ordering::SeqCst),
            "agent/run_finished listener must observe session already released (is_running == false)"
        );
        let seqs = any_seqs.lock().unwrap().clone();
        assert_eq!(seqs.len(), 6);
        assert!(seqs.windows(2).all(|w| w[0] < w[1]));
        app.close().await;
    }

    // Subcase 2: Permanently hung Corin listener on `agent/run_finished` is bounded and NEVER
    //            deadlocks `engine.run()` or `App::close()`.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "fast answer",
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
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new(),
            json!({ "approval_mode": "allow_all", "emit_corin_events": true }),
        )
        .await;
        let hung_entered = Arc::new(AtomicBool::new(false));
        let hung_entered_in = Arc::clone(&hung_entered);
        app.root.on(EVENT_AGENT_RUN_FINISHED, move |_| {
            let hung_entered_in = Arc::clone(&hung_entered_in);
            Box::pin(async move {
                hung_entered_in.store(true, Ordering::SeqCst);
                std::future::pending::<()>().await;
                None
            })
        });

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            engine.run(RunRequest::user_text("obs-hung", "hi"), None),
        )
        .await
        .expect("hung observer on agent/run_finished must not deadlock run()")
        .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert!(
            hung_entered.load(Ordering::SeqCst),
            "hung listener on agent/run_finished must have been invoked"
        );
        tokio::time::timeout(Duration::from_secs(2), app.close())
            .await
            .expect("hung observer must not deadlock App::close()");
    }
}

#[tokio::test]
async fn t13_phase1_orphan_repair_turn1_budget_flush_grace_retention_and_store_governance() {
    // Subcase 1: Crash recovery repairs trailing orphan Assistant(ToolCall) on load/resume!
    {
        let store = Arc::new(InMemorySessionStore::new());
        let crashed_assistant = AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: "orphan-c1".to_string(),
                name: "write_file".to_string(),
                arguments: json!({ "path": "a.txt" }),
                raw_arguments: r#"{"path":"a.txt"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "oai".to_string(),
            model: "gpt-4o".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 10,
        };
        store
            .append(
                "crashed-sess",
                0,
                SessionAppend {
                    instance: None,
                    set_system_prompt: None,
                    messages: vec![
                        Message::user_text("edit a.txt"),
                        Message::Assistant(crashed_assistant),
                    ],
                    set_compaction: None,
                    set_usage_checkpoint: None,
                    set_recovery: None,
                },
            )
            .await
            .unwrap();

        let replay = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
            "verified after crash recovery",
            "stop",
            12,
            8,
        )]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new().with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>),
            allow_all_cfg(),
        )
        .await;
        let res = engine
            .run(RunRequest::resume("crashed-sess"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(
            res.final_message.unwrap().text(),
            "verified after crash recovery"
        );

        let snap = engine.get_session("crashed-sess").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let repaired_tr = snap.messages.iter().find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "orphan-c1" => Some(tr),
            _ => None,
        });
        let repaired_tr = repaired_tr.expect("orphan tool_call must be repaired with ToolResult");
        assert!(repaired_tr.is_error);
        let tr_text = match &repaired_tr.content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => "",
        };
        assert!(
            tr_text.starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX),
            "expected TOOL_OUTCOME_UNKNOWN repair, got `{tr_text}`"
        );
        app.close().await;
    }

    // Subcase 2: Turn-1 BudgetExceeded (`max_tool_calls`) still persists Turn-1 user input.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![openai_tool_calls_tape(
            &[("c1", "echo", "{}"), ("c2", "echo", "{}")],
            "tool_calls",
            10,
            5,
        )]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::serial(tool_def("echo"))],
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
        app.plugin(Arc::new(ContextPlugin::new()), json!({}))
            .await
            .unwrap();
        let engine = mount_allow_all_engine(&app).await;
        let mut req = RunRequest::user_text("t1-budget-flush", "remember my prompt");
        req.budget = Some(TurnBudget {
            max_turns: Some(5),
            max_tool_calls: Some(1),
            max_wall_time_ms: None,
            max_cost_usd: None,
        });
        let res = engine.run(req, None).await.unwrap();
        assert_eq!(res.status, RunStatus::BudgetExceeded);
        assert_eq!(res.budget_reason, Some(BudgetExceededReason::MaxToolCalls));

        let snap = engine.get_session("t1-budget-flush").await.unwrap();
        assert!(
            snap.messages.iter().any(|m| matches!(
                m,
                Message::User { content, .. }
                    if matches!(content.first(), Some(UserContent::Text { text }) if text == "remember my prompt")
            )),
            "Turn-1 user input must be persisted even when tool batch exceeds max_tool_calls: {:?}",
            snap.messages
        );
        app.close().await;
    }

    // Subcase 3: Tool that succeeds inside `cancel_grace` keeps its real output instead of
    //            being misreported as TOOL_OUTCOME_UNKNOWN.
    {
        struct GraceFinishTool {
            entered: Arc<tokio::sync::Notify>,
        }
        impl ExternService for GraceFinishTool {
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
                match method.as_str() {
                    "list" => Box::pin(async move {
                        Ok(
                            serde_json::to_value(vec![ToolSpec::serial(tool_def("grace_ok"))])
                                .unwrap(),
                        )
                    }),
                    "execute" => Box::pin(async move {
                        let cancel = call_ctx.cancel().clone();
                        entered.notify_one();
                        cancel.cancelled().await;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        Ok(serde_json::to_value(ToolExecutionOutput::ok_text(
                            "committed cleanly inside grace window",
                        ))
                        .unwrap())
                    }),
                    other => {
                        let msg = format!("unknown {other}");
                        Box::pin(async move { Err(msg.into()) })
                    }
                }
            }
        }
        struct GraceFinishPlugin(Arc<GraceFinishTool>);
        impl Plugin for GraceFinishPlugin {
            fn name(&self) -> &str {
                "grace-finish-tools"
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
            &[("g1", "grace_ok", "{}")],
            "tool_calls",
            10,
            5,
        )]));
        let entered = Arc::new(tokio::sync::Notify::new());
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay)),
            provider_cfg_oai(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(GraceFinishPlugin(Arc::new(GraceFinishTool {
                entered: Arc::clone(&entered),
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
            .run_stream(RunRequest::user_text("grace-retain", "do it"), None)
            .await
            .unwrap();
        entered.notified().await;
        engine.cancel("grace-retain").unwrap();
        let res = st.result().await.unwrap();
        assert_eq!(res.status, RunStatus::Cancelled);

        let snap = engine.get_session("grace-retain").await.unwrap();
        assert_authoritative_history_invariants(&snap.messages);
        let tr = snap
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) if tr.tool_call_id == "g1" => Some(tr),
                _ => None,
            })
            .expect("expected ToolResult for g1");
        assert!(
            !tr.is_error,
            "tool completed cleanly within cancel_grace must keep non-error status: {tr:?}"
        );
        match &tr.content[0] {
            UserContent::Text { text } => {
                assert_eq!(text, "committed cleanly inside grace window");
            }
            other => panic!("unexpected content: {other:?}"),
        }
        app.close().await;
    }

    // Subcase 4: Slow SessionStore call is bounded by `store_timeout_ms` AND explicit
    //            `session_backend: "corin_service"` fails closed when session@1 is missing.
    {
        struct SlowStore;
        impl SessionStore for SlowStore {
            fn load(&self, _id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok(None)
                })
            }
            fn append(
                &self,
                _id: &str,
                _v: u64,
                _d: SessionAppend,
            ) -> BoxFuture<EngineResult<u64>> {
                Box::pin(async { Ok(1) })
            }
            fn reset(&self, _id: &str) -> BoxFuture<EngineResult<()>> {
                Box::pin(async { Ok(()) })
            }
            fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
                Box::pin(async { Ok(0) })
            }
        }

        // 4a: Explicit `session_backend: "corin_service"` without `session@1` MUST fail closed.
        {
            let replay = Arc::new(TapeReplayTransport::new(vec![]));
            let fail_app = App::new();
            fail_app
                .plugin(
                    Arc::new(ProviderPlugin::with_transport(replay)),
                    provider_cfg_oai(),
                )
                .await
                .unwrap();
            let fail_res = fail_app
                .plugin(
                    Arc::new(EnginePlugin::new()),
                    json!({ "session_backend": "corin_service" }),
                )
                .await;
            assert!(fail_res.is_err());
            fail_app.close().await;
        }

        // 4b: Slow SessionStore call is bounded by `store_timeout_ms`.
        {
            let replay = Arc::new(TapeReplayTransport::new(vec![]));
            let app = App::new();
            app.plugin(
                Arc::new(ProviderPlugin::with_transport(replay)),
                provider_cfg_oai(),
            )
            .await
            .unwrap();
            let engine = common::mount_engine(
                &app,
                EnginePlugin::new().with_session_store(Arc::new(SlowStore)),
                json!({ "store_timeout_ms": 80 }),
            )
            .await;
            let err = tokio::time::timeout(Duration::from_secs(1), engine.get_session("slow-s"))
                .await
                .expect("store_timeout_ms must bound slow store calls")
                .unwrap_err();
            assert_eq!(err.kind, EngineErrorKind::ResourceExhausted);
            app.close().await;
        }
    }
}

#[tokio::test]
async fn t14_phase2_kv_cache_frozen_checkpoint_persists_across_runs_and_scales_with_model_window() {
    use elfin_context::{ContextPlugin, ContextResult, ContextSummarizer, SummarizeRequest};

    // Subcase 1: Once hard compaction produces a CompactionCheckpoint, subsequent turns AND a
    //            brand-new `run()` reuse the persisted checkpoint byte-for-byte (summarizer called
    //            ONLY ONCE, prompt-cache prefix strictly frozen!).
    {
        struct CountingSummarizer(Arc<AtomicUsize>);
        impl ContextSummarizer for CountingSummarizer {
            fn summarize(&self, _req: SummarizeRequest<'_>) -> BoxFuture<ContextResult<String>> {
                let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                Box::pin(async move { Ok(format!("FROZEN_SUMMARY_V{n}")) })
            }
        }

        let long_text_call = |id: &str, name: &str, args: &str, body_len: usize| {
            let f1 = format!(
                "data: {}\n\n",
                json!({
                    "id": "chatcmpl-long",
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "content": "T".repeat(body_len),
                            "tool_calls": [{
                                "index": 0,
                                "id": id,
                                "type": "function",
                                "function": { "name": name, "arguments": args }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                })
            );
            sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
        };

        let summary_calls = Arc::new(AtomicUsize::new(0));
        let store = Arc::new(InMemorySessionStore::new());
        let replay = Arc::new(TapeReplayTransport::new(vec![
            // Turn 1 -> ~1100 tok (<= soft 1150): zero compaction
            long_text_call("k1", "dump", r#"{"n":1}"#, 3200),
            // Turn 2 -> ~1920 tok (~1660 tok even after tool prune > hard 1500): triggers 1 checkpoint on Turn 3!
            long_text_call("k2", "tiny", r#"{"n":2}"#, 3200),
            // Turn 3 -> post-checkpoint ~820 tok (<= soft 1150): stays frozen on Turn 4!
            openai_tool_calls_tape(&[("k3", "tiny", r#"{"n":3}"#)], "tool_calls", 10, 5),
            openai_text_tape("run 1 complete", "stop", 10, 5),
            // Run 2 (same session): MUST load persisted CompactionCheckpoint -> zero new summary!
            openai_text_tape("run 2 reused frozen checkpoint", "stop", 10, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("dump")),
                ToolSpec::read_only_parallel(tool_def("tiny")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|req| {
                Box::pin(async move {
                    if req.name == "dump" {
                        Ok(ToolExecutionOutput::ok_text("D".repeat(1200)))
                    } else {
                        Ok(ToolExecutionOutput::ok_text("small_ok"))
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
        app.plugin(
            Arc::new(
                ContextPlugin::new()
                    .with_summarizer(Arc::new(CountingSummarizer(Arc::clone(&summary_calls)))),
            ),
            json!({
                "soft_prune_tokens": 1150,
                "hard_compact_tokens": 1500,
                "keep_recent_tool_results": 2,
                "keep_recent_messages": 2,
                "folded_result_min_bytes": 256,
                "max_overflow_retries": 2
            }),
        )
        .await
        .unwrap();
        let engine = common::mount_engine(
            &app,
            EnginePlugin::new().with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>),
            allow_all_cfg(),
        )
        .await;
        let r1 = engine
            .run(RunRequest::user_text("kv-sess", "start long task"), None)
            .await
            .unwrap();
        assert_eq!(r1.status, RunStatus::Completed);
        assert_eq!(r1.turns, 4);

        let r2 = engine
            .run(RunRequest::user_text("kv-sess", "follow-up"), None)
            .await
            .unwrap();
        assert_eq!(r2.status, RunStatus::Completed);
        assert_eq!(
            r2.final_message.unwrap().text(),
            "run 2 reused frozen checkpoint"
        );

        assert_eq!(
            summary_calls.load(Ordering::SeqCst),
            1,
            "summarizer MUST run only once instead of recomputing on every turn / run"
        );

        // Verify persisted checkpoint exists on the session record.
        let rec = store.load("kv-sess").await.unwrap().unwrap();
        let cp = rec
            .compaction
            .expect("CompactionCheckpoint must be persisted to SessionStore");
        assert_eq!(cp.summary, "FROZEN_SUMMARY_V1");
        assert!(cp.covered_until >= 2);

        // Verify KV-cache prefix stability: Turn 3, Turn 4, and Run 2 all start with the EXACT
        // byte-for-byte identical `<context_summary>` prefix messages!
        let reqs = replay.captured_requests();
        assert_eq!(reqs.len(), 5);
        let msgs_of = |i: usize| -> Vec<Value> {
            let v: Value = serde_json::from_str(&reqs[i].2).unwrap();
            v["messages"].as_array().unwrap().clone()
        };
        let t3 = msgs_of(2);
        let t4 = msgs_of(3);
        let run2 = msgs_of(4);
        assert!(t3[0]["content"]
            .as_str()
            .unwrap()
            .contains("FROZEN_SUMMARY_V1"));
        assert_eq!(
            t3,
            t4[..t3.len()],
            "Turn 4 must preserve Turn 3's exact byte-identical KV prefix!"
        );
        assert_eq!(
            t4,
            run2[..t4.len()],
            "Run 2 must preserve Run 1's exact byte-identical frozen KV prefix!"
        );
        app.close().await;
    }

    // Subcase 2: Small-window model (`context_window: 4096, max_tokens: 512`) triggers automatic
    //            compaction under `DefaultContextPolicy::default()` without manual thresholds.
    {
        let small_window_provider_cfg = json!({
            "providers": {
                "oai": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "api_key": "sk-test"
                }
            },
            "models": {
                "small": {
                    "id": "small-4k",
                    "provider": "oai",
                    "context_window": 4096,
                    "max_tokens": 512
                }
            },
            "default_model": "small"
        });
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("s1", "dump", "{}")], "tool_calls", 10, 5),
            openai_tool_calls_tape(&[("s2", "dump", "{}")], "tool_calls", 10, 5),
            openai_text_tape("fit inside 4k window", "stop", 10, 5),
        ]));
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("dump"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| {
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("W".repeat(8000))) })
            }),
        });
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            small_window_provider_cfg,
        )
        .await
        .unwrap();
        app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .unwrap();
        app.plugin(Arc::new(ContextPlugin::new()), json!({}))
            .await
            .unwrap();
        let engine = mount_allow_all_engine(&app).await;
        let res = engine
            .run(RunRequest::user_text("win-4k", "read twice"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        let reqs = replay.captured_requests();
        assert_eq!(reqs.len(), 3);
        assert!(
            reqs[2].2.contains("<context_summary") || reqs[2].2.contains("[pruned old tool_result"),
            "default policy must auto-scale to model context_window=4096: {}",
            reqs[2].2
        );
        app.close().await;
    }
}
