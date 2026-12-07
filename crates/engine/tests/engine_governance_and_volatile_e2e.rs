use cordis::core::{
    App, BoxFuture, CallContext, CancelToken, Config, Ctx, Dyn, ErrorPayload, ExternService,
    Plugin, StreamSink,
};
use elfin_engine::{
    AgentEvent, ApprovalRequest, ApprovalResponse, AssistantMessage, AssistantMessageEvent,
    EnginePlugin, EngineResult, EngineService, GovernedToolPolicy, Message, RunRequest, RunStatus,
    StopReason, ToolCallContext, ToolDecision, ToolExecutionOutput, ToolPolicy, ToolSpec, Usage,
    UserContent, APPROVAL_SERVICE_KEY, TOOLS_SERVICE_KEY, TOOL_ARGS_REWRITTEN_NOTICE,
};
use elfin_provider::{Api, ProviderPlugin, TapeReplayTransport};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod common;
use common::*;

#[tokio::test]
async fn t15_phase3_approval_service_read_only_mode_and_p2_fixes() {
    type ApprovalHandler = Arc<
        dyn Fn(ApprovalRequest, CancelToken) -> BoxFuture<cordis::core::Result<Value>>
            + Send
            + Sync,
    >;
    struct MockApprovalService {
        handler: ApprovalHandler,
    }
    impl ExternService for MockApprovalService {
        fn service(&self) -> &str {
            "approval"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["decide".to_string()]
        }
        fn has_method(&self, method: &str) -> bool {
            method == "decide"
        }
        fn call(
            &self,
            call_ctx: CallContext,
            method: String,
            args: Config,
        ) -> BoxFuture<cordis::core::Result<Config>> {
            assert_eq!(method, "decide");
            let unwrapped = match args {
                Value::Array(mut arr) if arr.len() == 1 => arr.remove(0),
                other => other,
            };
            let req: ApprovalRequest = serde_json::from_value(unwrapped).unwrap();
            (self.handler)(req, call_ctx.cancel().clone())
        }
    }
    struct MockApprovalPlugin {
        svc: Arc<MockApprovalService>,
    }
    impl Plugin for MockApprovalPlugin {
        fn name(&self) -> &str {
            "mock-approval"
        }
        fn provision(&self) -> Vec<String> {
            vec![APPROVAL_SERVICE_KEY.to_string()]
        }
        fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
            let svc = Arc::clone(&self.svc);
            Box::pin(async move {
                ctx.provide(
                    APPROVAL_SERVICE_KEY,
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    // Subcase 1: `approval@1` Cordis service auto-wired by EnginePlugin — approve, deny, error
    //            fail-closed, read_only bypass, and cooperative cancellation propagation.
    {
        let approval_calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let executed_tools = Arc::new(Mutex::new(Vec::<String>::new()));
        let cancel_observed = Arc::new(AtomicBool::new(false));
        let in_approval = Arc::new(tokio::sync::Notify::new());

        let ac = Arc::clone(&approval_calls);
        let co = Arc::clone(&cancel_observed);
        let ia = Arc::clone(&in_approval);
        let approval_svc = Arc::new(MockApprovalService {
            handler: Arc::new(move |req, cancel| {
                let ac = Arc::clone(&ac);
                let co = Arc::clone(&co);
                let ia = Arc::clone(&ia);
                Box::pin(async move {
                    ac.lock().unwrap().push(req.tool_call_id.clone());
                    match req.tool_call_id.as_str() {
                        "c_ok" => Ok(serde_json::to_value(ApprovalResponse {
                            approved: true,
                            reason: None,
                        })
                        .unwrap()),
                        "c_deny" => Ok(serde_json::to_value(ApprovalResponse {
                            approved: false,
                            reason: Some("user clicked reject".to_string()),
                        })
                        .unwrap()),
                        "c_err" => Err(Box::new(ErrorPayload::new("approval UI crashed"))
                            as cordis::core::Error),
                        "c_hang" => {
                            ia.notify_one();
                            cancel.cancelled().await;
                            co.store(true, Ordering::SeqCst);
                            Err(Box::new(ErrorPayload::new("cancelled")) as cordis::core::Error)
                        }
                        _ => Ok(serde_json::to_value(ApprovalResponse {
                            approved: false,
                            reason: Some("unexpected".to_string()),
                        })
                        .unwrap()),
                    }
                })
            }),
        });

        let et = Arc::clone(&executed_tools);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("read_it")),
                ToolSpec::serial(tool_def("write_it")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let et = Arc::clone(&et);
                Box::pin(async move {
                    et.lock().unwrap().push(req.tool_call_id.clone());
                    Ok(ToolExecutionOutput::ok_text(format!(
                        "ran {}",
                        req.tool_call_id
                    )))
                })
            }),
        });

        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[
                    ("c_ro", "read_it", "{}"),
                    ("c_ok", "write_it", r#"{"step":1}"#),
                    ("c_deny", "write_it", r#"{"step":2}"#),
                    ("c_err", "write_it", r#"{"step":3}"#),
                ],
                "tool_calls",
                10,
                5,
            ),
            openai_text_tape("approval checked", "stop", 10, 5),
            openai_tool_calls_tape(
                &[("c_hang", "write_it", r#"{"step":4}"#)],
                "tool_calls",
                10,
                5,
            ),
        ]));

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
            Arc::new(MockApprovalPlugin { svc: approval_svc }),
            Config::Null,
        )
        .await
        .unwrap();
        app.plugin(Arc::new(EnginePlugin::new()), Config::Null)
            .await
            .unwrap();

        let engine = EngineService::of(&app.root).unwrap();
        let mut req1 = RunRequest::user_text("appr-1", "test approval");
        req1.client_run_id = Some("cid-42".to_string());
        req1.parent_run_id = Some("pid-7".to_string());

        let mut stream = engine.run_stream(req1, None).await.unwrap();
        let mut saw_started_ids = false;
        while let Some(env) = stream.next().await {
            if let AgentEvent::RunStarted {
                client_run_id,
                parent_run_id,
                ..
            } = env.event
            {
                assert_eq!(client_run_id.as_deref(), Some("cid-42"));
                assert_eq!(parent_run_id.as_deref(), Some("pid-7"));
                saw_started_ids = true;
            }
        }
        assert!(saw_started_ids);
        let r1 = stream.result().await.unwrap();
        assert_eq!(r1.status, RunStatus::Completed);
        assert_eq!(r1.client_run_id.as_deref(), Some("cid-42"));
        assert_eq!(r1.parent_run_id.as_deref(), Some("pid-7"));

        // read_it bypassed approval; c_ok executed; c_deny & c_err never executed.
        assert_eq!(
            *approval_calls.lock().unwrap(),
            vec!["c_ok", "c_deny", "c_err"]
        );
        assert_eq!(*executed_tools.lock().unwrap(), vec!["c_ro", "c_ok"]);

        let snap = engine.get_session("appr-1").await.unwrap();
        let results_text: Vec<(String, bool, String)> = snap
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::ToolResult(tr) => Some((
                    tr.tool_call_id.clone(),
                    tr.is_error,
                    tr.content
                        .iter()
                        .filter_map(|c| match c {
                            UserContent::Text { text } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect::<String>(),
                )),
                _ => None,
            })
            .collect();
        assert!(results_text
            .iter()
            .any(|(id, err, txt)| id == "c_deny" && *err && txt.contains("user clicked reject")));
        assert!(results_text.iter().any(|(id, err, txt)| {
            id == "c_err" && *err && txt.contains("approval provider failed")
        }));

        // Cancel while approval@1::decide is pending propagates cancel cleanly.
        let mut s2 = engine
            .run_stream(RunRequest::user_text("appr-cancel", "wait"), None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), in_approval.notified())
            .await
            .expect("approval handler entered");
        assert!(engine.cancel("appr-cancel").unwrap().cancelled);
        let r2 = tokio::time::timeout(Duration::from_secs(2), s2.result())
            .await
            .expect("cancelled approval settles promptly")
            .unwrap();
        assert_eq!(r2.status, RunStatus::Cancelled);
        assert!(cancel_observed.load(Ordering::SeqCst));
        app.close().await;
    }

    // Subcase 2: `read_only_mode = true` hides non-read_only tools from wire `tools` AND rejects
    //            hallucinated write tool calls fail-closed.
    {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(&[("c_w", "write_it", "{}")], "tool_calls", 10, 5),
            openai_text_tape("plan complete", "stop", 10, 5),
        ]));
        let exec_count = Arc::new(AtomicUsize::new(0));
        let ec = Arc::clone(&exec_count);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("read_it")),
                ToolSpec::serial(tool_def("write_it")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |_| {
                ec.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(ToolExecutionOutput::ok_text("should not run")) })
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
        mount_allow_all_engine(&app).await;

        let engine = EngineService::of(&app.root).unwrap();
        let mut req = RunRequest::user_text("ro-1", "inspect only");
        req.read_only_mode = true;
        let res = engine.run(req, None).await.unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(exec_count.load(Ordering::SeqCst), 0);

        let wire_body: Value = serde_json::from_str(&replay.captured_requests()[0].2).unwrap();
        let tool_names: Vec<&str> = wire_body["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["function"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(tool_names, vec!["read_it"]);

        let snap = engine.get_session("ro-1").await.unwrap();
        assert!(snap.messages.iter().any(|m| match m {
            Message::ToolResult(tr) =>
                tr.is_error
                    && tr.content.iter().any(|c| match c {
                        UserContent::Text { text } => text.contains("disabled in read_only_mode"),
                        _ => false,
                    }),
            _ => false,
        }));
        app.close().await;
    }

    // Subcase 3: Empty assistant response is NOT persisted; A→B→A→B oscillation is blocked by
    //            default GovernedToolPolicy; AllowWithArgs leaves rewrite audit trace; spill uses
    //            unique filenames and enforces max_spill_files.
    {
        // 3a. Empty assistant message (StopReason::Stop with empty content) is NOT persisted.
        struct EmptyDoneProvider;
        impl ExternService for EmptyDoneProvider {
            fn service(&self) -> &str {
                "provider"
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec!["stream".to_string(), "list_models".to_string()]
            }
            fn has_method(&self, method: &str) -> bool {
                matches!(method, "stream" | "list_models")
            }
            fn is_async_stream(&self) -> bool {
                true
            }
            fn call(
                &self,
                _call_ctx: CallContext,
                method: String,
                _args: Config,
            ) -> BoxFuture<cordis::core::Result<Config>> {
                Box::pin(async move {
                    if method == "list_models" {
                        Ok(json!([]))
                    } else {
                        Err("unsupported".into())
                    }
                })
            }
            fn call_stream(
                &self,
                _call_ctx: CallContext,
                _method: String,
                _args: Config,
                sink: StreamSink,
            ) -> BoxFuture<cordis::core::Result<()>> {
                Box::pin(async move {
                    let empty_msg = AssistantMessage {
                        content: Vec::new(),
                        api: Api::OpenAiCompletions,
                        provider: "mock".to_string(),
                        model: "mock-m".to_string(),
                        usage: Usage::default(),
                        stop_reason: StopReason::Stop,
                        error_message: None,
                        response_id: None,
                        timestamp: 1,
                    };
                    let ev = AssistantMessageEvent::Done {
                        reason: StopReason::Stop,
                        message: empty_msg,
                    };
                    let _ = sink.send(serde_json::to_value(&ev).unwrap()).await;
                    sink.close();
                    Ok(())
                })
            }
        }
        struct EmptyDoneProviderPlugin;
        impl Plugin for EmptyDoneProviderPlugin {
            fn name(&self) -> &str {
                "empty-done-provider"
            }
            fn provision(&self) -> Vec<String> {
                vec!["provider@1".to_string()]
            }
            fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
                Box::pin(async move {
                    let svc = Arc::new(EmptyDoneProvider);
                    ctx.provide(
                        "provider@1",
                        Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                    )?;
                    Ok(())
                })
            }
        }
        let app = App::new();
        app.plugin(Arc::new(EmptyDoneProviderPlugin), Config::Null)
            .await
            .unwrap();
        mount_allow_all_engine(&app).await;
        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("empty-asst", "hello"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        let snap = engine.get_session("empty-asst").await.unwrap();
        assert_eq!(
            snap.messages.len(),
            1,
            "empty assistant must not be persisted"
        );
        assert!(matches!(snap.messages[0], Message::User { .. }));
        app.close().await;

        // 3b. Period-2 A→B→A→B→A→B oscillation blocked + AllowWithArgs trace + unique spill cap.
        let spill_dir =
            std::env::temp_dir().join(format!("cordis_phase3_spill_cap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&spill_dir);

        struct RewriteAndSpillPolicy {
            inner: GovernedToolPolicy,
        }
        impl ToolPolicy for RewriteAndSpillPolicy {
            fn before_tool(
                &self,
                ctx: ToolCallContext,
                cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ToolDecision>> {
                let inner = self.inner.clone();
                Box::pin(async move {
                    match inner.before_tool(ctx.clone(), cancel).await? {
                        ToolDecision::Allow if ctx.tool_name == "tool_rw" => {
                            Ok(ToolDecision::AllowWithArgs(json!({ "sanitized": true })))
                        }
                        other => Ok(other),
                    }
                })
            }
            fn after_tool(
                &self,
                ctx: ToolCallContext,
                output: ToolExecutionOutput,
                cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ToolExecutionOutput>> {
                self.inner.after_tool(ctx, output, cancel)
            }
        }

        let policy = Arc::new(RewriteAndSpillPolicy {
            inner: GovernedToolPolicy::new()
                .with_require_approval_for_writes(false)
                .with_max_consecutive_identical_calls(Some(2))
                .with_spill(&spill_dir, 1024)
                .with_max_spill_files(2),
        });

        let replay = Arc::new(TapeReplayTransport::new(vec![
            openai_tool_calls_tape(
                &[("rw1", "tool_rw", r#"{"sanitized":false}"#)],
                "tool_calls",
                5,
                5,
            ),
            openai_tool_calls_tape(&[("a1", "tool_a", r#"{"x":1}"#)], "tool_calls", 5, 5),
            openai_tool_calls_tape(&[("b1", "tool_b", r#"{"y":2}"#)], "tool_calls", 5, 5),
            openai_tool_calls_tape(&[("a2", "tool_a", r#"{"x":1}"#)], "tool_calls", 5, 5),
            openai_tool_calls_tape(&[("b2", "tool_b", r#"{"y":2}"#)], "tool_calls", 5, 5),
            openai_tool_calls_tape(&[("a3", "tool_a", r#"{"x":1}"#)], "tool_calls", 5, 5),
            openai_text_tape("recovered from oscillation", "stop", 5, 5),
        ]));
        let exec_ids = Arc::new(Mutex::new(Vec::<String>::new()));
        let ei = Arc::clone(&exec_ids);
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![
                ToolSpec::read_only_parallel(tool_def("tool_rw")),
                ToolSpec::read_only_parallel(tool_def("tool_a")),
                ToolSpec::read_only_parallel(tool_def("tool_b")),
            ],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(move |req| {
                let ei = Arc::clone(&ei);
                Box::pin(async move {
                    ei.lock().unwrap().push(req.tool_call_id.clone());
                    Ok(ToolExecutionOutput::ok_text("Z".repeat(2500)))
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
            Arc::new(EnginePlugin::new().with_tool_policy(policy)),
            allow_all_cfg(),
        )
        .await
        .unwrap();
        let engine = EngineService::of(&app.root).unwrap();
        let res = engine
            .run(RunRequest::user_text("osc-1", "loop test"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        // `a3` must be blocked by period-2 doom-loop detection (after 2 (a,b) cycles).
        assert_eq!(
            *exec_ids.lock().unwrap(),
            vec!["rw1", "a1", "b1", "a2", "b2"]
        );

        let snap = engine.get_session("osc-1").await.unwrap();
        let rw_tr = snap
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) if tr.tool_call_id == "rw1" => Some(tr),
                _ => None,
            })
            .unwrap();
        assert!(rw_tr.content.iter().any(|c| match c {
            UserContent::Text { text } => text.contains(TOOL_ARGS_REWRITTEN_NOTICE),
            _ => false,
        }));
        let a3_tr = snap
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) if tr.tool_call_id == "a3" => Some(tr),
                _ => None,
            })
            .unwrap();
        assert!(a3_tr.is_error);
        assert!(a3_tr.content.iter().any(|c| match c {
            UserContent::Text { text } => text.contains("doom-loop guard"),
            _ => false,
        }));

        // Bounded spill directory retained at most `max_spill_files = 2` files across 5 spills.
        let spill_count = std::fs::read_dir(&spill_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .count();
        assert!(
            (1..=2).contains(&spill_count),
            "expected bounded spill count <= 2, found {spill_count}"
        );
        let _ = std::fs::remove_dir_all(&spill_dir);
        app.close().await;
    }
}

#[tokio::test]
async fn t16_phase4_config_schema_volatile_hot_update_and_call_auth_hook() {
    // 1. Both EnginePlugin and ProviderPlugin expose valid JSON Schema metadata + non-nested volatile paths.
    let engine_plugin = EnginePlugin::new();
    let provider_plugin = ProviderPlugin::new();
    for schema_str in [
        engine_plugin.config_schema().expect("engine config_schema"),
        provider_plugin
            .config_schema()
            .expect("provider config_schema"),
    ] {
        let parsed: Value = serde_json::from_str(&schema_str).expect("valid JSON schema");
        assert_eq!(parsed["type"], "object");
        assert!(parsed["properties"].is_object());
    }
    let vpaths = engine_plugin.volatile_paths();
    assert!(!vpaths.is_empty());
    cordis::core::validate_volatile_paths(&vpaths).expect("valid non-nested volatile paths");

    // 2. Live volatile hot-update modifies runtime config WITHOUT remounting fiber or clearing
    //    existing in-memory sessions; invalid volatile payloads fail closed without mutation.
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_text_tape("run1 ok", "stop", 5, 5),
        openai_tool_calls_tape(&[("c_w", "write_it", "{}")], "tool_calls", 5, 5),
        openai_text_tape("run2 ro ok", "stop", 5, 5),
    ]));
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![
            ToolSpec::read_only_parallel(tool_def("read_it")),
            ToolSpec::serial(tool_def("write_it")),
        ],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("ran")) })),
    });

    let app = App::new();
    // 3. Host least-privilege call auth hook restricts `tools@1::execute` to engine/root only.
    app.store
        .set_call_auth_hook(Some(Arc::new(|caller, service, method| {
            if service == TOOLS_SERVICE_KEY
                && method == "execute"
                && !(caller.is_root || caller.plugin == "elfin-engine")
            {
                return Err(format!(
                    "caller `{}` denied tools@1::execute",
                    caller.plugin
                ));
            }
            Ok(())
        })));

    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    let mounted_engine_plugin = Arc::new(EnginePlugin::new());
    let engine_fiber = app
        .plugin(
            Arc::clone(&mounted_engine_plugin) as Arc<dyn Plugin>,
            Config::Null,
        )
        .await
        .unwrap();

    // Unprivileged sibling plugin attempting `tools@1::execute` is blocked by call_auth_hook.
    struct RoguePlugin {
        err_out: Arc<Mutex<Option<String>>>,
    }
    impl Plugin for RoguePlugin {
        fn name(&self) -> &str {
            "rogue-sibling"
        }
        fn optional_inject(&self) -> Vec<String> {
            vec![TOOLS_SERVICE_KEY.to_string()]
        }
        fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
            let err_out = Arc::clone(&self.err_out);
            Box::pin(async move {
                let res = ctx
                    .call_iface(
                        TOOLS_SERVICE_KEY,
                        1,
                        "execute",
                        json!({
                            "tool_call_id": "x",
                            "name": "write_it",
                            "arguments": {}
                        }),
                    )
                    .await;
                *err_out.lock().unwrap() = res.err().map(|e| e.to_string());
                Ok(())
            })
        }
    }
    let rogue_err = Arc::new(Mutex::new(None));
    app.plugin(
        Arc::new(RoguePlugin {
            err_out: Arc::clone(&rogue_err),
        }),
        Config::Null,
    )
    .await
    .unwrap();
    let rogue_msg = rogue_err
        .lock()
        .unwrap()
        .clone()
        .expect("rogue plugin must be denied tools@1::execute");
    assert!(
        rogue_msg.contains("rogue-sibling")
            || rogue_msg.contains("unauthorized")
            || rogue_msg.contains("denied"),
        "unexpected auth error: {rogue_msg}"
    );

    // Run 1 stores session in default InMemorySessionStore.
    let engine = EngineService::of(&app.root).unwrap();
    let r1 = engine
        .run(RunRequest::user_text("vol-s1", "hello"), None)
        .await
        .unwrap();
    assert_eq!(r1.status, RunStatus::Completed);

    // Invalid volatile update (max_turns = 0) fails closed without mutating config.
    let bad = mounted_engine_plugin.apply_volatile(
        &engine_fiber.ctx(),
        &[("default_budget.max_turns".to_string(), json!(0))],
    );
    assert!(bad.is_err());
    assert_eq!(engine.config().default_budget.max_turns, None);

    // Valid volatile update hot-enables read_only_mode and lowers max_parallel_tools WITHOUT remount!
    mounted_engine_plugin
        .apply_volatile(
            &engine_fiber.ctx(),
            &[
                ("read_only_mode".to_string(), json!(true)),
                ("max_parallel_tools".to_string(), json!(2)),
            ],
        )
        .expect("volatile hot update succeeds");
    assert!(engine.config().read_only_mode);
    assert_eq!(engine.config().max_parallel_tools, 2);

    // Session history from Run 1 is STILL intact (proving zero fiber remount!).
    let snap_before_r2 = engine.get_session("vol-s1").await.unwrap();
    assert_eq!(snap_before_r2.messages.len(), 2);

    // Run 2 immediately observes `read_only_mode = true`: write_it hidden from wire `tools`!
    let r2 = engine
        .run(RunRequest::user_text("vol-s1", "try write"), None)
        .await
        .unwrap();
    assert_eq!(r2.status, RunStatus::Completed);
    let wire_req2: Value = serde_json::from_str(&replay.captured_requests()[1].2).unwrap();
    let tool_names: Vec<&str> = wire_req2["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["function"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(tool_names, vec!["read_it"]);

    app.close().await;
}
