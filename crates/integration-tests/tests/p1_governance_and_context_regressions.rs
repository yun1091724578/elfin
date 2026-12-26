#[path = "../../engine/tests/common/mod.rs"]
mod common;

use bytes::Bytes;
use corin::core::{
    App, BoxFuture, CallContext, CancelToken, Config, Ctx, Dyn, ErrorPayload, ExternService, Plugin,
};
use elfin_context::{
    ContextPlugin, ContextPluginConfig, ContextPolicy as PolicyContextTrait, ContextPolicyConfig,
    ContextView as PolicyContextView, DefaultContextPolicy,
};
use elfin_engine::{
    build_default_tool_policy, ApprovalMode, AssistantMessage, AtomicRunIdGenerator,
    CompactionCheckpoint, ContentBlock, CorinApprovalProvider, EngineErrorKind, EnginePlugin,
    EnginePluginConfig, EngineService, GovernedToolPolicy, InMemorySessionStore, Message,
    RunRequest, RunStatus, StopReason, SystemClock, ToolCallContext, ToolDecision,
    ToolExecutionOutput, ToolPolicy, ToolResultMessage, ToolSpec, Usage, UserContent,
    APPROVAL_SERVICE_KEY, TOOL_NOT_STARTED_PREFIX, TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeEntry, TapeReplayTransport,
};
use futures_util::stream;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct WrappedSourceError(ErrorPayload);

impl std::fmt::Display for WrappedSourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wrapped: {}", self.0)
    }
}

impl std::error::Error for WrappedSourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

struct MockToolsService {
    fail_with_wrapped_unknown: bool,
}

impl ExternService for MockToolsService {
    fn service(&self) -> &str {
        "tools"
    }
    fn version(&self) -> u32 {
        1
    }
    fn methods(&self) -> Vec<String> {
        vec!["list".into(), "execute".into()]
    }
    fn has_method(&self, method: &str) -> bool {
        matches!(method, "list" | "execute")
    }
    fn call(
        &self,
        _ctx: CallContext,
        method: String,
        _args: Config,
    ) -> BoxFuture<corin::core::Result<Config>> {
        let fail_unknown = self.fail_with_wrapped_unknown;
        Box::pin(async move {
            match method.as_str() {
                "list" => {
                    let specs = vec![ToolSpec::serial(elfin_engine::ToolDefinition {
                        name: "write_demo".into(),
                        description: "write".into(),
                        parameters: json!({"type": "object"}),
                        strict: None,
                    })];
                    Ok(serde_json::to_value(specs).expect("serialize specs"))
                }
                "execute" => {
                    if fail_unknown {
                        let payload = ErrorPayload::new("io drop")
                            .with_code("transport_drop")
                            .with_category("transport")
                            .with_certainty("unknown");
                        Err(Box::new(WrappedSourceError(payload)) as corin::core::Error)
                    } else {
                        Ok(serde_json::to_value(ToolExecutionOutput::ok_text("ok"))
                            .expect("serialize ok"))
                    }
                }
                _ => Err("unknown method".into()),
            }
        })
    }
}

struct MockToolsPlugin {
    fail_with_wrapped_unknown: bool,
}

impl Plugin for MockToolsPlugin {
    fn name(&self) -> &str {
        "mock-tools"
    }
    fn provision(&self) -> Vec<String> {
        vec!["tools@1".into()]
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let fail_unknown = self.fail_with_wrapped_unknown;
        Box::pin(async move {
            let svc = Arc::new(MockToolsService {
                fail_with_wrapped_unknown: fail_unknown,
            });
            ctx.provide("tools@1", Dyn::shared(Arc::clone(&svc)).with_adapter(svc))
                .map_err(|e| -> corin::core::Error { e.to_string().into() })?;
            Ok(())
        })
    }
}

fn tool_result_text(tr: &ToolResultMessage) -> String {
    tr.content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn provider_cfg() -> serde_json::Value {
    json!({
        "providers": {
            "openai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
        },
        "models": { "gpt-4o": { "id": "gpt-4o", "provider": "openai" } },
        "default_model": "gpt-4o"
    })
}

fn sse_entry(frames: Vec<Vec<u8>>) -> TapeEntry {
    TapeEntry {
        url: "http://mock.local/v1/chat/completions".into(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
        chunks: frames,
        send_error: None,
        stream_error: None,
    }
}

fn single_tool_tape(tool_name: &str) -> TapeReplayTransport {
    let chunk1 = format!(
        "data: {}\n\ndata: {}\n\n",
        json!({
            "choices": [{
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "id": "call_1",
                        "function": { "name": tool_name, "arguments": "{}" }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        }),
        json!({ "choices": [], "usage": { "prompt_tokens": 5, "completion_tokens": 5 } })
    );
    let chunk2 = format!(
        "data: {}\n\n",
        json!({
            "choices": [{ "delta": { "content": "done" }, "finish_reason": "stop" }]
        })
    );
    TapeReplayTransport::new(vec![
        sse_entry(vec![chunk1.into_bytes(), b"data: [DONE]\n\n".to_vec()]),
        sse_entry(vec![chunk2.into_bytes(), b"data: [DONE]\n\n".to_vec()]),
    ])
}

#[tokio::test]
async fn p1_dynamic_approval_probing_and_with_dependencies_approval_mode() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(single_tool_tape(
            "write_demo",
        )))),
        provider_cfg(),
    )
    .await
    .expect("provider");
    app.plugin(
        Arc::new(MockToolsPlugin {
            fail_with_wrapped_unknown: false,
        }),
        json!({}),
    )
    .await
    .expect("tools");
    let ctx = &app.root;

    // Auto mode allows when approval@1 is unmounted.
    let auto_policy = build_default_tool_policy(ctx, ApprovalMode::Auto, None);
    let tc = ToolCallContext {
        session_id: "s1".into(),
        run_id: "r1".into(),
        turn: 1,
        tool_call_id: "c1".into(),
        tool_name: "write_demo".into(),
        arguments: json!({}),
        read_only: false,
        parallel_safe: false,
        annotations: elfin_ir::ToolAnnotations::default(),
        consecutive_identical_calls: 0,
        suggested_rules: Vec::new(),
        current_mode: None,
        risk_reason: None,
        switchable_modes: Vec::new(),
        sandbox_escalation: None,
    };
    assert_eq!(
        auto_policy
            .before_tool(tc.clone(), CancelToken::new())
            .await
            .expect("before_tool"),
        ToolDecision::Allow
    );

    // EngineService::with_dependencies respects FailClosedWrites from config.
    let svc = EngineService::with_dependencies(
        ctx,
        EnginePluginConfig {
            approval_mode: ApprovalMode::FailClosedWrites,
            default_model: Some("gpt-4o".into()),
            ..EnginePluginConfig::default()
        },
        Arc::new(InMemorySessionStore::new()),
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
    )
    .expect("with_dependencies");

    let res = svc
        .run(RunRequest::user_text("s1", "run tool"), None)
        .await
        .expect("run completes");
    assert_eq!(res.status, RunStatus::Completed);
    let snap = svc.get_session("s1").await.expect("get_session");
    let has_denied = snap.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => {
            tr.is_error && tool_result_text(tr).contains(APPROVAL_SERVICE_KEY)
        }
        _ => false,
    });
    assert!(has_denied, "expected fail-closed denial without approval@1");

    // Cancel propagation through CorinApprovalProvider & GovernedToolPolicy.
    let provider = CorinApprovalProvider::new(ctx.clone());
    let governed = GovernedToolPolicy::new().with_approval_provider(Arc::new(provider));
    let cancel = CancelToken::new();
    cancel.cancel();
    let cancel_err = governed
        .before_tool(tc, cancel)
        .await
        .expect_err("cancelled before_tool must return Err");
    assert_eq!(cancel_err.kind, EngineErrorKind::Cancelled);
}

struct SlowBeforeToolPolicy;
impl ToolPolicy for SlowBeforeToolPolicy {
    fn before_tool(
        &self,
        _ctx: ToolCallContext,
        _cancel: CancelToken,
    ) -> BoxFuture<elfin_engine::EngineResult<ToolDecision>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok(ToolDecision::Allow)
        })
    }
}

#[tokio::test]
async fn p1_unified_deadline_before_tool_and_wrapped_error_source_and_spill_fallback() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(single_tool_tape(
            "write_demo",
        )))),
        provider_cfg(),
    )
    .await
    .expect("provider");
    app.plugin(
        Arc::new(MockToolsPlugin {
            fail_with_wrapped_unknown: false,
        }),
        json!({}),
    )
    .await
    .expect("tools");
    let ctx = &app.root;

    let policies = elfin_engine::EnginePolicies {
        tool: Arc::new(SlowBeforeToolPolicy),
        ..Default::default()
    };
    let svc = EngineService::with_dependencies_and_policies(
        ctx,
        EnginePluginConfig {
            default_model: Some("gpt-4o".into()),
            default_tool_timeout_ms: Some(80),
            ..EnginePluginConfig::default()
        },
        Arc::new(InMemorySessionStore::new()),
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
        policies,
    )
    .expect("engine");

    let started = Instant::now();
    let mut req = RunRequest::user_text("s-timeout", "go");
    req.budget = Some(elfin_ir::TurnBudget {
        max_wall_time_ms: Some(80),
        ..Default::default()
    });
    let _res = svc.run(req, None).await.expect("run");
    assert!(started.elapsed() < Duration::from_secs(1));
    let snap_t = svc.get_session("s-timeout").await.expect("get_session");
    assert!(snap_t.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => {
            tr.is_error && tool_result_text(tr).contains(TOOL_NOT_STARTED_PREFIX)
        }
        _ => false,
    }));

    // Wrapped ErrorPayload via Error::source() returns TOOL_OUTCOME_UNKNOWN_PREFIX.
    let app2 = App::new();
    app2.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(single_tool_tape(
            "write_demo",
        )))),
        provider_cfg(),
    )
    .await
    .expect("provider2");
    app2.plugin(
        Arc::new(MockToolsPlugin {
            fail_with_wrapped_unknown: true,
        }),
        json!({}),
    )
    .await
    .expect("tools2");
    let svc2 = EngineService::with_dependencies(
        &app2.root,
        EnginePluginConfig {
            default_model: Some("gpt-4o".into()),
            approval_mode: ApprovalMode::AllowAll,
            ..EnginePluginConfig::default()
        },
        Arc::new(InMemorySessionStore::new()),
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
    )
    .expect("engine2");
    let _res2 = svc2
        .run(RunRequest::user_text("s-src", "go"), None)
        .await
        .expect("run2");
    let snap2 = svc2.get_session("s-src").await.expect("get_session");
    assert!(snap2.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => {
            tr.is_error && tool_result_text(tr).contains(TOOL_OUTCOME_UNKNOWN_PREFIX)
        }
        _ => false,
    }));

    // Spill failure fallback when spill_dir is a regular file.
    let blocker = std::env::temp_dir().join(format!("corin_spill_blocker_{}", std::process::id()));
    std::fs::write(&blocker, b"not a dir").expect("write blocker");
    let spill_policy = GovernedToolPolicy::new()
        .with_require_approval_for_writes(false)
        .with_spill(&blocker, 1024);
    let shaped = spill_policy
        .after_tool(
            ToolCallContext {
                session_id: "s".into(),
                run_id: "r".into(),
                turn: 1,
                tool_call_id: "c1".into(),
                tool_name: "read_file".into(),
                arguments: json!({}),
                read_only: true,
                parallel_safe: true,
                annotations: elfin_ir::ToolAnnotations::default(),
                consecutive_identical_calls: 0,
                suggested_rules: Vec::new(),
                current_mode: None,
                risk_reason: None,
                switchable_modes: Vec::new(),
                sandbox_escalation: None,
            },
            ToolExecutionOutput::ok_text("z".repeat(4000)),
            CancelToken::new(),
        )
        .await
        .expect("spill fallback");
    let _ = std::fs::remove_file(&blocker);
    let txt = match &shaped.content[0] {
        UserContent::Text { text } => text.as_str(),
        _ => "",
    };
    assert!(txt.contains("output spill failed"));
}

#[tokio::test]
async fn p1_engine_apply_config_immutable_and_strict_volatile() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![]),
        ))),
        provider_cfg(),
    )
    .await
    .expect("provider");
    let svc = common::mount_engine(&app, EnginePlugin::new(), json!({})).await;

    let mut cfg = svc.config();
    cfg.approval_mode = ApprovalMode::AllowAll;
    assert_eq!(
        svc.apply_config(cfg)
            .expect_err("immutable approval_mode")
            .kind,
        EngineErrorKind::Config
    );

    let plugin = EnginePlugin::new();
    assert!(plugin
        .apply_volatile(&app.root, &[("max_parallel_tools".into(), json!(null))])
        .is_err());
    assert!(plugin
        .apply_volatile(&app.root, &[("unknown_key".into(), json!(1))])
        .is_err());
}

#[tokio::test]
async fn p1_context_policy_rejects_tool_result_checkpoint() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![]),
        ))),
        provider_cfg(),
    )
    .await
    .expect("provider");

    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        keep_recent_messages: 2,
        keep_recent_tool_results: 1,
        ..ContextPolicyConfig::default()
    });
    let msgs = vec![
        Message::user_text("u1"),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: "c1".into(),
                name: "t1".into(),
                arguments: json!({}),
                raw_arguments: "{}".into(),
                parse_error: None,
                incomplete: false,
            }],
            api: elfin_provider::Api::OpenAiCompletions,
            provider: "p".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
        Message::ToolResult(ToolResultMessage::new(
            "c1",
            "t1",
            vec![UserContent::text("r1")],
            false,
            2,
        )),
        Message::user_text("u2"),
    ];

    // Checkpoint pointing directly onto Message::ToolResult at index 2 must be ignored.
    let bad_cp = CompactionCheckpoint {
        covered_until: 2,
        pruned_until: 0,
        summary: "bad".into(),
        created_at_ms: 1,
        folded_min_bytes: None,
        preserved_skills_frozen: None,
    };
    let prepared = policy
        .prepare_context(PolicyContextView {
            session_id: "s",
            run_id: "r",
            turn: 1,
            system_prompt: None,
            messages: &msgs,
            compaction_checkpoint: Some(&bad_cp),
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            model_alias: None,
            model_context_window: Some(128_000),
            model_max_output_tokens: Some(4_096),
            model_reasoning: false,
            summarizer_model: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &CancelToken::new(),
        })
        .await
        .expect("prepare");
    assert_eq!(prepared.context.messages.len(), msgs.len());
}

struct AlwaysContextOverflowTransport(AtomicUsize);

#[async_trait::async_trait]
impl HttpTransport for AlwaysContextOverflowTransport {
    async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        self.0.fetch_add(1, Ordering::Relaxed);
        let body = Bytes::from(
            json!({
                "error": {
                    "code": "context_length_exceeded",
                    "message": "maximum context length exceeded"
                }
            })
            .to_string(),
        );
        Ok(HttpResponse {
            status: 400,
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: Box::pin(stream::once(async move { Ok(body) })),
        })
    }
}

#[tokio::test]
async fn p1_overflow_retries_capped_at_hard_limit_of_8() {
    let transport = Arc::new(AlwaysContextOverflowTransport(AtomicUsize::new(0)));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport.clone())),
        provider_cfg(),
    )
    .await
    .expect("provider");
    let svc = common::mount_engine(
        &app,
        EnginePlugin::new(),
        json!({ "default_model": "gpt-4o" }),
    )
    .await;

    let res = svc
        .run(
            RunRequest::user_text("s-overflow", "x".repeat(32_000)),
            None,
        )
        .await
        .expect("run returns RunResult::Failed");
    assert_eq!(res.status, RunStatus::Failed);
    assert_eq!(
        res.error.as_ref().map(|e| e.kind),
        Some(EngineErrorKind::ProviderError)
    );
    // Initial attempt (1) + at most 8 retries = at most 9 transport calls.
    assert!(
        transport.0.load(Ordering::Relaxed) <= 9,
        "exceeded hard cap: {} calls",
        transport.0.load(Ordering::Relaxed)
    );
}

#[tokio::test]
async fn p1_default_engine_wires_provider_summarizer_when_auto_summarize_true() {
    use elfin_engine::SessionStore;
    assert!(ContextPluginConfig::default().auto_summarize);

    #[derive(Clone)]
    struct SummarizerTrackingTransport(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl elfin_provider::HttpTransport for SummarizerTrackingTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let body_str = String::from_utf8_lossy(&req.body);
            if body_str.contains("Summarize the earlier agent conversation") {
                self.0.fetch_add(1, Ordering::Relaxed);
                let resp = json!({
                    "id": "sum-1",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "LLM summary: preserved goal." },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 5, "completion_tokens": 5 }
                })
                .to_string();
                let bytes = Bytes::from(resp);
                return Ok(HttpResponse {
                    status: 200,
                    headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
                    body: Box::pin(stream::once(async move { Ok(bytes) })),
                });
            }
            let sse = concat!(
                "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"}}]}\n\n",
                "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2}}\n\n",
                "data: [DONE]\n\n"
            );
            let bytes = Bytes::from_static(sse.as_bytes());
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
                body: Box::pin(stream::once(async move { Ok(bytes) })),
            })
        }
    }

    let seed_messages: Vec<elfin_engine::Message> = (0..16)
        .map(|i| elfin_engine::Message::user_text(format!("msg {i}: {}", "a".repeat(600))))
        .collect();
    let store = Arc::new(elfin_engine::InMemorySessionStore::new());
    store
        .append(
            "s-sum",
            0,
            elfin_engine::SessionAppend {
                instance: None,
                messages: seed_messages,
                ..Default::default()
            },
        )
        .await
        .expect("seed");

    let sum_calls = Arc::new(AtomicUsize::new(0));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            SummarizerTrackingTransport(sum_calls.clone()),
        ))),
        json!({
            "providers": {
                "mock": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "api_key": "k"
                }
            },
            "models": {
                "small-win": { "id": "small-win", "provider": "mock", "context_window": 2000, "max_tokens": 200 }
            },
            "default_model": "small-win"
        }),
    )
    .await
    .expect("provider");
    app.plugin(Arc::new(ContextPlugin::new()), json!({}))
        .await
        .expect("context");
    let svc = common::mount_engine(
        &app,
        EnginePlugin::new().with_session_store(store.clone()),
        json!({ "default_model": "small-win", "require_context_service": true }),
    )
    .await;
    let res = svc
        .run(RunRequest::user_text("s-sum", "continue"), None)
        .await
        .expect("run");
    assert_eq!(res.status, RunStatus::Completed);
    assert!(
        sum_calls.load(Ordering::Relaxed) >= 1,
        "expected default ContextPlugin to invoke ProviderContextSummarizer"
    );
    app.close().await;
}

#[tokio::test]
async fn p1_engine_requires_context_service_fails_closed_when_unmounted() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![]),
        ))),
        provider_cfg(),
    )
    .await
    .expect("provider");

    let Err(err) = app
        .plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "require_context_service": true }),
        )
        .await
    else {
        panic!("require_context_service=true must fail closed without context@1");
    };
    assert!(err.to_string().contains("context@1"), "{err}");
    app.close().await;
}

#[tokio::test]
async fn p1_async_spill_offload_writes_and_respects_cancel() {
    let spill_dir = std::env::temp_dir().join(format!("corin_spill_p1_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&spill_dir);
    let policy = GovernedToolPolicy::new().with_spill(spill_dir.clone(), 128);

    let ctx = ToolCallContext {
        session_id: "s1".into(),
        run_id: "r1".into(),
        turn: 1,
        tool_call_id: "tc1".into(),
        tool_name: "shell".into(),
        arguments: json!({}),
        read_only: true,
        parallel_safe: true,
        annotations: elfin_ir::ToolAnnotations::default(),
        consecutive_identical_calls: 0,
        suggested_rules: Vec::new(),
        current_mode: None,
        risk_reason: None,
        switchable_modes: Vec::new(),
        sandbox_escalation: None,
    };
    let big = ToolExecutionOutput::ok_text("x".repeat(4096));

    // 1. Pre-cancelled token skips blocking spill write gracefully
    let cancelled = CancelToken::new();
    cancelled.cancel();
    let out_cancelled = policy
        .after_tool(ctx.clone(), big.clone(), cancelled)
        .await
        .expect("after_tool cancelled");
    let txt_c = format!("{:?}", out_cancelled.content);
    assert!(txt_c.contains("output spill failed"), "{txt_c}");

    // 2. Active token offloads spill write and pruning cleanly
    let out_ok = policy
        .after_tool(ctx, big, CancelToken::new())
        .await
        .expect("after_tool ok");
    let txt_ok = format!("{:?}", out_ok.content);
    assert!(txt_ok.contains("spilled to:"), "{txt_ok}");

    let _ = std::fs::remove_dir_all(&spill_dir);
}

#[tokio::test]
async fn phase2_session_approval_macro_service_fork_delete_and_streaming_tool_deltas() {
    use corin::core::{App, Outcome, TraceRecord, TraceSink};
    use elfin_engine::{AgentEvent, EnginePlugin, SessionApprovalPlugin, SessionApprovalService};
    use elfin_tools::ToolsPlugin;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);
    impl TraceSink for TraceCollector {
        fn record(&self, record: TraceRecord) {
            self.0.lock().unwrap().push(record);
        }
    }

    #[derive(Clone)]
    struct ScriptedSseTransport(Arc<Mutex<VecDeque<String>>>);
    #[async_trait::async_trait]
    impl HttpTransport for ScriptedSseTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let sse = self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted SSE response");
            let bytes = Bytes::from(sse);
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
                body: Box::pin(stream::once(async move { Ok(bytes) })),
            })
        }
    }

    let ws = std::env::temp_dir().join(format!("corin_phase2_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws).expect("create ws");

    // 1. Mount SessionApprovalPlugin (`#[corin::service] approval@1`), ToolsPlugin (`shell` enabled),
    //    ProviderPlugin with scripted shell calls, and EnginePlugin.
    let approval_svc = Arc::new(SessionApprovalService::new());
    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));

    let transport = Arc::new(ScriptedSseTransport(Arc::new(Mutex::new(VecDeque::from([
        // Run 1: shell call (will be denied because session "s-a" has no allow rule yet)
        concat!(
            "data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"tc-1\",\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"command\\\":\\\"echo hello_stream\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string(),
        concat!(
            "data: {\"id\":\"2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"denied\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string(),
        // Run 2: shell call after `allow_session_tool_sync("s-a", "shell")` -> executes & streams delta!
        concat!(
            "data: {\"id\":\"3\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"tc-2\",\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"command\\\":\\\"echo stream_ok\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"3\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string(),
        concat!(
            "data: {\"id\":\"4\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"done\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"4\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string(),
    ])))));

    let provider_plugin = ProviderPlugin::with_transport(transport);
    app.plugin(
        Arc::new(provider_plugin),
        json!({
            "providers": {
                "test-prov": {
                    "api": "openai-completions",
                    "base_url": "https://example.invalid/v1",
                    "api_key": "sk-test"
                }
            },
            "models": {
                "gpt-4o": { "id": "gpt-4o", "provider": "test-prov", "context_window": 128000 }
            },
            "default_model": "gpt-4o"
        }),
    )
    .await
    .expect("provider");
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.to_string_lossy(),
            "enable_shell": true
        }),
    )
    .await
    .expect("tools");
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(Arc::clone(&approval_svc))),
        json!({}),
    )
    .await
    .expect("approval");
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new(),
        json!({ "default_model": "gpt-4o" }),
    )
    .await;

    // 2. First run: denied fail-closed by SessionApprovalService
    let _r1 = engine
        .run(RunRequest::user_text("s-a", "run1"), None)
        .await
        .expect("run1");
    let snap1 = engine.get_session("s-a").await.expect("snap1");
    assert!(snap1.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => tr.is_error && tool_result_text(tr).contains("fail-closed"),
        _ => false,
    }));

    // 3. Grant session-level allow rule for "s-a" -> run_stream executes shell & emits ToolCallOutputDelta!
    approval_svc.allow_session_tool_sync("s-a", "shell");
    let mut stream = engine
        .run_stream(RunRequest::user_text("s-a", "run2"), None)
        .await
        .expect("run2 stream");
    let mut saw_delta = false;
    while let Some(env) = stream.next().await {
        if let AgentEvent::ToolCallOutputDelta { name, delta, .. } = env.event {
            if name == "shell" && delta.contains("stream_ok") {
                saw_delta = true;
            }
        }
    }
    assert!(
        saw_delta,
        "expected ToolCallOutputDelta with `stream_ok` over tools@1::call_stream"
    );

    // 4. TraceSink recorded `approval@1.decide` from #[corin::service(trace_native_calls = true)]
    {
        let rec = traces.lock().unwrap();
        assert!(
            rec.iter()
                .any(|t| t.name.as_ref() == "approval@1.decide" && matches!(t.outcome, Outcome::Ok)),
            "{rec:?}"
        );
    }

    // 5. EngineService list_sessions / fork_session / delete_session + unsafe prefix cut & RPC parity
    let bad_fork = engine
        .fork_session("s-a", "s-fork-bad", Some(2))
        .await
        .expect_err("mid-tool-call prefix cut must fail closed");
    assert_eq!(bad_fork.kind, EngineErrorKind::BadRequest);

    let forked = engine
        .fork_session("s-a", "s-fork", Some(3))
        .await
        .expect("fork_session at safe tool_result boundary");
    assert_eq!(forked.message_count, 3);
    let listed = engine.list_sessions().await.expect("list_sessions");
    assert!(listed.contains(&"s-a".to_string()));
    assert!(listed.contains(&"s-fork".to_string()));

    // Corin ExternService RPC parity (`engine@1::list_sessions`, `fork_session`, `delete_session`)
    let rpc_list = app
        .root
        .call_iface_with(
            elfin_engine::ENGINE_SERVICE_KEY,
            1,
            "list_sessions",
            json!({}),
            corin::core::CallOptions::new(),
        )
        .await
        .expect("rpc list_sessions");
    assert!(rpc_list["session_ids"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v == "s-fork")));

    let rpc_fork = app
        .root
        .call_iface_with(
            elfin_engine::ENGINE_SERVICE_KEY,
            1,
            "fork_session",
            json!({ "source_session_id": "s-fork", "target_session_id": "s-rpc-fork" }),
            corin::core::CallOptions::new(),
        )
        .await
        .expect("rpc fork_session");
    assert_eq!(rpc_fork["message_count"], 3);

    let rpc_del = app
        .root
        .call_iface_with(
            elfin_engine::ENGINE_SERVICE_KEY,
            1,
            "delete_session",
            json!({ "session_id": "s-rpc-fork" }),
            corin::core::CallOptions::new(),
        )
        .await
        .expect("rpc delete_session");
    assert_eq!(rpc_del["deleted"], true);

    assert!(engine
        .delete_session("s-fork")
        .await
        .expect("delete_session"));
    assert!(!engine
        .delete_session("s-fork")
        .await
        .expect("delete missing"));

    // Deleting `s-a` also clears its session-scoped approval rules.
    assert!(approval_svc.is_allowed_for_session("s-a", "shell"));
    assert!(engine.delete_session("s-a").await.expect("delete s-a"));
    assert!(!approval_svc.is_allowed_for_session("s-a", "shell"));

    app.close().await;
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn fork_session_validates_preconditions_before_lru_eviction() {
    use elfin_engine::{EnginePlugin, RunRequest};
    use elfin_provider::ProviderPlugin;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Clone)]
    struct OkSseTransport(Arc<Mutex<VecDeque<String>>>);
    #[async_trait::async_trait]
    impl HttpTransport for OkSseTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let sse = self.0.lock().unwrap().pop_front().expect("sse");
            let bytes = Bytes::from(sse);
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
                body: Box::pin(stream::once(async move { Ok(bytes) })),
            })
        }
    }

    let ok_sse = || {
        concat!(
            "data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string()
    };

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(OkSseTransport(
            Arc::new(Mutex::new(VecDeque::from([ok_sse(), ok_sse()]))),
        )))),
        json!({
            "providers": {
                "p": { "api": "openai-completions", "base_url": "https://example.invalid/v1", "api_key": "k" }
            },
            "models": {
                "m": { "id": "m", "provider": "p", "context_window": 128000 }
            },
            "default_model": "m"
        }),
    )
    .await
    .expect("provider");
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new(),
        json!({
            "default_model": "m",
            "max_sessions": 2,
            "session_eviction": "lru_idle"
        }),
    )
    .await;
    engine
        .run(RunRequest::user_text("s1", "hello 1"), None)
        .await
        .expect("s1");
    engine
        .run(RunRequest::user_text("s2", "hello 2"), None)
        .await
        .expect("s2");

    // Failing forks must NOT evict `s1` or `s2`.
    assert!(engine.fork_session("missing", "s3", None).await.is_err());
    assert_eq!(
        engine
            .fork_session("s1", "s2", None)
            .await
            .unwrap_err()
            .kind,
        EngineErrorKind::SessionBusy
    );
    let listed_before = engine.list_sessions().await.expect("list before");
    assert_eq!(listed_before.len(), 2);
    assert!(listed_before.contains(&"s1".to_string()));
    assert!(listed_before.contains(&"s2".to_string()));

    // Valid fork of `s2` -> `s3` evicts idle `s1` while protecting `s2`.
    let forked = engine
        .fork_session("s2", "s3", None)
        .await
        .expect("valid fork");
    assert_eq!(forked.message_count, 2);
    let listed_after = engine.list_sessions().await.expect("list after");
    assert!(!listed_after.contains(&"s1".to_string()));
    assert!(listed_after.contains(&"s2".to_string()));
    assert!(listed_after.contains(&"s3".to_string()));

    app.close().await;
}

#[tokio::test]
async fn wire_prefix_is_byte_identical_across_multiturn_and_reused_session() {
    #[derive(Clone)]
    struct RecordingTransport {
        responses: Arc<std::sync::Mutex<std::collections::VecDeque<String>>>,
        captured: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    }

    #[async_trait::async_trait]
    impl HttpTransport for RecordingTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let parsed: serde_json::Value =
                serde_json::from_slice(&req.body).expect("request body must be valid JSON");
            self.captured.lock().unwrap().push(parsed);
            let sse = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted SSE available");
            let bytes = Bytes::from(sse);
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
                body: Box::pin(stream::once(async move { Ok(bytes) })),
            })
        }
    }

    let tool_call_sse = |id: &str| -> String {
        let tc = json!([{
            "index": 0,
            "id": id,
            "type": "function",
            "function": { "name": "write_demo", "arguments": "{}" }
        }]);
        format!(
            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({
                "id": "chat-1",
                "choices": [{ "index": 0, "delta": { "role": "assistant", "tool_calls": tc }, "finish_reason": serde_json::Value::Null }]
            }),
            json!({
                "id": "chat-1",
                "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
            })
        )
    };
    let text_sse = |text: &str| -> String {
        format!(
            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({
                "id": "chat-2",
                "choices": [{ "index": 0, "delta": { "role": "assistant", "content": text }, "finish_reason": serde_json::Value::Null }]
            }),
            json!({
                "id": "chat-2",
                "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
                "usage": { "prompt_tokens": 12, "completion_tokens": 3 }
            })
        )
    };

    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let transport = Arc::new(RecordingTransport {
        responses: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(
            vec![
                tool_call_sse("tc_1"),
                tool_call_sse("tc_2"),
                text_sse("done run 1"),
                tool_call_sse("tc_3"),
                text_sse("done run 2"),
            ],
        ))),
        captured: Arc::clone(&captured),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        json!({
            "providers": {
                "rec": {
                    "api": "openai-completions",
                    "base_url": "https://rec.invalid/v1",
                    "api_key": "sk-rec"
                }
            },
            "models": {
                "rec-model": { "id": "rec-model", "provider": "rec", "context_window": 128000 }
            },
            "default_model": "rec-model"
        }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(MockToolsPlugin {
            fail_with_wrapped_unknown: false,
        }),
        Config::Null,
    )
    .await
    .unwrap();
    let engine = common::mount_engine(
        &app,
        EnginePlugin::new(),
        json!({
            "default_model": "rec-model",
            "approval_mode": "allow_all",
            "default_system_prompt": "STATIC_SYSTEM_PROMPT"
        }),
    )
    .await;
    let r1 = engine
        .run(RunRequest::user_text("prefix-sess", "first prompt"), None)
        .await
        .unwrap();
    assert_eq!(r1.status, RunStatus::Completed);

    let r2 = engine
        .run(
            RunRequest::user_text("prefix-sess", "follow-up prompt"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(r2.status, RunStatus::Completed);

    let reqs = captured.lock().unwrap().clone();
    assert_eq!(reqs.len(), 5, "expected 3 turns in run1 + 2 turns in run2");

    let tools0 = serde_json::to_vec(&reqs[0]["tools"]).unwrap();
    for (idx, req) in reqs.iter().enumerate() {
        assert_eq!(
            serde_json::to_vec(&req["tools"]).unwrap(),
            tools0,
            "tools schema bytes drifted at request {idx}"
        );
    }
    for idx in 1..reqs.len() {
        let prev_msgs = reqs[idx - 1]["messages"].as_array().unwrap();
        let cur_msgs = reqs[idx]["messages"].as_array().unwrap();
        assert!(
            cur_msgs.len() > prev_msgs.len(),
            "expected append-only message growth at request {idx}"
        );
        assert_eq!(
            serde_json::to_vec(&cur_msgs[..prev_msgs.len()]).unwrap(),
            serde_json::to_vec(prev_msgs).unwrap(),
            "wire prefix mutated between request {} and request {idx}",
            idx - 1
        );
    }

    app.close().await;
}

#[tokio::test]
async fn overflow_explains_only_a_protected_input_veto() {
    for (retries, size, explain) in [(2, 32_000, true), (0, 32_000, false), (2, 2, false)] {
        let transport = Arc::new(AlwaysContextOverflowTransport(AtomicUsize::new(0)));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(transport.clone())),
            provider_cfg(),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(ContextPlugin::new()),
            json!({ "max_overflow_retries": retries }),
        )
        .await
        .unwrap();
        let svc = common::mount_engine(
            &app,
            EnginePlugin::new(),
            json!({ "default_model": "gpt-4o" }),
        )
        .await;
        let res = svc
            .run(RunRequest::user_text("protected", "x".repeat(size)), None)
            .await
            .unwrap();
        let error = res.error.unwrap();
        assert_eq!(
            error.provider_kind,
            Some(elfin_engine::ProviderErrorKind::ContextLengthExceeded)
        );
        assert_eq!(error.message.contains("left intact"), explain, "{error}");
        assert_eq!(transport.0.load(Ordering::Relaxed), 1);
        app.close().await;
    }
}
