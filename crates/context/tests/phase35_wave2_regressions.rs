use corin::core::sync::Mutex;
use corin::core::{App, BoxFuture, CancelToken, Config, Ctx, ErrorPayload, Plugin};
use corin::CallContext;
use elfin_context::{
    CompactionDecision, CompactionStage, ContextPlugin, ContextPolicy, ContextPolicyConfig,
    ContextPrepareRequest, ContextResult, ContextSummarizer, ContextView, DefaultContextPolicy,
    PreparedContext, ProviderContextSummarizer, SummarizeRequest, REASONING_MIN_SUMMARY_TOKENS,
};
use elfin_contracts::{ContextContractClient, ProviderContract, ProviderContractService};
use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, Api, AssistantMessage, ContentBlock,
    Context, ImageContent, Message, ModelCost, ModelRef, ProviderCallRequest, StopReason,
    ToolResultMessage, Usage, UsageCheckpoint, UserContent, WireModelSummary,
};
use serde_json::json;
use std::sync::Arc;

struct FakeProvider {
    models: Vec<WireModelSummary>,
    captured: Arc<Mutex<Vec<ProviderCallRequest>>>,
}

#[corin::service_impl]
impl ProviderContract for FakeProvider {
    async fn list_models(
        &self,
        _call_ctx: CallContext,
    ) -> std::result::Result<Vec<WireModelSummary>, ErrorPayload> {
        Ok(self.models.clone())
    }

    async fn complete(
        &self,
        _call_ctx: CallContext,
        req: ProviderCallRequest,
    ) -> std::result::Result<AssistantMessage, ErrorPayload> {
        self.captured.lock().push(req);
        Ok(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "## 1. Goals\nCondensed summary.".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "mock".to_string(),
            model: "mock".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    }

    async fn stream(
        &self,
        _call_ctx: CallContext,
        _req: ProviderCallRequest,
        sink: corin::core::TypedStreamSink<elfin_ir::AssistantMessageEvent>,
    ) -> std::result::Result<(), ErrorPayload> {
        sink.close();
        Ok(())
    }
}

struct FakeProviderPlugin(Arc<FakeProvider>);

impl Plugin for FakeProviderPlugin {
    fn name(&self) -> &str {
        "fake-provider-p35"
    }

    fn provision(&self) -> Vec<String> {
        vec![elfin_ir::PROVIDER_SERVICE_KEY.to_string()]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let svc = Arc::clone(&self.0);
        Box::pin(async move {
            ProviderContractService::provide(&ctx, svc)?;
            Ok(())
        })
    }
}

fn wire_summary(alias: &str, id: &str, reasoning: bool, max_tokens: u32) -> WireModelSummary {
    WireModelSummary {
        alias: alias.to_string(),
        id: id.to_string(),
        name: id.to_string(),
        api: Api::OpenAiCompletions,
        provider: "mock".to_string(),
        base_url: "https://mock.example/v1".to_string(),
        reasoning,
        context_window: 128_000,
        max_tokens,
        cost: ModelCost::default(),
        is_default: false,
        compat: None,
    }
}

#[tokio::test]
async fn dedicated_summarizer_resolves_its_own_reasoning_and_max_tokens() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let provider = Arc::new(FakeProvider {
        models: vec![
            wire_summary("custom-non-reasoner", "custom-fast-v1", false, 4_096),
            wire_summary("custom-reasoner", "custom-think-v1", true, 32_768),
        ],
        captured: Arc::clone(&captured),
    });
    let app = App::new();
    app.plugin(Arc::new(FakeProviderPlugin(provider)), Config::Null)
        .await
        .expect("mount provider");

    let summarizer = ProviderContextSummarizer::new(None);
    let cancel = CancelToken::new();
    let msgs = vec![Message::user_text("earlier turn")];

    // (a) Main=reasoning + dedicated non-reasoning summarizer (catalog lookup) -> disable_reasoning == false.
    summarizer
        .summarize_with_usage(SummarizeRequest {
            session_id: "s-a",
            run_id: "r-a",
            model_alias: Some("deepseek-reasoner"),
            model_max_output_tokens: Some(64_000),
            model_reasoning: true,
            summarizer_model: Some("openai/gpt-4o-mini"),
            live_system_prompt: None,
            live_tools: &[],
            compaction_level: 0,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            messages: &msgs,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("summarize (a) catalog");

    // (a2) Main=reasoning + custom registered non-reasoning alias -> disable_reasoning == false.
    summarizer
        .summarize_with_usage(SummarizeRequest {
            session_id: "s-a2",
            run_id: "r-a2",
            model_alias: Some("deepseek-reasoner"),
            model_max_output_tokens: Some(64_000),
            model_reasoning: true,
            summarizer_model: Some("custom-non-reasoner"),
            live_system_prompt: None,
            live_tools: &[],
            compaction_level: 0,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            messages: &msgs,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("summarize (a2) registry");

    // (b) Main=non-reasoning + dedicated reasoning summarizer (catalog lookup) ->
    // disable_reasoning == true AND max_tokens >= 8192.
    summarizer
        .summarize_with_usage(SummarizeRequest {
            session_id: "s-b",
            run_id: "r-b",
            model_alias: Some("openai/gpt-4o"),
            model_max_output_tokens: Some(4_096),
            model_reasoning: false,
            summarizer_model: Some("deepseek-reasoner"),
            live_system_prompt: None,
            live_tools: &[],
            compaction_level: 0,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            messages: &msgs,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("summarize (b) catalog");

    // (b2) Main=non-reasoning + custom registered reasoning alias ->
    // disable_reasoning == true AND max_tokens >= 8192.
    summarizer
        .summarize_with_usage(SummarizeRequest {
            session_id: "s-b2",
            run_id: "r-b2",
            model_alias: Some("openai/gpt-4o"),
            model_max_output_tokens: Some(4_096),
            model_reasoning: false,
            summarizer_model: Some("custom-reasoner"),
            live_system_prompt: None,
            live_tools: &[],
            compaction_level: 0,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            messages: &msgs,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("summarize (b2) registry");

    let reqs = captured.lock();
    assert_eq!(reqs.len(), 4);

    assert!(!reqs[0].options.disable_reasoning);
    assert_eq!(reqs[0].options.max_tokens, Some(2048));
    assert!(matches!(
        reqs[0].model.as_ref(),
        Some(ModelRef::Alias(a)) if a == "openai/gpt-4o-mini"
    ));

    assert!(!reqs[1].options.disable_reasoning);
    assert_eq!(reqs[1].options.max_tokens, Some(2048));

    assert!(reqs[2].options.disable_reasoning);
    assert!(
        reqs[2]
            .options
            .max_tokens
            .is_some_and(|t| t >= REASONING_MIN_SUMMARY_TOKENS),
        "expected >= {REASONING_MIN_SUMMARY_TOKENS}, got {:?}",
        reqs[2].options.max_tokens
    );

    assert!(reqs[3].options.disable_reasoning);
    assert!(
        reqs[3]
            .options
            .max_tokens
            .is_some_and(|t| t >= REASONING_MIN_SUMMARY_TOKENS),
        "expected >= {REASONING_MIN_SUMMARY_TOKENS}, got {:?}",
        reqs[3].options.max_tokens
    );

    app.close().await;
}

#[derive(Debug, Default)]
struct ObservedViewFlags {
    model_reasoning: bool,
    summarizer_model: Option<String>,
    strip_images: bool,
    strip_reasoning: bool,
}

struct SpyPolicy {
    observed: Arc<Mutex<Option<ObservedViewFlags>>>,
}

impl ContextPolicy for SpyPolicy {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<ContextResult<PreparedContext>> {
        *self.observed.lock() = Some(ObservedViewFlags {
            model_reasoning: view.model_reasoning,
            summarizer_model: view.summarizer_model.map(str::to_string),
            strip_images: view.strip_images,
            strip_reasoning: view.strip_reasoning,
        });
        let ctx_out = Context {
            system_prompt: view.system_prompt.map(str::to_string),
            messages: view.messages.to_vec(),
            tools: view.tools.to_vec(),
            tool_choice: view.tool_choice.cloned(),
        };
        Box::pin(async move {
            Ok(PreparedContext {
                context: ctx_out,
                new_checkpoint: None,
                decision: CompactionDecision {
                    stage: CompactionStage::None,
                    cut_at: None,
                    tokens_before: 1,
                    tokens_after: 1,
                    heuristic_tokens_after: 1,
                    compaction_level: 0,
                    summarizer_degraded: false,
                    thresholds: None,
                    boundary_deferred: false,
                },
                summarizer_usage: None,
            })
        })
    }
}

#[tokio::test]
async fn context_view_forwards_reasoning_summarizer_and_strip_flags_through_service_and_default_policy(
) {
    // 1. Custom ContextPolicy through ContextService receives all 4 fields faithfully.
    let observed = Arc::new(Mutex::new(None));
    let app = App::new();
    app.plugin(
        Arc::new(ContextPlugin::new().with_policy(Arc::new(SpyPolicy {
            observed: Arc::clone(&observed),
        }))),
        Config::Null,
    )
    .await
    .expect("mount custom context policy");

    let client = ContextContractClient::new(&app.root);
    client
        .prepare(ContextPrepareRequest {
            session_id: "s-spy".to_string(),
            run_id: "r-spy".to_string(),
            turn: 1,
            model_alias: Some("main-reasoner".to_string()),
            model_context_window: Some(128_000),
            model_max_output_tokens: Some(16_384),
            model_reasoning: true,
            summarizer_model: Some("openai/gpt-4o-mini".to_string()),
            system_prompt: Some("sys".to_string()),
            messages: vec![Message::user_text("hi")],
            compaction_checkpoint: None,
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: true,
            strip_reasoning: true,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .expect("prepare with spy policy");

    let got = observed.lock().take().expect("spy policy must be invoked");
    assert!(got.model_reasoning);
    assert_eq!(got.summarizer_model.as_deref(), Some("openai/gpt-4o-mini"));
    assert!(got.strip_images);
    assert!(got.strip_reasoning);
    app.close().await;

    // 2. Direct ContextPolicy trait call on DefaultContextPolicy forwards all 4 fields:
    //    - strip_images=true & strip_reasoning=true match UsageCheckpoint request_fingerprint & exclude stripped media;
    //    - model_reasoning=true & summarizer_model reach the summarizer.
    type CapturedSummaryArgs = Arc<Mutex<Option<(bool, Option<String>)>>>;
    let captured_sum: CapturedSummaryArgs = Arc::new(Mutex::new(None));
    struct CapturingSummarizer(CapturedSummaryArgs);
    impl ContextSummarizer for CapturingSummarizer {
        fn summarize(&self, req: SummarizeRequest<'_>) -> BoxFuture<ContextResult<String>> {
            *self.0.lock() = Some((
                req.model_reasoning,
                req.summarizer_model.map(str::to_string),
            ));
            Box::pin(async { Ok("summary".to_string()) })
        }
    }

    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 400,
        hard_compact_tokens: 600,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 128,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    })
    .with_summarizer(Arc::new(CapturingSummarizer(Arc::clone(&captured_sum))));

    let app2 = App::new();
    let cancel = CancelToken::new();
    let msgs = vec![
        Message::User {
            content: vec![
                UserContent::text("goal"),
                UserContent::Image(ImageContent {
                    mime_type: "image/png".to_string(),
                    data: "A".repeat(4_000),
                    is_url: false,
                }),
            ],
            timestamp: 1,
            synthetic: false,
        },
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "deep thoughts ".repeat(300),
                    signature: None,
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::Text {
                    text: "ok".to_string(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                },
            ],
            api: Api::OpenAiCompletions,
            provider: "p".to_string(),
            model: "m".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 2,
        }),
        Message::user_text("u2"),
        Message::user_text("u3"),
    ];

    // With strip_images=true & strip_reasoning=true, heuristic tokens are tiny (< 400 -> Stage None).
    let stripped_view = ContextView {
        session_id: "s-dp",
        run_id: "r-dp",
        turn: 1,
        model_alias: Some("m"),
        model_context_window: None,
        model_max_output_tokens: None,
        model_reasoning: true,
        summarizer_model: Some("fast-sum"),
        system_prompt: None,
        messages: &msgs,
        compaction_checkpoint: None,
        tools: &[],
        tool_choice: None,
        compaction_level: 0,
        usage_checkpoint: None,
        strip_images: true,
        strip_reasoning: true,
        live_wire_profile: None,
        checkpoint_overlay: None,
        boundary_compaction: false,
        ctx: &app2.root,
        cancel: &cancel,
    };
    let res_stripped = policy
        .prepare_context(stripped_view)
        .await
        .expect("stripped");
    assert_eq!(res_stripped.decision.stage, CompactionStage::None);

    // With UsageCheckpoint stamped with strip_images=true & strip_reasoning=true above hard_compact_tokens,
    // calibration matches and invokes summarizer with model_reasoning=true & summarizer_model=Some("fast-sum").
    let uc = UsageCheckpoint {
        measured_prompt_tokens: 700,
        heuristic_prompt_tokens: 0,
        authoritative_len: msgs.len(),
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: context_request_fingerprint(Some("m"), None, &[], true, true),
        prefix_fingerprint: messages_prefix_fingerprint(&msgs),
        overlay_fingerprint: None,
    };
    let req_compact = ContextPrepareRequest {
        session_id: "s-dp".to_string(),
        run_id: "r-dp".to_string(),
        turn: 2,
        model_alias: Some("m".to_string()),
        model_context_window: None,
        model_max_output_tokens: None,
        model_reasoning: true,
        summarizer_model: Some("fast-sum".to_string()),
        system_prompt: None,
        messages: msgs,
        compaction_checkpoint: None,
        tools: Vec::new(),
        tool_choice: None,
        compaction_level: 0,
        usage_checkpoint: Some(uc),
        strip_images: true,
        strip_reasoning: true,
        live_wire_profile: None,
        checkpoint_overlay: None,
        boundary_compaction: false,
    };
    let res_hard = policy
        .prepare_context(ContextView::from_request(&req_compact, &app2.root, &cancel))
        .await
        .expect("hard via trait");
    assert_eq!(res_hard.decision.stage, CompactionStage::HardCompact);
    assert_eq!(
        captured_sum.lock().take(),
        Some((true, Some("fast-sum".to_string())))
    );
    app2.close().await;
}

#[tokio::test]
async fn finish_hard_compact_extreme_overflow_uses_progressive_halving_and_reports_overflow_shrink()
{
    let app = App::new();
    let plugin = Arc::new(ContextPlugin::new());
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn Plugin>,
        json!({ "auto_summarize": false, "keep_recent_messages": 2 }),
    )
    .await
    .expect("mount");
    let svc = plugin.service().expect("svc");
    let cancel = CancelToken::new();

    // Two tiny earlier exchanges + one mid-sized tail message (~600B) so Stage 2 HardCompact cuts
    // the prefix, yet `<context_summary>` + tail >= orig_bytes, triggering finish_hard_compact's
    // extreme overflow shrink! At initial 1024B budget, 600B isn't shrunk, so progressive halving
    // must step down to 512B/256B/128B until bytes < orig_bytes AND report OverflowShrink!
    let msgs = vec![
        Message::user_text("u1"),
        Message::user_text("u2"),
        Message::ToolResult(
            ToolResultMessage::new("tc1", "read_file", vec![UserContent::text("ok")], false, 3)
                .with_context_blocks(vec!["G".repeat(600)]),
        ),
    ];
    let resp = svc
        .on_overflow(
            elfin_context::ContextOverflowRequest {
                prepare: ContextPrepareRequest {
                    session_id: "s-ov-hc".to_string(),
                    run_id: "r-ov-hc".to_string(),
                    turn: 1,
                    model_alias: None,
                    model_context_window: None,
                    model_max_output_tokens: None,
                    model_reasoning: false,
                    summarizer_model: None,
                    system_prompt: None,
                    messages: msgs,
                    compaction_checkpoint: None,
                    tools: Vec::new(),
                    tool_choice: None,
                    compaction_level: 0,
                    usage_checkpoint: None,
                    strip_images: false,
                    strip_reasoning: false,
                    live_wire_profile: None,
                    checkpoint_overlay: None,
                    boundary_compaction: false,
                },
                attempt: 1,
            },
            &cancel,
        )
        .await
        .expect("on_overflow")
        .prepared
        .expect("progressive halving must shrink");

    assert_eq!(resp.decision.stage, CompactionStage::OverflowShrink);
    assert!(resp.decision.cut_at.is_none());
    assert!(resp.new_checkpoint.is_none());
    assert!(resp.decision.tokens_after < resp.decision.tokens_before);
    app.close().await;
}
