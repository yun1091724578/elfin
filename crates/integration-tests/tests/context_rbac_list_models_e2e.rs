//! End-to-end tests for `elfin-context -> provider@1::list_models` L1 RBAC authorization:
//! 1. Business E2E: under the canonical host L1 RBAC (`elfin_host::install_default_rbac`),
//!    `elfin-context` compacting with a custom dedicated summarizer model alias MUST be allowed to
//!    query `provider@1::list_models()` so custom `reasoning` and `max_tokens` caps take effect;
//! 2. Non-functional security boundary E2E: `elfin-context` MUST remain least-privilege (denied
//!    `provider@1::stream`, `tools@1::execute`, `skills@1::load`, `hooks@1::run`).

use corin::core::{
    App, BoxFuture, CallContext, CallerIdentity, Config, Ctx, ErrorPayload, Plugin, TypedStreamSink,
};
use elfin_context::ContextPlugin;
use elfin_contracts::{ContextContractClient, ProviderContract, ProviderContractService};
use elfin_host::{build_default_method_allow_list, install_default_rbac};
use elfin_ir::{
    Api, AssistantMessage, ContentBlock, ContextPrepareRequest, Message, ProviderCallRequest,
    StopReason, Usage, WireModelSummary, HOOKS_SERVICE_KEY, PROVIDER_SERVICE_KEY,
    SESSION_SERVICE_KEY, SKILLS_SERVICE_KEY, TOOLS_SERVICE_KEY,
};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct RecordingProvider {
    list_models_calls: Arc<AtomicUsize>,
    complete_reqs: Arc<Mutex<Vec<ProviderCallRequest>>>,
}

#[corin::service_impl]
impl ProviderContract for RecordingProvider {
    async fn list_models(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<Vec<WireModelSummary>, ErrorPayload> {
        self.list_models_calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![
            WireModelSummary {
                alias: "main-model".to_string(),
                id: "gpt-4o".to_string(),
                name: "GPT-4o".to_string(),
                provider: "oai".to_string(),
                api: Api::OpenAiCompletions,
                base_url: "http://mock.local/v1".to_string(),
                reasoning: false,
                context_window: 128_000,
                max_tokens: 16_384,
                cost: Default::default(),
                is_default: true,
                compat: None,
            },
            WireModelSummary {
                alias: "custom-sum".to_string(),
                // Intentionally absent from `elfin_ir::catalog::lookup_known_model` so capability
                // resolution MUST come from `provider@1::list_models()`.
                id: "acme-private-reasoner-v1".to_string(),
                name: "Acme Private Reasoner".to_string(),
                provider: "oai".to_string(),
                api: Api::OpenAiCompletions,
                base_url: "http://mock.local/v1".to_string(),
                reasoning: true,
                context_window: 64_000,
                max_tokens: 512,
                cost: Default::default(),
                is_default: false,
                compat: None,
            },
        ])
    }

    async fn complete(
        &self,
        _ctx: CallContext,
        req: ProviderCallRequest,
    ) -> std::result::Result<AssistantMessage, ErrorPayload> {
        self.complete_reqs.lock().unwrap().push(req);
        Ok(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "## Goal\nSummarized state cleanly.".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "oai".to_string(),
            model: "acme-private-reasoner-v1".to_string(),
            usage: Usage {
                input: 100,
                output: 20,
                ..Usage::default()
            },
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    }

    async fn stream(
        &self,
        _ctx: CallContext,
        _req: ProviderCallRequest,
        _sink: TypedStreamSink<elfin_ir::AssistantMessageEvent>,
    ) -> std::result::Result<(), ErrorPayload> {
        Err(ErrorPayload::new(
            "stream not expected in context compaction test",
        ))
    }
}

struct StubProviderPlugin(Arc<RecordingProvider>);

impl Plugin for StubProviderPlugin {
    fn name(&self) -> &str {
        "elfin-provider"
    }

    fn provision(&self) -> Vec<String> {
        vec![PROVIDER_SERVICE_KEY.to_string()]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let svc = Arc::clone(&self.0);
        Box::pin(async move {
            ProviderContractService::provide(&ctx, svc)?;
            Ok(())
        })
    }
}

/// Business E2E: under `install_default_rbac`, `elfin-context` compacting with a custom dedicated
/// summarizer alias MUST succeed in calling `provider@1::list_models()` and apply its resolved
/// `reasoning = true` (`disable_reasoning = true`) and `max_tokens = 512` cap.
#[tokio::test]
async fn context_summarizer_resolves_custom_model_caps_through_host_l1_rbac() {
    let list_models_calls = Arc::new(AtomicUsize::new(0));
    let complete_reqs = Arc::new(Mutex::new(Vec::new()));
    let provider = Arc::new(RecordingProvider {
        list_models_calls: Arc::clone(&list_models_calls),
        complete_reqs: Arc::clone(&complete_reqs),
    });

    let app = App::new();
    install_default_rbac(&app);
    app.plugin(Arc::new(StubProviderPlugin(provider)), Config::Null)
        .await
        .expect("mount stub provider@1");
    app.plugin(
        Arc::new(ContextPlugin::new()),
        json!({
            "max_summary_tokens": 2048,
            "keep_recent_messages": 2
        }),
    )
    .await
    .expect("mount context@1");

    let messages = vec![
        Message::user_text("Turn 1: investigate workspace layout and architecture."),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "Turn 1 answer with enough detail to compact.".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "oai".to_string(),
            model: "gpt-4o".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
        Message::user_text("Turn 2: now implement the fix cleanly."),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "Turn 2 answer kept recent.".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "oai".to_string(),
            model: "gpt-4o".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 2,
        }),
    ];

    let req = ContextPrepareRequest {
        session_id: "s-ctx-rbac".to_string(),
        run_id: "r-1".to_string(),
        turn: 2,
        model_alias: Some("main-model".to_string()),
        model_context_window: Some(128_000),
        model_max_output_tokens: Some(16_384),
        model_reasoning: false,
        summarizer_model: Some("custom-sum".to_string()),
        system_prompt: Some("sys".to_string()),
        messages,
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
    };

    let resp = ContextContractClient::new(&app.root)
        .compact(req)
        .await
        .expect("context@1::compact must succeed under host L1 RBAC");
    assert!(
        resp.prepared
            .as_ref()
            .and_then(|p| p.new_checkpoint.as_ref())
            .is_some(),
        "compact must produce a compaction checkpoint"
    );

    assert!(
        list_models_calls.load(Ordering::SeqCst) >= 1,
        "elfin-context must be authorized by L1 RBAC to call provider@1::list_models()"
    );
    {
        let captured = complete_reqs.lock().unwrap();
        assert_eq!(captured.len(), 1, "expected 1 summarizer complete() call");
        assert_eq!(
            captured[0].options.max_tokens,
            Some(512),
            "custom summarizer max_tokens from provider@1::list_models() must cap summary output"
        );
        assert!(
            captured[0].options.disable_reasoning,
            "custom summarizer reasoning=true from provider@1::list_models() must disable standalone summary reasoning"
        );
    }

    app.close().await;
}

/// Non-functional security boundary E2E: granting `provider@1::list_models` to `elfin-context`
/// MUST keep L1 RBAC least-privilege (no `provider@1::stream`, `tools@1`, `skills@1`, `hooks@1`).
#[test]
fn context_plugin_remains_denied_from_provider_stream_and_unlisted_services() {
    let list = build_default_method_allow_list();
    let ctx_caller = CallerIdentity {
        fiber_uid: 7,
        plugin: "elfin-context".to_string(),
        row_label: None,
        is_root: false,
    };

    assert!(list
        .check(&ctx_caller, PROVIDER_SERVICE_KEY, "complete")
        .is_ok());
    assert!(list
        .check(&ctx_caller, PROVIDER_SERVICE_KEY, "list_models")
        .is_ok());
    assert!(list
        .check(&ctx_caller, SESSION_SERVICE_KEY, "put_artifact")
        .is_ok());

    assert!(list
        .check(&ctx_caller, PROVIDER_SERVICE_KEY, "stream")
        .is_err());
    assert!(list
        .check(&ctx_caller, SESSION_SERVICE_KEY, "read_artifact")
        .is_err());
    assert!(list
        .check(&ctx_caller, TOOLS_SERVICE_KEY, "execute")
        .is_err());
    assert!(list.check(&ctx_caller, SKILLS_SERVICE_KEY, "load").is_err());
    assert!(list.check(&ctx_caller, HOOKS_SERVICE_KEY, "run").is_err());
}
