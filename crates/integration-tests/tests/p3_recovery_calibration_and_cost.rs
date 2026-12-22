use async_trait::async_trait;
use bytes::Bytes;
use corin::core::{App, CancelToken, Plugin};
use elfin_context::{
    ContextPolicy, ContextPolicyConfig, ContextView, DefaultContextPolicy,
    ProviderContextSummarizer,
};
use elfin_engine::{
    validate_config, AllowAllToolPolicy, AtomicRunIdGenerator, BudgetExceededReason,
    ContextBackendMode, EngineErrorKind, EnginePlugin, EnginePluginConfig, EnginePolicies,
    EngineService, InMemorySessionStore, Message, RunRequest, RunStatus, SessionAppend,
    SessionApprovalPlugin, SessionApprovalService, SessionStore, SystemClock, TurnBudget,
    UsageCheckpoint, UserContent,
};
use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, AssistantMessage, ContentBlock,
    ImageContent, StopReason, ToolResultMessage, Usage,
};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin,
};
use futures_util::stream;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

struct ScriptedTransport {
    requests: Mutex<Vec<Value>>,
    responses: Mutex<VecDeque<HttpResponse>>,
}

impl ScriptedTransport {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }

    fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl HttpTransport for ScriptedTransport {
    async fn send(&self, request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        self.requests.lock().unwrap().push(body);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| ProviderError::new(ProviderErrorKind::Network, "no mock response"))
    }
}

fn json_err_resp(status: u16, body: &str) -> HttpResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    HttpResponse {
        status,
        headers,
        body: Box::pin(stream::iter(vec![Ok(Bytes::from(
            body.as_bytes().to_vec(),
        ))])),
    }
}

fn sse_resp(frames: &[String]) -> HttpResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let chunks: Vec<elfin_provider::Result<Bytes>> = frames
        .iter()
        .map(|s| Ok(Bytes::from(s.as_bytes().to_vec())))
        .collect();
    HttpResponse {
        status: 200,
        headers,
        body: Box::pin(stream::iter(chunks)),
    }
}

fn sse_text_usage(text: &str, prompt_tokens: u64, completion_tokens: u64) -> HttpResponse {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "c1",
            "choices": [{ "index": 0, "delta": { "role": "assistant", "content": text } }]
        })
    );
    let f2 = format!(
        "data: {}\n\n",
        json!({
            "id": "c1",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens }
        })
    );
    sse_resp(&[f1, f2, "data: [DONE]\n\n".to_string()])
}

fn sse_responses_text_usage(text: &str, input_tokens: u64, output_tokens: u64) -> HttpResponse {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": { "type": "message", "id": "msg_ok", "role": "assistant" }
        })
    );
    let f2 = format!(
        "data: {}\n\n",
        json!({
            "type": "response.output_text.delta",
            "output_index": 0,
            "delta": text
        })
    );
    let f3 = format!(
        "data: {}\n\n",
        json!({
            "type": "response.completed",
            "response": {
                "id": "resp_1",
                "status": "completed",
                "usage": { "input_tokens": input_tokens, "output_tokens": output_tokens }
            }
        })
    );
    sse_resp(&[f1, f2, f3])
}

fn make_tool_asst(id: &str) -> Message {
    Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: id.into(),
            name: "read_file".into(),
            arguments: json!({"path": "a.rs"}),
            raw_arguments: r#"{"path":"a.rs"}"#.into(),
            parse_error: None,
            incomplete: false,
        }],
        api: elfin_ir::Api::OpenAiCompletions,
        provider: "mock".into(),
        model: "m".into(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 1,
    })
}

fn make_tr(id: &str, text: String) -> Message {
    Message::ToolResult(ToolResultMessage::new(
        id,
        "read_file",
        vec![UserContent::text(text)],
        false,
        2,
    ))
}

#[tokio::test]
async fn engine_recovers_from_poisoned_image_once_and_persists_notice() {
    let transport = Arc::new(ScriptedTransport::new(vec![
        json_err_resp(
            400,
            r#"{"error":{"code":"invalid_image","message":"Unable to process attached image"}}"#,
        ),
        sse_text_usage("recovered without image", 50, 5),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&transport) as Arc<dyn HttpTransport>
        )),
        json!({
            "providers": { "mock": { "api": "openai-completions", "base_url": "http://mock.local/v1", "api_key": "k" } },
            "models": { "m": { "id": "m", "provider": "mock" } },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(Arc::new(
            SessionApprovalService::new(),
        ))),
        json!({}),
    )
    .await
    .unwrap();
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({ "default_model": "m", "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();

    let engine = engine_plugin.service().unwrap();
    let req = RunRequest {
        session_id: "img-poison".into(),
        input: vec![
            UserContent::text("inspect"),
            UserContent::Image(ImageContent {
                data: "AAAA".into(),
                mime_type: "image/png".into(),
                is_url: false,
            }),
        ],
        ..RunRequest::user_text("img-poison", "")
    };
    let res = engine.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(
        res.final_message.as_ref().unwrap().text(),
        "recovered without image"
    );

    let reqs = transport.requests();
    assert_eq!(reqs.len(), 2);
    let second_wire = serde_json::to_string(&reqs[1]["messages"]).unwrap();
    assert!(!second_wire.contains("image_url"));
    assert!(second_wire.contains("image removed: rejected by provider API"));
    assert!(second_wire.contains("image_strip"));

    app.close().await;
}

#[tokio::test]
async fn engine_recovers_from_cross_model_reasoning_signature_rejection() {
    let transport = Arc::new(ScriptedTransport::new(vec![
        json_err_resp(
            400,
            r#"{"error":{"code":"invalid_request_error","message":"Invalid encrypted_content in reasoning item"}}"#,
        ),
        sse_responses_text_usage("continued after strip_reasoning", 40, 5),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&transport) as Arc<dyn HttpTransport>
        )),
        json!({
            "providers": { "mock": { "api": "openai-responses", "base_url": "http://mock.local/v1", "api_key": "k" } },
            "models": { "m": { "id": "m", "provider": "mock" } },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();
    let svc = EngineService::with_dependencies(
        &app.root,
        EnginePluginConfig {
            default_model: Some("m".into()),
            ..EnginePluginConfig::default()
        },
        Arc::clone(&store) as _,
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
    )
    .unwrap();

    // Seed session with prior assistant Thinking + Text.
    let seed_msg = Message::Assistant(AssistantMessage {
        content: vec![
            ContentBlock::Thinking {
                thinking: "secret".into(),
                signature: Some("stale_enc_blob".into()),
                item_id: None,
                is_summary: false,
            },
            ContentBlock::Text {
                text: "prior reply".into(),
                phase: None,
                item_id: None,
                is_refusal: false,
            },
        ],
        api: elfin_ir::Api::OpenAiResponses,
        provider: "mock".into(),
        model: "other-model".into(),
        usage: Usage::default(),
        stop_reason: StopReason::Stop,
        error_message: None,
        response_id: None,
        timestamp: 1,
    });
    store
        .append(
            "reason-poison",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("old"), seed_msg],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .await
        .unwrap();

    let res = svc
        .run(RunRequest::user_text("reason-poison", "follow up"), None)
        .await
        .unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(
        res.final_message.as_ref().unwrap().text(),
        "continued after strip_reasoning"
    );

    let reqs = transport.requests();
    assert_eq!(reqs.len(), 2);
    let second_wire = serde_json::to_string(&reqs[1]["input"]).unwrap();
    assert!(!second_wire.contains("stale_enc_blob"));
    assert!(second_wire.contains("prior reply"));

    app.close().await;
}

#[tokio::test]
async fn usage_checkpoint_calibrates_soft_prune_and_ignores_implausible_mocks() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 500,
        hard_compact_tokens: 2_000,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 128,
        ..ContextPolicyConfig::default()
    });
    let app = App::new();
    let cancel = CancelToken::new();

    // Prefix is ~250 heuristic tokens (< 500), plus 1 small appended message (~10 tokens).
    let prefix = vec![
        Message::user_text("start"),
        make_tool_asst("tc_1"),
        make_tr("tc_1", "A".repeat(800)),
    ];
    let mut full = prefix.clone();
    full.push(make_tool_asst("tc_2"));
    full.push(make_tr("tc_2", "ok".into()));

    // 1. Valid checkpoint reporting 520 measured prompt tokens for prefix -> 520 + delta > 500 -> prunes!
    let mismatched_uc = UsageCheckpoint {
        measured_prompt_tokens: 520,
        heuristic_prompt_tokens: 0,
        authoritative_len: prefix.len(),
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: Default::default(), // mismatched on purpose first
        prefix_fingerprint: Default::default(),
        overlay_fingerprint: None,
    };
    let mismatched = policy
        .prepare_context(ContextView {
            session_id: "s",
            run_id: "r",
            turn: 2,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &full,
            compaction_checkpoint: None,
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: Some(&mismatched_uc),
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .unwrap();
    assert!(
        mismatched.new_checkpoint.is_none(),
        "mismatched fingerprint must fall back to heuristic (<500)"
    );

    let matched_uc = UsageCheckpoint {
        request_fingerprint: context_request_fingerprint(None, Some("sys"), &[], false, false),
        prefix_fingerprint: messages_prefix_fingerprint(&prefix),
        ..mismatched_uc
    };
    let calibrated = policy
        .prepare_context(ContextView {
            session_id: "s",
            run_id: "r",
            turn: 2,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &full,
            compaction_checkpoint: None,
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: Some(&matched_uc),
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .unwrap();
    assert!(
        calibrated.new_checkpoint.is_some(),
        "matched fingerprint must trigger calibrated soft-prune"
    );

    // 2. Implausible dummy mock (measured = 20 on ~4000-token history) is ignored by sanity bounds.
    let huge_msgs = vec![
        Message::user_text("start"),
        make_tool_asst("tc_1"),
        make_tr("tc_1", "X".repeat(16_000)),
        make_tool_asst("tc_2"),
        make_tr("tc_2", "ok".into()),
    ];
    let dummy_uc = UsageCheckpoint {
        measured_prompt_tokens: 20,
        heuristic_prompt_tokens: 0,
        authoritative_len: huge_msgs.len(),
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: context_request_fingerprint(None, None, &[], false, false),
        prefix_fingerprint: messages_prefix_fingerprint(&huge_msgs),
        overlay_fingerprint: None,
    };
    let huge_res = policy
        .prepare_context(ContextView {
            session_id: "s2",
            run_id: "r2",
            turn: 2,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: None,
            messages: &huge_msgs,
            compaction_checkpoint: None,
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: Some(&dummy_uc),
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .unwrap();
    assert!(huge_res.new_checkpoint.is_some());

    app.close().await;
}

#[tokio::test]
async fn max_cost_usd_enforces_admission_and_validates_bounds() {
    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let b = TurnBudget {
            max_cost_usd: Some(bad),
            ..TurnBudget::default()
        };
        assert!(b.validate().is_err(), "expected invalid max_cost_usd={bad}");
    }

    // Config schema & volatile update validation.
    let schema: Value =
        serde_json::from_str(&EnginePlugin::new().config_schema().unwrap()).unwrap();
    assert!(schema["properties"]["default_budget"]["properties"]
        .get("max_cost_usd")
        .is_some());

    // End-to-end cost exhaustion + soft notice.
    let tc_frame = format!(
        "data: {}\n\n",
        json!({
            "id": "tc1",
            "choices": [{
                "index": 0,
                "delta": {
                    "role": "assistant",
                    "tool_calls": [{ "index": 0, "id": "c1", "type": "function", "function": { "name": "noop", "arguments": "{}" } }]
                }
            }]
        })
    );
    let tc_done = format!(
        "data: {}\n\n",
        json!({
            "id": "tc1",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }],
            "usage": { "prompt_tokens": 100000, "completion_tokens": 10000 }
        })
    );
    // Pricing: input = $1.0/1M -> 100k = $0.10; output = $1.0/1M -> 10k = $0.01 => $0.11 per turn.
    // With max_cost_usd = 0.10, turn 1 spends $0.11 >= $0.10, so before executing tools or next turn it halts!
    let transport = Arc::new(ScriptedTransport::new(vec![
        sse_resp(&[tc_frame, tc_done, "data: [DONE]\n\n".to_string()]),
        sse_text_usage("unpriced completed", 100_000, 10_000),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&transport) as Arc<dyn HttpTransport>
        )),
        json!({
            "providers": { "mock": { "api": "openai-completions", "base_url": "http://mock.local/v1", "api_key": "k" } },
            "models": {
                "priced": {
                    "id": "priced",
                    "provider": "mock",
                    "cost": { "input": 1.0, "output": 1.0, "cache_read": 0.0, "cache_write": 0.0 }
                },
                "unpriced": {
                    "id": "unpriced",
                    "provider": "mock"
                }
            },
            "default_model": "priced"
        }),
    )
    .await
    .unwrap();

    let svc = EngineService::with_dependencies_and_policies(
        &app.root,
        EnginePluginConfig {
            default_model: Some("priced".into()),
            ..EnginePluginConfig::default()
        },
        Arc::new(InMemorySessionStore::new()),
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
        EnginePolicies {
            tool: Arc::new(AllowAllToolPolicy),
            ..EnginePolicies::default()
        },
    )
    .unwrap();

    // Verify TurnBudget validation via EngineService::run rejects invalid max_cost_usd.
    let mut bad_req = RunRequest::user_text("s-bad-cost", "hi");
    bad_req.budget = Some(TurnBudget {
        max_cost_usd: Some(0.0),
        ..TurnBudget::default()
    });
    assert_eq!(
        svc.run(bad_req, None).await.unwrap_err().kind,
        EngineErrorKind::BadRequest
    );

    let mut req = RunRequest::user_text("s-cost", "run");
    req.budget = Some(TurnBudget {
        max_turns: Some(10),
        max_tool_calls: Some(10),
        max_wall_time_ms: None,
        max_cost_usd: Some(0.10),
    });
    let res = svc.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::BudgetExceeded);
    assert_eq!(res.budget_reason, Some(BudgetExceededReason::MaxCostUsd));

    // A cost limit requires pricing. Refuse before sending a request.
    let mut unpriced_req = RunRequest::user_text("s-unpriced", "run");
    unpriced_req.model = Some("unpriced".into());
    unpriced_req.budget = Some(TurnBudget {
        max_turns: Some(10),
        max_tool_calls: Some(10),
        max_wall_time_ms: None,
        max_cost_usd: Some(0.01),
    });
    let unpriced_res = svc.run(unpriced_req, None).await.unwrap();
    assert_eq!(unpriced_res.status, RunStatus::Failed);
    assert_eq!(
        unpriced_res.error.unwrap().kind,
        EngineErrorKind::BadRequest
    );
    assert_eq!(transport.requests().len(), 1);

    // No USD limit preserves unpriced providers without inventing a charge.
    let mut uncapped = RunRequest::user_text("s-unpriced-uncapped", "run");
    uncapped.model = Some("unpriced".into());
    let answer = svc.run(uncapped, None).await.unwrap();
    assert_eq!(answer.status, RunStatus::Completed);
    assert!(answer.usage.cost.is_none());
    assert_eq!(transport.requests().len(), 2);

    app.close().await;
}

#[tokio::test]
async fn context_stage2_preserves_pruned_watermark_without_rebound_and_summarizer_default_caps_tokens(
) {
    use elfin_ir::{ToolResultMessage, UserContent};

    let summarizer = ProviderContextSummarizer::default();
    assert_eq!(summarizer.max_summary_tokens, Some(2048));

    // Construct a history where Stage 1 folds ToolResults (some of which fall inside `keep_recent_messages`),
    // then Stage 2 runs at `compaction_level == 0` because total tokens still exceed `hard_compact_tokens`.
    // The compacted tail MUST keep those folded ToolResults folded (no raw rebound) and turn N+1 MUST
    // project a byte-identical prefix!
    let mut messages = vec![Message::user_text("initial goal")];
    let big_payload = "x".repeat(4_000);
    for i in 0..5 {
        let call_id = format!("tc_{i}");
        messages.push(Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: call_id.clone(),
                name: "read_file".into(),
                arguments: json!({ "path": format!("f{i}.rs") }),
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: false,
            }],
            api: elfin_ir::Api::OpenAiCompletions,
            provider: "mock".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: (i as u64) * 2 + 1,
        }));
        messages.push(Message::ToolResult(ToolResultMessage::new(
            call_id,
            "read_file",
            vec![UserContent::text(big_payload.clone())],
            false,
            (i as u64) * 2 + 2,
        )));
    }

    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 400,
        hard_compact_tokens: 1275,
        keep_recent_tool_results: 1,
        keep_recent_messages: 6,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });

    let app = App::new();
    let cancel = corin::core::CancelToken::new();
    let prep1 = policy
        .prepare_context(ContextView {
            session_id: "s-h2",
            run_id: "r1",
            turn: 1,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &messages,
            compaction_checkpoint: None,
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .unwrap();

    let cp1 = prep1
        .new_checkpoint
        .clone()
        .expect("Stage 2 must emit CompactionCheckpoint");
    assert!(
        cp1.pruned_until > cp1.covered_until,
        "pruned_until ({}) must stay ahead of covered_until ({}) when tail contains folded ToolResults",
        cp1.pruned_until,
        cp1.covered_until
    );
    let raw_tail_tr_count = prep1.context.messages[1..]
        .iter()
        .filter(|m| match m {
            Message::ToolResult(tr) => tr.content.iter().any(|c| match c {
                UserContent::Text { text } => text.len() >= big_payload.len(),
                _ => false,
            }),
            _ => false,
        })
        .count();
    assert_eq!(
        raw_tail_tr_count, 1,
        "only the single most recent ToolResult may remain raw; older ToolResults in Stage-2 tail must stay folded"
    );

    // Turn 2 with `cp1` and one new user message must keep the exact byte-identical prefix from Turn 1!
    let mut messages2 = messages.clone();
    messages2.push(Message::user_text("next step"));
    let prep2 = policy
        .prepare_context(ContextView {
            session_id: "s-h2",
            run_id: "r1",
            turn: 2,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &messages2,
            compaction_checkpoint: Some(&cp1),
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .unwrap();
    let prefix_len = prep1.context.messages.len();
    assert_eq!(
        serde_json::to_vec(&prep1.context.messages).unwrap(),
        serde_json::to_vec(&prep2.context.messages[..prefix_len]).unwrap(),
        "turn 2 prefix must be byte-identical to turn 1 after Stage-2 compaction"
    );
    app.close().await;
}

#[tokio::test]
async fn engine_recovers_from_anthropic_missing_thinking_block_when_reasoning_effort_enabled() {
    use elfin_ir::{ReasoningEffort, WireStreamOptions};

    let transport = Arc::new(ScriptedTransport::new(vec![
        json_err_resp(
            400,
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Expected `thinking` or `redacted_thinking`, but found `text`. When `thinking` is enabled, a final `assistant` message must start with a thinking block."}}"#,
        ),
        sse_responses_text_usage("recovered without reasoning_effort", 30, 5),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&transport) as Arc<dyn HttpTransport>
        )),
        json!({
            "providers": { "mock": { "api": "openai-responses", "base_url": "http://mock.local/v1", "api_key": "k" } },
            "models": { "m": { "id": "m", "provider": "mock" } },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();
    let svc = EngineService::with_dependencies(
        &app.root,
        EnginePluginConfig {
            default_model: Some("m".into()),
            ..EnginePluginConfig::default()
        },
        Arc::clone(&store) as _,
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
    )
    .unwrap();

    // Seed session with a plain-text assistant turn (no Thinking block), then enable reasoning_effort.
    let plain_asst = Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::Text {
            text: "prior plain reply".into(),
            phase: None,
            item_id: None,
            is_refusal: false,
        }],
        api: elfin_ir::Api::OpenAiCompletions,
        provider: "other".into(),
        model: "deepseek-chat".into(),
        usage: Usage::default(),
        stop_reason: StopReason::Stop,
        error_message: None,
        response_id: None,
        timestamp: 1,
    });
    store
        .append(
            "anthropic-mid-thinking",
            0,
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: vec![Message::user_text("old"), plain_asst],
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
        )
        .await
        .unwrap();

    let mut req = RunRequest::user_text("anthropic-mid-thinking", "continue");
    req.provider_options = WireStreamOptions {
        reasoning_effort: Some(ReasoningEffort::High),
        ..WireStreamOptions::default()
    };
    let res = svc.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(
        res.final_message.as_ref().unwrap().text(),
        "recovered without reasoning_effort"
    );

    let reqs = transport.requests();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].get("reasoning").is_some());
    assert!(
        reqs[1].get("reasoning").is_none(),
        "retry after thinking rejection must clear reasoning_effort: {}",
        reqs[1]
    );
    app.close().await;
}

#[tokio::test]
async fn approval_cancel_emits_not_started_and_post_policy_error_emits_outcome_unknown() {
    use corin::core::{BoxFuture, CancelToken, Dyn, ExternService, StreamSink};
    use elfin_engine::policy::{ToolCallContext, ToolDecision, ToolPolicy};
    use elfin_ir::ToolExecutionOutput;

    struct CancelBeforeAndFailAfterPolicy {
        cancel_before: bool,
    }
    impl ToolPolicy for CancelBeforeAndFailAfterPolicy {
        fn before_tool(
            &self,
            _ctx: ToolCallContext,
            _cancel: CancelToken,
        ) -> BoxFuture<elfin_engine::EngineResult<ToolDecision>> {
            let cancel_before = self.cancel_before;
            Box::pin(async move {
                if cancel_before {
                    Err(elfin_engine::EngineError::cancelled(
                        "user cancelled approval",
                    ))
                } else {
                    Ok(ToolDecision::Allow)
                }
            })
        }

        fn after_tool(
            &self,
            _ctx: ToolCallContext,
            _output: ToolExecutionOutput,
            _cancel: CancelToken,
        ) -> BoxFuture<elfin_engine::EngineResult<ToolExecutionOutput>> {
            Box::pin(async { Err(elfin_engine::EngineError::protocol("spill disk full")) })
        }
    }

    struct EchoTool;
    impl ExternService for EchoTool {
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
            _ctx: corin::core::CallContext,
            method: String,
            _args: Value,
        ) -> BoxFuture<corin::core::Result<Value>> {
            Box::pin(async move {
                match method.as_str() {
                    "list" => Ok(json!([{
                        "definition": {
                            "name": "do_write",
                            "description": "write",
                            "parameters": { "type": "object" }
                        },
                        "read_only": false,
                        "parallel_safe": false
                    }])),
                    "execute" => Ok(serde_json::to_value(ToolExecutionOutput::ok_text(
                        "side-effect-done",
                    ))
                    .unwrap()),
                    _ => Err("unknown method".into()),
                }
            })
        }

        fn call_stream(
            &self,
            _ctx: corin::core::CallContext,
            _method: String,
            _args: Value,
            _sink: StreamSink,
        ) -> BoxFuture<corin::core::Result<()>> {
            Box::pin(async { Err("unused".into()) })
        }
    }

    // 1. Approval cancellation emits [TOOL_NOT_STARTED], never [TOOL_DENIED].
    let sse_tool = concat!(
        "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"c1\",\"name\":\"do_write\",\"arguments\":\"{}\"}}\n\n",
        "data: {\"type\":\"response.function_call_arguments.done\",\"output_index\":0,\"item_id\":\"fc_1\",\"arguments\":\"{}\"}\n\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n\n"
    );
    for (cancel_before, expected_prefix) in [
        (true, "[TOOL_NOT_STARTED]"),
        (false, "[TOOL_OUTCOME_UNKNOWN]"),
    ] {
        let transport = Arc::new(ScriptedTransport::new(vec![
            HttpResponse {
                status: 200,
                headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
                body: Box::pin(futures_util::stream::once(async move {
                    Ok(Bytes::from(sse_tool))
                })),
            },
            sse_responses_text_usage("done", 20, 4),
        ]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(
                Arc::clone(&transport) as Arc<dyn HttpTransport>
            )),
            json!({
                "providers": { "mock": { "api": "openai-responses", "base_url": "http://mock.local/v1", "api_key": "k" } },
                "models": { "m": { "id": "m", "provider": "mock" } },
                "default_model": "m"
            }),
        )
        .await
        .unwrap();
        let tool_svc = Arc::new(EchoTool);
        app.root
            .provide(
                "tools@1",
                Dyn::shared(Arc::clone(&tool_svc)).with_adapter(tool_svc),
            )
            .unwrap();
        let store = Arc::new(InMemorySessionStore::new());
        let svc = EngineService::with_dependencies_and_policies(
            &app.root,
            EnginePluginConfig {
                default_model: Some("m".into()),
                ..EnginePluginConfig::default()
            },
            Arc::clone(&store) as _,
            Arc::new(SystemClock),
            Arc::new(AtomicRunIdGenerator::new()),
            EnginePolicies {
                tool: Arc::new(CancelBeforeAndFailAfterPolicy { cancel_before }),
                ..EnginePolicies::default()
            },
        )
        .unwrap();

        let res = svc
            .run(RunRequest::user_text("s-tool-state", "go"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed, "error={:?}", res.error);
        let sess = store.load("s-tool-state").await.unwrap().unwrap();
        let tr_text = sess
            .messages
            .iter()
            .find_map(|m| match m {
                Message::ToolResult(tr) => Some(format!("{:?}", tr.content)),
                _ => None,
            })
            .expect("must have ToolResult");
        assert!(
            tr_text.contains(expected_prefix),
            "cancel_before={cancel_before}: expected {expected_prefix}, got {tr_text}"
        );
        app.close().await;
    }
}

#[test]
fn validate_config_rejects_passthrough_when_context_service_required() {
    let cfg = EnginePluginConfig {
        context_backend: ContextBackendMode::Passthrough,
        require_context_service: true,
        ..EnginePluginConfig::default()
    };
    assert!(validate_config(&cfg).is_err());
}

#[tokio::test]
async fn truncated_tool_recovery_respects_cancel_and_wall_time_instead_of_max_cost() {
    fn truncated_tool_response() -> HttpResponse {
        let sse = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: Box::pin(stream::iter(vec![Ok(Bytes::from_static(sse.as_bytes()))])),
        }
    }

    // 1. Explicit cancel after truncated tool response -> RunStatus::Cancelled (not BudgetExceeded).
    struct CancellingTransport(CancelToken);
    #[async_trait]
    impl HttpTransport for CancellingTransport {
        async fn send(
            &self,
            _req: HttpRequest,
        ) -> std::result::Result<HttpResponse, ProviderError> {
            self.0.cancel();
            Ok(truncated_tool_response())
        }
    }

    let cancel = CancelToken::new();
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(CancellingTransport(
            cancel.clone(),
        )))),
        json!({
            "providers": { "p": { "api": "openai-completions", "base_url": "http://127.0.0.1:9/v1", "api_key": "k" } },
            "models": { "m": { "id": "m", "provider": "p" } },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();
    let store = Arc::new(InMemorySessionStore::new());
    let svc = EngineService::with_dependencies_and_policies(
        &app.root,
        EnginePluginConfig {
            default_model: Some("m".into()),
            ..EnginePluginConfig::default()
        },
        Arc::clone(&store) as _,
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
        EnginePolicies {
            tool: Arc::new(AllowAllToolPolicy),
            ..EnginePolicies::default()
        },
    )
    .unwrap();

    let res = svc
        .run(RunRequest::user_text("s-trunc-cancel", "go"), Some(cancel))
        .await
        .unwrap();
    assert_eq!(
        res.status,
        RunStatus::Cancelled,
        "truncated recovery under cancel must settle as Cancelled, not {:?} ({:?})",
        res.status,
        res.budget_reason
    );
    assert_eq!(res.budget_reason, None);
    let sess = store.load("s-trunc-cancel").await.unwrap().unwrap();
    assert!(
        sess.messages.iter().any(|m| {
            matches!(m, Message::User { synthetic: true, content, .. } if format!("{content:?}").contains("turn_aborted"))
        }),
        "expected turn_aborted marker in session journal"
    );
    app.close().await;

    // 2. Wall-time expiry during truncated tool response -> BudgetExceeded(WallTime) (not MaxCostUsd).
    struct SlowTransport;
    #[async_trait]
    impl HttpTransport for SlowTransport {
        async fn send(
            &self,
            _req: HttpRequest,
        ) -> std::result::Result<HttpResponse, ProviderError> {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            Ok(truncated_tool_response())
        }
    }

    let app_wt = App::new();
    app_wt
        .plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(SlowTransport))),
            json!({
                "providers": { "p": { "api": "openai-completions", "base_url": "http://127.0.0.1:9/v1", "api_key": "k" } },
                "models": { "m": { "id": "m", "provider": "p" } },
                "default_model": "m"
            }),
        )
        .await
        .unwrap();
    let store_wt = Arc::new(InMemorySessionStore::new());
    let svc_wt = EngineService::with_dependencies_and_policies(
        &app_wt.root,
        EnginePluginConfig {
            default_model: Some("m".into()),
            ..EnginePluginConfig::default()
        },
        Arc::clone(&store_wt) as _,
        Arc::new(SystemClock),
        Arc::new(AtomicRunIdGenerator::new()),
        EnginePolicies {
            tool: Arc::new(AllowAllToolPolicy),
            ..EnginePolicies::default()
        },
    )
    .unwrap();

    let mut req_wt = RunRequest::user_text("s-trunc-wall", "go");
    req_wt.budget = Some(TurnBudget {
        max_wall_time_ms: Some(1),
        ..TurnBudget::default()
    });
    let res_wt = svc_wt.run(req_wt, None).await.unwrap();
    assert_eq!(res_wt.status, RunStatus::BudgetExceeded);
    assert_eq!(res_wt.budget_reason, Some(BudgetExceededReason::WallTime));
    app_wt.close().await;
}

#[tokio::test]
async fn summarizer_usage_is_billed_to_run_result_and_enforces_max_cost_usd() {
    fn sse_with_usage(text: &str, prompt_tokens: u64, completion_tokens: u64) -> HttpResponse {
        let sse = format!(
            concat!(
                "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"content\":\"{text}\"}},\"finish_reason\":null}}]}}\n\n",
                "data: {{\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":{pt},\"completion_tokens\":{ct},\"total_tokens\":{tt}}}}}\n\n",
                "data: [DONE]\n\n"
            ),
            text = text,
            pt = prompt_tokens,
            ct = completion_tokens,
            tt = prompt_tokens + completion_tokens,
        );
        HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: Box::pin(stream::iter(vec![Ok(Bytes::from(sse))])),
        }
    }

    let mount_app = |responses: Vec<HttpResponse>| async move {
        let transport = Arc::new(ScriptedTransport::new(responses));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::clone(&transport) as _)),
            json!({
                "providers": {
                    "p": {
                        "api": "openai-completions",
                        "base_url": "http://127.0.0.1:9/v1",
                        "api_key": "k"
                    }
                },
                "models": {
                    "m": {
                        "id": "m",
                        "provider": "p",
                        "cost": {
                            "input": 1000.0,
                            "output": 1000.0
                        }
                    }
                },
                "default_model": "m"
            }),
        )
        .await
        .unwrap();
        app.plugin(
            Arc::new(elfin_context::ContextPlugin::new()),
            json!({
                "soft_prune_tokens": 20,
                "hard_compact_tokens": 40,
                "keep_recent_messages": 1
            }),
        )
        .await
        .unwrap();
        (app, transport)
    };

    let seed_messages = vec![
        Message::user_text("msg 1: ".to_string() + &"a".repeat(200)),
        Message::user_text("msg 2: ".to_string() + &"b".repeat(200)),
        Message::user_text("msg 3: ".to_string() + &"c".repeat(200)),
    ];

    // 1. Summarizer (1000+500 tokens => $1.50) + main turn (100+50 tokens => $0.15) => $1.65 total.
    {
        let (app, transport) = mount_app(vec![
            sse_with_usage("summary text", 1000, 500),
            sse_with_usage("final answer", 100, 50),
        ])
        .await;
        let store = Arc::new(InMemorySessionStore::new());
        store
            .append(
                "s-sum-bill",
                0,
                SessionAppend {
                    instance: None,
                    messages: seed_messages.clone(),
                    set_system_prompt: None,
                    set_compaction: None,
                    set_usage_checkpoint: None,
                    set_recovery: None,
                },
            )
            .await
            .unwrap();
        let svc = EngineService::with_dependencies_and_policies(
            &app.root,
            EnginePluginConfig {
                default_model: Some("m".into()),
                context_backend: ContextBackendMode::CorinService,
                require_context_service: true,
                ..EnginePluginConfig::default()
            },
            Arc::clone(&store) as _,
            Arc::new(SystemClock),
            Arc::new(AtomicRunIdGenerator::new()),
            EnginePolicies {
                context: Arc::new(elfin_engine::CorinContextPolicy),
                tool: Arc::new(AllowAllToolPolicy),
                ..EnginePolicies::default()
            },
        )
        .unwrap();

        let res = svc
            .run(RunRequest::user_text("s-sum-bill", "latest"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Completed);
        assert_eq!(transport.requests().len(), 2);
        assert_eq!(res.usage.input, 1100);
        assert_eq!(res.usage.output, 550);
        assert!(
            (res.usage.cost.unwrap().total - 1.65).abs() < 1e-6,
            "expected summarizer+turn cost 1.65, got {:?}",
            res.usage.cost
        );
        app.close().await;
    }

    // 2. When max_cost_usd ($1.00) is exceeded by the summarizer ($1.50), stop before main turn.
    {
        let (app, transport) = mount_app(vec![
            sse_with_usage("summary text", 1000, 500),
            sse_with_usage("should not be called", 100, 50),
        ])
        .await;
        let store = Arc::new(InMemorySessionStore::new());
        store
            .append(
                "s-sum-cap",
                0,
                SessionAppend {
                    instance: None,
                    messages: seed_messages,
                    set_system_prompt: None,
                    set_compaction: None,
                    set_usage_checkpoint: None,
                    set_recovery: None,
                },
            )
            .await
            .unwrap();
        let svc = EngineService::with_dependencies_and_policies(
            &app.root,
            EnginePluginConfig {
                default_model: Some("m".into()),
                context_backend: ContextBackendMode::CorinService,
                require_context_service: true,
                ..EnginePluginConfig::default()
            },
            Arc::clone(&store) as _,
            Arc::new(SystemClock),
            Arc::new(AtomicRunIdGenerator::new()),
            EnginePolicies {
                context: Arc::new(elfin_engine::CorinContextPolicy),
                tool: Arc::new(AllowAllToolPolicy),
                ..EnginePolicies::default()
            },
        )
        .unwrap();

        let mut req = RunRequest::user_text("s-sum-cap", "latest");
        req.budget = Some(TurnBudget {
            max_cost_usd: Some(1.0),
            ..TurnBudget::default()
        });
        let res = svc.run(req, None).await.unwrap();
        assert_eq!(res.status, RunStatus::BudgetExceeded);
        assert_eq!(res.budget_reason, Some(BudgetExceededReason::MaxCostUsd));
        assert_eq!(
            transport.requests().len(),
            1,
            "main turn must not run after summarizer exhausts max_cost_usd"
        );
        assert_eq!(res.usage.input, 1000);
        assert_eq!(res.usage.output, 500);
        app.close().await;
    }
}
