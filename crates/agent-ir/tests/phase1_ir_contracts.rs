use elfin_ir::{
    catalog, default_max_tokens_for_model, lookup_known_model, lookup_provider_by_host,
    lookup_provider_by_model, lookup_provider_preset, matches_official_host,
    message_content_byte_size, messages_content_byte_size, parse_catalog_json, AgentEvent, Api,
    AssistantMessage, CompactionDecision, CompactionStage, ContentBlock, Context,
    ContextPrepareRequest, ContextPrepareResponse, ImageContent, Message, RetryConfig,
    SessionAppend, SessionRecord, SessionRecoveryState, StopReason, ToolResultMessage, Usage,
    UserContent, WireStreamOptions,
};
use std::time::Duration;

#[test]
fn retry_config_defaults_absorb_transient_upstream_spikes() {
    let cfg = RetryConfig::default();
    assert_eq!(cfg.max_retries, 4);
    assert_eq!(cfg.initial_backoff, Duration::from_millis(1_000));
    assert_eq!(cfg.max_backoff, Duration::from_millis(30_000));
    assert!(cfg.retry_on_empty_response);

    let decoded: RetryConfig = serde_json::from_str("{}").expect("empty retry json");
    assert_eq!(decoded, cfg);
}

#[test]
fn wire_stream_options_disable_reasoning_is_backward_compatible() {
    let legacy: WireStreamOptions =
        serde_json::from_str(r#"{"max_tokens":512}"#).expect("legacy WireStreamOptions");
    assert!(!legacy.disable_reasoning);
    let legacy_json = serde_json::to_string(&legacy).expect("serialize");
    assert!(!legacy_json.contains("disable_reasoning"));

    let opts = WireStreamOptions {
        disable_reasoning: true,
        max_tokens: Some(1024),
        ..WireStreamOptions::default()
    };
    let json = serde_json::to_string(&opts).expect("serialize");
    assert!(json.contains("\"disable_reasoning\":true"), "{json}");
    let roundtrip: WireStreamOptions = serde_json::from_str(&json).expect("deserialize");
    assert!(roundtrip.disable_reasoning);
    assert_eq!(roundtrip.max_tokens, Some(1024));
}

#[test]
fn context_prepare_ir_carries_reasoning_summarizer_and_degraded_flag() {
    let legacy_req = r#"{
        "session_id": "s1",
        "run_id": "r1",
        "turn": 2,
        "messages": []
    }"#;
    let decoded: ContextPrepareRequest =
        serde_json::from_str(legacy_req).expect("legacy ContextPrepareRequest");
    assert!(!decoded.model_reasoning);
    assert_eq!(decoded.summarizer_model, None);
    assert!(!decoded.strip_images);
    assert!(!decoded.strip_reasoning);
    let legacy_rt_json = serde_json::to_string(&decoded).expect("serialize legacy");
    assert!(!legacy_rt_json.contains("strip_images"));
    assert!(!legacy_rt_json.contains("strip_reasoning"));

    let full = ContextPrepareRequest {
        session_id: "s1".into(),
        run_id: "r1".into(),
        turn: 3,
        model_alias: Some("coder".into()),
        model_context_window: Some(262_144),
        model_max_output_tokens: Some(32_768),
        model_reasoning: true,
        summarizer_model: Some("fast-summarizer".into()),
        system_prompt: Some("sys".into()),
        messages: vec![Message::user_text("hello")],
        compaction_checkpoint: None,
        tools: Vec::new(),
        tool_choice: None,
        compaction_level: 1,
        usage_checkpoint: None,
        strip_images: true,
        strip_reasoning: true,
        live_wire_profile: None,
        checkpoint_overlay: None,
        boundary_compaction: true,
    };
    let json = serde_json::to_string(&full).expect("serialize");
    assert!(json.contains("\"strip_images\":true"), "{json}");
    assert!(json.contains("\"strip_reasoning\":true"), "{json}");
    assert!(json.contains("\"boundary_compaction\":true"), "{json}");
    let roundtrip: ContextPrepareRequest = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(roundtrip, full);

    let resp = ContextPrepareResponse {
        context: Context::default(),
        new_checkpoint: None,
        decision: CompactionDecision {
            stage: CompactionStage::HardCompact,
            cut_at: Some(4),
            tokens_before: 10_000,
            tokens_after: 2_000,
            heuristic_tokens_after: 2_000,
            compaction_level: 1,
            summarizer_degraded: true,
            thresholds: None,
            boundary_deferred: false,
        },
        summarizer_usage: None,
    };
    assert!(resp.summarizer_degraded());
}

#[test]
fn session_recovery_state_persists_per_model_and_resets_on_switch() {
    let key_a = SessionRecoveryState::model_key("moonshot", "kimi-k2.5");
    let key_b = SessionRecoveryState::model_key("anthropic", "claude-sonnet-4-5");
    assert_eq!(key_a, "moonshot:kimi-k2.5");

    let mut recovery = SessionRecoveryState::default();
    assert!(recovery.is_empty());
    assert!(!recovery.should_strip_images(&key_a));
    assert!(!recovery.should_strip_reasoning(&key_a));

    recovery.mark_strip_images(key_a.clone());
    recovery.mark_strip_reasoning(key_a.clone());
    assert!(!recovery.is_empty());
    assert!(recovery.should_strip_images(&key_a));
    assert!(recovery.should_strip_reasoning(&key_a));
    assert!(!recovery.should_strip_images(&key_b));
    assert!(!recovery.should_strip_reasoning(&key_b));

    assert!(!recovery.clear_if_model_changed(&key_a));
    assert!(recovery.clear_if_model_changed(&key_b));
    assert!(recovery.is_empty());

    // Regression (P1-4): model-keyed boundary compaction flags MUST reset on model switch even
    // when neither `strip_images_for` nor `strip_reasoning_for` is set.
    let mut boundary_only = SessionRecoveryState::default();
    boundary_only.mark_boundary_compaction_pending(key_a.clone());
    assert!(boundary_only.is_boundary_compaction_pending(&key_a));
    assert!(!boundary_only.is_boundary_compaction_pending(&key_b));
    assert!(!boundary_only.clear_if_model_changed(&key_a));
    assert!(boundary_only.clear_if_model_changed(&key_b));
    assert!(boundary_only.is_empty());

    boundary_only.mark_boundary_compaction_suspended(key_a.clone());
    assert!(boundary_only.is_boundary_compaction_suspended(&key_a));
    assert!(boundary_only.clear_if_model_changed(&key_b));
    assert!(boundary_only.is_empty());

    // Backward compatibility: legacy SessionRecord JSON without `recovery`.
    let legacy_rec: SessionRecord =
        serde_json::from_str(r#"{"version":3,"messages":[]}"#).expect("legacy SessionRecord");
    assert!(legacy_rec.recovery.is_empty());
    let serialized_empty = serde_json::to_string(&legacy_rec).expect("serialize");
    assert!(!serialized_empty.contains("\"recovery\""));

    let mut active_rec = legacy_rec;
    active_rec.recovery.mark_strip_reasoning(key_a.clone());
    let serialized = serde_json::to_string(&active_rec).expect("serialize");
    assert!(serialized.contains("\"strip_reasoning_for\":\"moonshot:kimi-k2.5\""));
    let decoded: SessionRecord = serde_json::from_str(&serialized).expect("deserialize");
    assert_eq!(decoded.recovery, active_rec.recovery);

    // SessionAppend `set_recovery` omitted vs explicit empty clear vs set.
    let legacy_append: SessionAppend =
        serde_json::from_str(r#"{"messages":[]}"#).expect("legacy append");
    assert_eq!(legacy_append.set_recovery, None);
    let clear_append = SessionAppend {
        set_recovery: Some(SessionRecoveryState::default()),
        ..SessionAppend::default()
    };
    let clear_json = serde_json::to_string(&clear_append).expect("serialize clear");
    let clear_rt: SessionAppend = serde_json::from_str(&clear_json).expect("deserialize clear");
    assert_eq!(clear_rt.set_recovery, Some(SessionRecoveryState::default()));
}

#[test]
fn agent_events_context_compacted_degraded_and_turn_withdrawn_roundtrip() {
    // Legacy ContextCompacted without `summarizer_degraded` deserializes as `false`.
    let legacy_compacted = r#"{
        "type": "context_compacted",
        "turn": 2,
        "stage": "hard_compact",
        "cut_at": 6,
        "tokens_before": 50000,
        "tokens_after": 8000,
        "compaction_level": 1
    }"#;
    let decoded: AgentEvent = serde_json::from_str(legacy_compacted).expect("legacy compacted");
    assert_eq!(
        decoded,
        AgentEvent::ContextCompacted {
            turn: 2,
            stage: CompactionStage::HardCompact,
            cut_at: Some(6),
            tokens_before: 50_000,
            tokens_after: 8_000,
            compaction_level: 1,
            summarizer_degraded: false,
        }
    );

    let degraded = AgentEvent::ContextCompacted {
        turn: 3,
        stage: CompactionStage::HardCompact,
        cut_at: Some(8),
        tokens_before: 60_000,
        tokens_after: 9_000,
        compaction_level: 1,
        summarizer_degraded: true,
    };
    let degraded_json = serde_json::to_string(&degraded).expect("serialize degraded");
    assert!(degraded_json.contains("\"summarizer_degraded\":true"));
    let degraded_rt: AgentEvent = serde_json::from_str(&degraded_json).expect("deserialize");
    assert_eq!(degraded_rt, degraded);

    // TurnWithdrawn retraction event (TOP-22).
    let withdrawn = AgentEvent::TurnWithdrawn {
        turn: 4,
        reason: "steered mid-stream".to_string(),
        withdrawn_chars: 184,
    };
    assert!(!withdrawn.is_terminal());
    assert!(withdrawn.terminal_result().is_none());
    let withdrawn_json = serde_json::to_string(&withdrawn).expect("serialize withdrawn");
    assert!(withdrawn_json.contains("\"type\":\"turn_withdrawn\""));
    let withdrawn_rt: AgentEvent = serde_json::from_str(&withdrawn_json).expect("deserialize");
    assert_eq!(withdrawn_rt, withdrawn);
}

#[test]
fn tier0_catalog_ssot_exports_presets_models_and_host_matching() {
    assert!(!catalog().providers.is_empty());
    assert_eq!(default_max_tokens_for_model("kimi-k2.5", true), 32_768);
    assert_eq!(
        default_max_tokens_for_model("claude-sonnet-4-20250514", true),
        64_000
    );
    assert_eq!(default_max_tokens_for_model("unknown-model", true), 16_384);
    assert_eq!(default_max_tokens_for_model("unknown-model", false), 8_192);
    assert!(lookup_known_model("claude-opus-4-5").is_some());
    assert!(lookup_known_model("gpt-5").is_some());
    assert!(lookup_known_model("o3").is_some());
    assert_eq!(
        lookup_provider_by_host("api.moonshot.cn").map(|p| p.name.as_str()),
        Some("moonshot")
    );
    assert_eq!(
        lookup_provider_by_model("kimi-k2.5").map(|p| p.name.as_str()),
        Some("moonshot")
    );
    let anthropic = lookup_provider_preset("anthropic").expect("anthropic");
    assert!(matches_official_host(
        anthropic,
        "https://api.anthropic.com/v1"
    ));
    assert!(parse_catalog_json("{bad").is_err());

    // P1-9: o3-mini supports_image_input=false is honored via openai preset, and dead fields are rejected.
    let openai = lookup_provider_preset("openai").expect("openai");
    assert!(openai
        .per_model_image_input_compat_apis
        .iter()
        .any(|a| a == "openai-responses"));
    assert!(openai
        .per_model_image_input_compat_apis
        .iter()
        .any(|a| a == "openai-completions"));
    let o3_mini = lookup_known_model("o3-mini").expect("o3-mini");
    assert!(!o3_mini.supports_image_input);
    assert!(!o3_mini.supports_temperature);

    let dead_field_json = r#"{
        "providers": [{"name":"p","default_api":"openai-completions","default_api_key_env":"K"}],
        "models": [{"id":"m","reasoning":true,"context_window":1000,"max_tokens":100,"cost":{},"cache_write_1h_per_mtok":6.0}]
    }"#;
    assert!(
        parse_catalog_json(dead_field_json).is_err(),
        "KnownModelSpec must reject dead/unknown fields"
    );
    let dead_param_json = r#"{
        "providers": [{"name":"p","default_api":"openai-completions","default_api_key_env":"K"}],
        "models": [{"id":"m","reasoning":true,"context_window":1000,"max_tokens":100,"cost":{},"thinking_enable_param":"enable_thinking"}]
    }"#;
    assert!(
        parse_catalog_json(dead_param_json).is_err(),
        "KnownModelSpec must reject dead thinking_enable_param field"
    );
}

#[test]
fn message_content_byte_size_counts_all_carriers_including_tool_context_blocks() {
    let user = Message::user_content(
        vec![
            UserContent::text("hello"),
            UserContent::Image(ImageContent {
                data: "YWJjZA==".to_string(),
                mime_type: "image/png".to_string(),
                is_url: false,
            }),
        ],
        1,
    );
    assert_eq!(message_content_byte_size(&user), 5 + 8);

    let asst = Message::Assistant(AssistantMessage {
        content: vec![
            ContentBlock::Text {
                text: "reply".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            },
            ContentBlock::Thinking {
                thinking: "plan".to_string(),
                signature: Some("sig".to_string()),
                item_id: None,
                is_summary: false,
            },
            ContentBlock::RedactedThinking {
                data: "opaque".to_string(),
            },
            ContentBlock::ToolCall {
                id: "call_1".to_string(),
                name: "read_file".to_string(),
                arguments: serde_json::json!({"path": "a.rs"}),
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: false,
            },
            ContentBlock::ToolCall {
                id: "call_2".to_string(),
                name: "sh".to_string(),
                arguments: serde_json::Value::Null,
                raw_arguments: r#"{"cmd":"ls"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            },
        ],
        api: Api::OpenAiResponses,
        provider: "openai".to_string(),
        model: "gpt-5".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 2,
    });
    let expected_asst =
        5 + 4 + 3 + 6 + 9 + r#"{"path":"a.rs"}"#.len() + 2 + r#"{"cmd":"ls"}"#.len();
    assert_eq!(message_content_byte_size(&asst), expected_asst);

    let tr = Message::ToolResult(
        ToolResultMessage::new(
            "call_1",
            "read_file",
            vec![UserContent::text("file-body")],
            false,
            3,
        )
        .with_context_blocks(vec!["trusted-guidance".to_string(), "rule-2".to_string()]),
    );
    let expected_tr =
        "read_file".len() + "file-body".len() + "trusted-guidance".len() + "rule-2".len();
    assert_eq!(message_content_byte_size(&tr), expected_tr);

    assert_eq!(
        messages_content_byte_size(&[user, asst, tr]),
        (5 + 8) + expected_asst + expected_tr
    );
}

#[test]
fn timeout_defaults_transient_ssot_and_apply_patch_body_selection() {
    use elfin_ir::{select_apply_patch_body, ProviderErrorKind, TimeoutConfig, TimeoutPhase};
    use std::time::Duration;

    let def = TimeoutConfig::default();
    assert_eq!(def.first_chunk, Duration::from_secs(120));
    assert_eq!(def.idle, Duration::from_secs(120));
    assert_eq!(def.total, Duration::from_secs(600));

    assert!(ProviderErrorKind::Timeout {
        phase: TimeoutPhase::Idle
    }
    .is_transient_transport_or_upstream(None));
    assert!(ProviderErrorKind::Network.is_transient_transport_or_upstream(None));
    assert!(
        ProviderErrorKind::Upstream { status: Some(503) }.is_transient_transport_or_upstream(None)
    );
    assert!(!ProviderErrorKind::Timeout {
        phase: TimeoutPhase::Total
    }
    .is_transient_transport_or_upstream(None));
    assert!(!ProviderErrorKind::Auth.is_transient_transport_or_upstream(Some(401)));

    let valid_patch = "*** Begin Patch\n*** Add File: a.txt\n+ok\n*** End Patch";
    assert_eq!(
        select_apply_patch_body(Some(valid_patch), Some("placeholder")),
        Ok(valid_patch)
    );
    assert_eq!(
        select_apply_patch_body(Some("placeholder"), Some(valid_patch)),
        Ok(valid_patch)
    );
    assert_eq!(
        select_apply_patch_body(Some(valid_patch), Some(valid_patch)),
        Ok(valid_patch)
    );
    let other_patch = "*** Begin Patch\n*** Add File: b.txt\n+no\n*** End Patch";
    assert!(select_apply_patch_body(Some(valid_patch), Some(other_patch)).is_err());
    assert!(select_apply_patch_body(None, None).is_err());
}

#[test]
fn invalid_arguments_error_is_structured_and_tool_agnostic() {
    use elfin_ir::{ToolErrorKind, ToolResultMessage, UserContent};

    let mut tagged = ToolResultMessage::new(
        "c1",
        "custom_tool",
        vec![UserContent::text("arbitrary error text")],
        true,
        1,
    );
    tagged.error_kind = Some(ToolErrorKind::InvalidArguments);
    assert!(tagged.is_invalid_arguments_error());

    let legacy_any_tool = ToolResultMessage::new(
        "c2",
        "mcp_query",
        vec![UserContent::text(
            "mcp_query requires `query` when filter is unset",
        )],
        true,
        2,
    );
    assert!(legacy_any_tool.is_invalid_arguments_error());

    let stdout_not_schema = ToolResultMessage::new(
        "c3",
        "shell",
        vec![UserContent::text(
            "exit_code: 1\nexit_scope: process\n--- stdout ---\nfoo requires `bar` in test output",
        )],
        true,
        3,
    );
    assert!(!stdout_not_schema.is_invalid_arguments_error());
}
