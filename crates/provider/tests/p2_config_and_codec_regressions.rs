use corin::core::App;
use elfin_ir::{ModelCost, ModelRef, Usage};
use elfin_provider::config::validate_config_static;
use elfin_provider::partial_json::parse_partial_json;
use elfin_provider::sse::SseEvent;
use elfin_provider::{
    parse_retry_after, transform_messages, Api, ApiAdapter, AssistantMessage, ContentBlock,
    DecoderSink, Message, Model, OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ProviderPlugin,
    ProviderPluginConfig, StopReason,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

#[test]
fn p2_usage_compute_cost_rejects_negative_rates() {
    let mut usage = Usage {
        input: 100,
        output: 50,
        ..Usage::default()
    };
    usage.compute_cost(&ModelCost {
        input: -1.0,
        output: 2.0,
        cache_read: 0.0,
        cache_write: 0.0,
    });
    assert!(usage.cost.is_none());
}

#[test]
fn p2_parse_retry_after_past_http_date_returns_none() {
    let now = UNIX_EPOCH + Duration::from_secs(1_795_420_800);
    assert_eq!(
        parse_retry_after("Mon, 23 Nov 2026 07:59:00 GMT", now),
        None
    );
}

#[test]
fn p2_config_rejects_header_crlf_injection_even_with_env_placeholder() {
    let mut cfg = ProviderPluginConfig::default();
    cfg.providers.insert(
        "oai".into(),
        elfin_provider::config::ProviderEntryConfig {
            api: Api::OpenAiCompletions,
            base_url: "https://api.openai.com/v1".into(),
            api_key: Some("sk-${KEY}\r\nX-Evil: 1".into()),
            api_key_env: None,
            headers: BTreeMap::from([(
                "X-Custom".into(),
                "Bearer ${TOKEN}\nX-Injected: yes".into(),
            )]),
            compat: None,
        },
    );
    let issues = validate_config_static(&cfg).expect_err("must reject CRLF");
    assert!(issues.len() >= 2, "{issues:?}");
}

#[tokio::test]
async fn p2_apply_config_refreshes_provider_base_url_query_on_surviving_models() {
    let app = App::new();
    let plugin = Arc::new(ProviderPlugin::new());
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn corin::core::Plugin>,
        json!({
            "providers": {
                "azure": {
                    "api": "openai-completions",
                    "base_url": "https://example.openai.azure.com/openai/deployments/gpt4?api-version=2024-02-01"
                }
            },
            "models": {
                "m1": { "id": "gpt-4o", "provider": "azure" }
            }
        }),
    )
    .await
    .expect("mount provider");

    let svc = plugin.service().expect("resolve provider");
    let updated: ProviderPluginConfig = serde_json::from_value(json!({
        "providers": {
            "azure": {
                "api": "openai-completions",
                "base_url": "https://example.openai.azure.com/openai/deployments/gpt4?api-version=2025-01-01"
            }
        }
    }))
    .expect("parse updated");
    svc.apply_config(&updated).expect("apply updated");

    let model = svc
        .resolve_model(&ModelRef::Alias("m1".into()))
        .expect("resolve m1");
    assert!(
        model.base_url.ends_with("api-version=2025-01-01"),
        "expected updated query string, got {}",
        model.base_url
    );
}

#[test]
fn p2_partial_json_strips_incomplete_unicode_escape_instead_of_dropping_field() {
    let parsed = parse_partial_json(r#"{"a":"hi\u00"#).expect("must preserve field");
    assert_eq!(parsed, json!({ "a": "hi" }));
    assert_eq!(
        parse_partial_json(r#"{"msg":"你好"#),
        Some(json!({ "msg": "你好" }))
    );
    assert_eq!(
        parse_partial_json(r#"{"msg":"你好\u12"#),
        Some(json!({ "msg": "你好" }))
    );
}

#[test]
fn p2_openai_completions_ignores_empty_usage_and_reads_deepseek_cache_hit() {
    let model = Model::openai_completions("deepseek-chat", "https://api.deepseek.com/v1");
    let adapter = OpenAiCompletionsAdapter;
    let mut dec = adapter.new_decoder(&model);
    let mut sink = DecoderSink::with_max_content_blocks(8);

    for payload in [
        json!({
            "choices": [{ "delta": { "content": "ok" }, "finish_reason": "stop" }],
            "usage": { "prompt_cache_hit_tokens": 42 }
        }),
        json!({ "choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 10} }),
        json!({ "choices": [], "usage": {"completion_tokens": 4} }),
        json!({ "choices": [], "usage": {"completion_tokens": 4} }),
        json!({ "choices": [], "usage": {} }),
    ] {
        dec.on_event(
            &SseEvent {
                id: None,
                event: None,
                data: payload.to_string(),
            },
            &mut sink,
        )
        .expect("decode");
    }
    dec.on_eof(&mut sink).expect("eof");
    let (msg, _) = dec.finish();
    assert_eq!(msg.usage.cache_read, 42);
    assert_eq!(msg.usage.input, 58);
    assert_eq!(msg.usage.output, 4);
    assert_eq!(msg.usage.total_tokens, 104);
}

#[test]
fn p2_openai_responses_reused_empty_refusal_slot_clears_is_refusal() {
    let model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
    let adapter = OpenAiResponsesAdapter;
    let mut dec = adapter.new_decoder(&model);
    let mut sink = DecoderSink::with_max_content_blocks(8);

    for payload in [
        json!({"type": "response.content_part.added", "output_index": 0, "content_index": 0, "part": {"type": "refusal", "refusal": ""}}),
        json!({"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "normal answer"}),
        json!({"type": "response.completed", "response": {"usage": {"input_tokens": 1, "output_tokens": 2}}}),
    ] {
        dec.on_event(
            &SseEvent {
                id: None,
                event: None,
                data: payload.to_string(),
            },
            &mut sink,
        )
        .expect("decode");
    }
    let (msg, _) = dec.finish();
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Text { text, is_refusal: false, .. } if text == "normal answer"
    ));
}

#[test]
fn p2_transform_messages_multibyte_tool_call_id_truncates_on_byte_boundary() {
    let target = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    let dup_id = "工具".repeat(20); // 60 UTF-8 bytes
    let msgs = vec![Message::Assistant(AssistantMessage {
        content: vec![
            ContentBlock::ToolCall {
                id: dup_id.clone(),
                name: "t1".into(),
                arguments: json!({}),
                raw_arguments: "{}".into(),
                parse_error: None,
                incomplete: false,
            },
            ContentBlock::ToolCall {
                id: dup_id,
                name: "t2".into(),
                arguments: json!({}),
                raw_arguments: "{}".into(),
                parse_error: None,
                incomplete: false,
            },
        ],
        api: Api::OpenAiCompletions,
        provider: target.provider.clone(),
        model: target.id.clone(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 1,
    })];
    let out = transform_messages(&msgs, &target);
    let Message::Assistant(asst) = &out[0] else {
        panic!("expected assistant");
    };
    let first_id = match &asst.content[0] {
        ContentBlock::ToolCall { id, .. } => id,
        _ => panic!("expected first tool call"),
    };
    if let ContentBlock::ToolCall { id, .. } = &asst.content[1] {
        assert!(id.len() <= 40, "id exceeded 40 bytes: {}", id.len());
        assert!(id.ends_with("_2"), "expected _2 suffix: {id}");
        assert!(id.is_char_boundary(id.len()));
        assert_ne!(id, first_id);
    } else {
        panic!("expected tool call");
    }
}
