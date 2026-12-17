use elfin_provider::config::expand_env_vars_with;
use elfin_provider::partial_json::{parse_final_tool_args, parse_partial_json};
use elfin_provider::sse::{SseEvent, SseItem, SseParser};
use elfin_provider::{
    canonicalize_json, normalize_tool_call_id, transform_messages, AnthropicAdapter, Api,
    ApiAdapter, AssistantMessage, CacheRetention, ContentBlock, Context, MaxTokensField, Message,
    Model, OpenAiCompat, OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ReasoningEffort,
    SecretString, StopReason, StreamOptions, ThinkingFormat, ToolChoice, ToolDefinition,
    ToolResultMessage, Usage, UserContent,
};
use serde_json::{json, Value};

#[test]
fn sse_parser_handles_split_utf8_and_heartbeats() {
    let mut parser = SseParser::new();
    let payload =
        ": OPENROUTER PROCESSING\r\nevent: message\r\ndata: {\"text\":\"你好🚀世界\"}\r\n\r\n";
    let bytes = payload.as_bytes();

    // Feed 1 byte at a time to stress-test multi-byte UTF-8 and CRLF splitting.
    let mut items = Vec::new();
    for b in bytes {
        items.extend(parser.push(&[*b]));
    }
    items.extend(parser.finish());

    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0],
        SseItem::Comment("OPENROUTER PROCESSING".to_string())
    );
    match &items[1] {
        SseItem::Event(ev) => {
            assert_eq!(ev.event.as_deref(), Some("message"));
            assert_eq!(ev.data, "{\"text\":\"你好🚀世界\"}");
        }
        other => panic!("expected Event, got {other:?}"),
    }
}

#[test]
fn partial_json_and_final_tool_args_fidelity() {
    assert_eq!(
        parse_partial_json(r#"{"path":"src/main"#),
        Some(json!({"path": "src/main"}))
    );
    assert_eq!(
        parse_partial_json(r#"{"a":1,"b":"#),
        Some(json!({"a": 1, "b": null}))
    );
    assert_eq!(
        parse_partial_json(r#"{"items":[1,2,"#),
        Some(json!({"items": [1, 2]}))
    );

    // 0-arg tool call with empty string -> `{}` without error
    let (v, err) = parse_final_tool_args("");
    assert_eq!(v, json!({}));
    assert!(err.is_none());

    // Truncated/malformed JSON -> Value::Null + Some(parse_error)
    let (v, err) = parse_final_tool_args(r#"{"path":"unclosed"#);
    assert_eq!(v, Value::Null);
    assert!(err.is_some());
}

#[test]
fn secret_string_redacts_in_all_formats() {
    let secret = SecretString::new("sk-super-secret-12345");
    assert_eq!(secret.expose(), "sk-super-secret-12345");
    assert!(!format!("{secret:?}").contains("sk-super-secret"));
    assert!(!format!("{secret}").contains("sk-super-secret"));
    let serialized = serde_json::to_string(&secret).unwrap();
    assert!(!serialized.contains("sk-super-secret"));
    assert_eq!(serialized, "\"[REDACTED]\"");
}

#[test]
fn expand_env_vars_works_and_rejects_missing() {
    let out = expand_env_vars_with("Bearer ${MY_KEY}", |k| {
        if k == "MY_KEY" {
            Some("tok_123".to_string())
        } else {
            None
        }
    })
    .unwrap();
    assert_eq!(out, "Bearer tok_123");

    let missing = expand_env_vars_with("${MISSING_KEY}", |_| None);
    assert!(missing.is_err());

    let unclosed = expand_env_vars_with("${UNCLOSED", |_| Some("x".to_string()));
    assert!(unclosed.is_err());
}

#[test]
fn transform_messages_preserves_same_model_and_converts_cross_provider() {
    let claude = Model::anthropic_messages("claude-sonnet-4", "https://api.anthropic.com");
    let gpt = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");

    let long_id = "call|with:weird/chars|and_extremely_long_identifier_exceeding_40_bytes_total";
    let history = vec![
        Message::user_text("hi"),
        // Error assistant message should be dropped
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "partial crash".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::AnthropicMessages,
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Error,
            error_message: Some("boom".to_string()),
            response_id: None,
            timestamp: 1,
        }),
        // Empty assistant message should be dropped
        Message::Assistant(AssistantMessage::empty_for(&claude)),
        // Valid assistant with thinking + redacted_thinking + 2 tool calls (one orphaned)
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "let me check".to_string(),
                    signature: Some("sig_abc".to_string()),
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::RedactedThinking {
                    data: "opaque_redacted".to_string(),
                },
                ContentBlock::ToolCall {
                    id: long_id.to_string(),
                    name: "read_file".to_string(),
                    arguments: json!({"b": 2, "a": 1}),
                    raw_arguments: r#"{"b":2,"a":1}"#.to_string(),
                    parse_error: None,
                    incomplete: false,
                },
                ContentBlock::ToolCall {
                    id: "orphan_call".to_string(),
                    name: "list_dir".to_string(),
                    arguments: json!({}),
                    raw_arguments: "{}".to_string(),
                    parse_error: None,
                    incomplete: false,
                },
            ],
            api: Api::AnthropicMessages,
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 2,
        }),
        Message::tool_result_text(long_id, "read_file", "file contents", false),
        Message::user_text("continue"),
    ];

    // 1. Same model: preserves signature & redacted_thinking, synthesizes orphan tool result
    let same = transform_messages(&history, &claude);
    assert_eq!(same.len(), 5); // user, assistant, tool_result(read_file), synthetic tool_result(orphan), user
    if let Message::Assistant(a) = &same[1] {
        assert!(matches!(
            &a.content[0],
            ContentBlock::Thinking { signature: Some(s), .. } if s == "sig_abc"
        ));
        assert!(
            matches!(&a.content[1], ContentBlock::RedactedThinking { data } if data == "opaque_redacted")
        );
    } else {
        panic!("expected assistant");
    }
    if let Message::ToolResult(tr) = &same[3] {
        assert_eq!(tr.tool_call_id, "orphan_call");
        assert!(tr.is_error);
    } else {
        panic!("expected synthetic orphan tool result");
    }

    // 2. Cross provider (Anthropic -> OpenAI Completions):
    //    - thinking downgraded to Text wrapped in `<previous_reasoning>` (no signature)
    //    - redacted_thinking dropped
    //    - long_id normalized <= 40 chars consistently on both ToolCall and ToolResult
    let cross = transform_messages(&history, &gpt);
    let expected_id = normalize_tool_call_id(long_id, &Api::OpenAiCompletions);
    assert!(expected_id.len() <= 40);
    if let Message::Assistant(a) = &cross[1] {
        assert!(matches!(
            &a.content[0],
            ContentBlock::Text { text, .. } if text == "<previous_reasoning>\nlet me check\n</previous_reasoning>"
        ));
        assert!(!a
            .content
            .iter()
            .any(|b| matches!(b, ContentBlock::RedactedThinking { .. })));
        if let ContentBlock::ToolCall { id, .. } = &a.content[1] {
            assert_eq!(id, &expected_id);
        } else {
            panic!("expected tool call");
        }
    }
    if let Message::ToolResult(tr) = &cross[2] {
        assert_eq!(tr.tool_call_id, expected_id);
    } else {
        panic!("expected tool result");
    }
}

#[test]
fn openai_completions_compat_flags_affect_wire_payload() {
    let mut model = Model::openai_completions("deepseek-reasoner", "https://api.deepseek.com/v1");
    model.provider = "deepseek".to_string();
    model.reasoning = true;
    model.compat = Some(OpenAiCompat {
        supports_store: false,
        supports_developer_role: false,
        supports_reasoning_effort: false,
        supports_usage_in_streaming: false,
        max_tokens_field: MaxTokensField::MaxTokens,
        thinking_format: ThinkingFormat::ReasoningContent,
        supports_strict_tools: false,
        supports_image_input: false,
        ..OpenAiCompat::default()
    });

    let ctx = Context {
        system_prompt: Some("You are helpful.".to_string()),
        messages: vec![Message::user_text("hello")],
        tools: vec![ToolDefinition {
            name: "ping".to_string(),
            description: "ping host".to_string(),
            parameters: json!({"type": "object", "properties": {"z": {}, "a": {}}}),
            strict: Some(true),
        }],
        tool_choice: Some(ToolChoice::Required),
    };
    let opts = StreamOptions {
        max_tokens: Some(1024),
        reasoning_effort: Some(ReasoningEffort::High),
        ..Default::default()
    };

    let built = OpenAiCompletionsAdapter
        .build_request(&model, &ctx, &opts, Some(&SecretString::new("sk-test")))
        .unwrap();

    assert_eq!(built.url, "https://api.deepseek.com/v1/chat/completions");
    assert_eq!(built.payload["messages"][0]["role"], "system");
    assert_eq!(built.payload["max_tokens"], 1024);
    assert!(built.payload.get("max_completion_tokens").is_none());
    assert!(built.payload.get("store").is_none());
    assert!(built.payload.get("stream_options").is_none());
    assert!(built.payload.get("reasoning_effort").is_none());
    assert!(built.payload["tools"][0]["function"]
        .get("strict")
        .is_none());
}

#[test]
fn openai_responses_stateless_and_encrypted_content_encoding() {
    let model = Model::openai_responses("o3", "https://api.openai.com/v1");
    let ctx = Context {
        system_prompt: Some("Be concise".to_string()),
        messages: vec![
            Message::user_text("solve"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "step 1".to_string(),
                        signature: Some("enc_blob_xyz".to_string()),
                        item_id: Some("rs_123".to_string()),
                        is_summary: false,
                    },
                    ContentBlock::Text {
                        text: "42".to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    },
                ],
                api: Api::OpenAiResponses,
                provider: "openai".to_string(),
                model: "o3".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::user_text("verify"),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let opts = StreamOptions {
        reasoning_effort: Some(ReasoningEffort::Medium),
        ..Default::default()
    };

    let built = OpenAiResponsesAdapter
        .build_request(&model, &ctx, &opts, Some(&SecretString::new("sk-test")))
        .unwrap();

    assert_eq!(built.url, "https://api.openai.com/v1/responses");
    assert_eq!(built.payload["store"], false);
    assert_eq!(
        built.payload["include"],
        json!(["reasoning.encrypted_content"])
    );
    assert_eq!(built.payload["instructions"], "Be concise");
    assert_eq!(built.payload["reasoning"]["effort"], "medium");
    assert_eq!(built.payload["input"][1]["type"], "reasoning");
    assert!(
        built.payload["input"][1].get("id").is_none(),
        "stateless store=false must omit server item id"
    );
    assert_eq!(
        built.payload["input"][1]["encrypted_content"],
        "enc_blob_xyz"
    );
}

#[test]
fn anthropic_cache_control_merging_and_deterministic_serialization() {
    let model = Model::anthropic_messages("claude-sonnet-4", "https://api.anthropic.com");
    let ctx = Context {
        system_prompt: Some("System prompt".to_string()),
        messages: vec![
            Message::user_text("run tools"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::ToolCall {
                        id: "toolu_1".to_string(),
                        name: "t1".to_string(),
                        arguments: json!({"b": 2, "a": 1}),
                        raw_arguments: r#"{"b":2,"a":1}"#.to_string(),
                        parse_error: None,
                        incomplete: false,
                    },
                    ContentBlock::ToolCall {
                        id: "toolu_2".to_string(),
                        name: "t2".to_string(),
                        arguments: json!({}),
                        raw_arguments: "{}".to_string(),
                        parse_error: None,
                        incomplete: false,
                    },
                ],
                api: Api::AnthropicMessages,
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::tool_result_text("toolu_1", "t1", "res1", false),
            Message::tool_result_text("toolu_2", "t2", "res2", true),
        ],
        tools: vec![ToolDefinition {
            name: "t1".to_string(),
            description: "tool 1".to_string(),
            parameters: json!({"type": "object", "properties": {"z": {"type": "string"}, "a": {"type": "number"}}}),
            strict: None,
        }],
        tool_choice: Some(ToolChoice::Auto),
    };

    let opts = StreamOptions {
        cache_retention: CacheRetention::Long,
        reasoning_effort: Some(ReasoningEffort::Low),
        temperature: Some(0.7), // must be omitted when thinking is enabled
        max_tokens: Some(4096), // caller cap strictly respected; budget stays 2048
        ..Default::default()
    };

    let built = AnthropicAdapter
        .build_request(&model, &ctx, &opts, Some(&SecretString::new("sk-ant")))
        .unwrap();

    assert_eq!(built.url, "https://api.anthropic.com/v1/messages");
    assert_eq!(
        built.headers.get("x-api-key").map(String::as_str),
        Some("sk-ant")
    );
    assert!(built.payload.get("temperature").is_none());
    assert_eq!(built.payload["max_tokens"], 4096);
    assert_eq!(built.payload["thinking"]["budget_tokens"], 2048);
    assert_eq!(
        built.payload["system"][0]["cache_control"],
        json!({"type": "ephemeral", "ttl": "1h"})
    );
    assert_eq!(
        built.payload["tools"][0]["cache_control"],
        json!({"type": "ephemeral", "ttl": "1h"})
    );

    // Consecutive tool results must be merged into a single user message with 2 blocks,
    // and the last block carries cache_control.
    let msgs = built.payload["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 3);
    assert_eq!(msgs[2]["role"], "user");
    let tr_blocks = msgs[2]["content"].as_array().unwrap();
    assert_eq!(tr_blocks.len(), 2);
    assert_eq!(tr_blocks[0]["type"], "tool_result");
    assert_eq!(tr_blocks[1]["is_error"], true);
    assert_eq!(
        tr_blocks[1]["cache_control"],
        json!({"type": "ephemeral", "ttl": "1h"})
    );

    // Canonicalization stability check + zero-DOM streaming equivalence
    let s1 = serde_json::to_string(&canonicalize_json(&built.payload)).unwrap();
    let s2 = elfin_provider::to_canonical_json_string(&built.payload).unwrap();
    let b1 = serde_json::to_vec(&canonicalize_json(&built.payload)).unwrap();
    let b2 = elfin_provider::to_canonical_json_vec(&built.payload).unwrap();
    assert_eq!(s1, s2);
    assert_eq!(b1, b2);
    assert!(s1.find("\"a\"").unwrap() < s1.find("\"z\"").unwrap());
}

#[test]
fn streaming_canonical_json_matches_dom_canonicalize_byte_for_byte() {
    let payload = json!({
        "z_outer": [
            {"b": 2, "a": 1, "nested": {"d": true, "c": null, "unicode_键": "值\n\"escaped\""}},
            {"image_b64": "A".repeat(8192), "alt": "photo"}
        ],
        "a_first": 42,
        "m_mid": {"y": -3.5, "x": [], "w": {}}
    });
    let dom_bytes = serde_json::to_vec(&canonicalize_json(&payload)).unwrap();
    let stream_bytes = elfin_provider::to_canonical_json_vec(&payload).unwrap();
    assert_eq!(stream_bytes, dom_bytes);

    let dom_str = serde_json::to_string(&canonicalize_json(&payload)).unwrap();
    let stream_str = elfin_provider::to_canonical_json_string(&payload).unwrap();
    assert_eq!(stream_str, dom_str);
}

// ============================================================================
// Round-2 Review TDD Regression Tests (Codecs / Adapters / Types)
// ============================================================================

#[test]
fn r2_p2_empty_tool_calls_array_does_not_shatter_text_block() {
    use elfin_provider::adapters::DecoderSink;
    use elfin_provider::AssistantMessageEvent;

    let model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    let mut decoder = OpenAiCompletionsAdapter.new_decoder(&model);
    let mut sink = DecoderSink::default();

    decoder
        .on_event(
            &SseEvent {
                event: None,
                data: r#"{"choices":[{"index":0,"delta":{"content":"Hello ","tool_calls":[]}}]}"#
                    .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    decoder
        .on_event(
            &SseEvent {
                event: None,
                data: r#"{"choices":[{"index":0,"delta":{"content":"world","tool_calls":[]},"finish_reason":"stop"}]}"#
                    .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    let (msg, _) = decoder.finish();

    assert_eq!(
        msg.content.len(),
        1,
        "empty `tool_calls: []` must NOT close and shatter active text block: {:?}",
        msg.content
    );
    assert_eq!(msg.text(), "Hello world");
    let text_starts = sink
        .events
        .iter()
        .filter(|e| matches!(e, AssistantMessageEvent::TextStart { .. }))
        .count();
    assert_eq!(text_starts, 1, "expected a single TextStart event");
}

#[test]
fn r2_p2_parse_partial_json_ignores_commas_and_braces_inside_strings() {
    // Dangling key containing commas must slice at the structural comma before the key,
    // NOT inside the string literal.
    assert_eq!(
        parse_partial_json(r#"{"a":"ok","key,with,comma""#),
        Some(json!({"a": "ok"})),
        "must find structural comma outside string"
    );
    // Dangling first key containing `{` must slice at the outer `{`, NOT inside the string.
    assert_eq!(
        parse_partial_json(r#"{"key{with{brace""#),
        Some(json!({})),
        "must find structural opening brace outside string"
    );
    // Truncated unicode escape in value containing comma strips the incomplete escape
    // cleanly while preserving the partial value.
    assert_eq!(
        parse_partial_json(r#"{"a":"ok","b":"val,ue\u12"#),
        Some(json!({"a": "ok", "b": "val,ue"})),
        "must strip incomplete unicode escape without losing field"
    );
    // Invalid escape in value containing comma must fall back to previous complete field,
    // NOT slice inside the value string.
    assert_eq!(
        parse_partial_json(r#"{"a":"ok","b":"val,ue\q"#),
        Some(json!({"a": "ok"})),
        "must not slice comma inside value string"
    );
}

#[test]
fn r2_p3_retry_after_ms_saturates_instead_of_truncating() {
    use elfin_provider::{ProviderError, ProviderErrorExt, ProviderErrorKind};
    use std::time::Duration;

    let huge = Duration::from_secs(u64::MAX);
    let err = ProviderError::new(ProviderErrorKind::RateLimited, "slow down")
        .with_retry_after(Some(huge));
    let wire: Value = serde_json::from_str(&err.to_wire_json()).unwrap();
    assert_eq!(
        wire["retry_after_ms"],
        json!(u64::MAX),
        "to_wire_json must saturate retry_after_ms to u64::MAX"
    );
    let abi_payload = err.to_abi_error_payload();
    let detail = abi_payload.detail;
    assert_eq!(
        detail["retry_after_ms"],
        json!(u64::MAX),
        "to_abi_error_payload must saturate retry_after_ms to u64::MAX"
    );
}

#[test]
fn r2_p3_anthropic_omits_whitespace_only_unsigned_thinking_fallback() {
    let model = Model::anthropic_messages("claude-sonnet-4", "https://api.anthropic.com");
    let ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("hi"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "   \n\t  ".to_string(),
                        signature: None,
                        item_id: None,
                        is_summary: false,
                    },
                    ContentBlock::Text {
                        text: "real answer".to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    },
                ],
                api: Api::AnthropicMessages,
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::user_text("follow-up"),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let built = AnthropicAdapter
        .build_request(
            &model,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-ant")),
        )
        .unwrap();
    let asst_blocks = built.payload["messages"][1]["content"].as_array().unwrap();
    assert_eq!(
        asst_blocks.len(),
        1,
        "whitespace-only unsigned thinking must NOT emit an empty/whitespace text block: {asst_blocks:?}"
    );
    assert_eq!(asst_blocks[0]["text"], "real answer");
}

#[test]
fn r2_p3_openai_completions_omitted_index_with_distinct_id_allocates_new_slot() {
    use elfin_provider::adapters::DecoderSink;

    let model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    let mut decoder = OpenAiCompletionsAdapter.new_decoder(&model);
    let mut sink = DecoderSink::default();

    decoder
        .on_event(
            &SseEvent {
                event: None,
                data: r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"id":"call_1","function":{"name":"fn_a","arguments":"{\"x\":1}"}}]}}]}"#
                    .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    decoder
        .on_event(
            &SseEvent {
                event: None,
                data: r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"id":"call_2","function":{"name":"fn_b","arguments":"{\"y\":2}"}}]},"finish_reason":"tool_calls"}]}"#
                    .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    let (msg, _) = decoder.finish();
    let calls: Vec<_> = msg
        .content
        .iter()
        .filter(|b| matches!(b, ContentBlock::ToolCall { .. }))
        .collect();
    assert_eq!(
        calls.len(),
        2,
        "distinct tool call ids without `index` must allocate distinct slots: {calls:?}"
    );
}

#[test]
fn r2_p3_usage_compute_cost_ignores_non_finite_rates() {
    use elfin_provider::ModelCost;

    let mut usage = Usage {
        input: 1000,
        output: 500,
        ..Default::default()
    };
    usage.compute_cost(&ModelCost {
        input: f64::NAN,
        output: 1.0,
        cache_read: 0.0,
        cache_write: 0.0,
    });
    assert!(
        usage.cost.is_none(),
        "NaN pricing rate must not produce non-finite UsageCost: {:?}",
        usage.cost
    );

    usage.compute_cost(&ModelCost {
        input: f64::INFINITY,
        output: 1.0,
        cache_read: 0.0,
        cache_write: 0.0,
    });
    assert!(
        usage.cost.is_none(),
        "Infinite pricing rate must not produce non-finite UsageCost: {:?}",
        usage.cost
    );
}

#[test]
fn r3_p2_openai_completions_empty_finish_reason_and_max_index_safety() {
    use elfin_provider::adapters::openai_completions::OpenAiCompletionsAdapter;
    use elfin_provider::adapters::{ApiAdapter, DecoderSink};
    use elfin_provider::AssistantMessageEvent;

    let model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    let adapter = OpenAiCompletionsAdapter;

    // Case 1: Empty `finish_reason: ""` on an intermediate delta must NOT prematurely terminate
    // or close the active text block.
    let mut decoder = adapter.new_decoder(&model);
    let mut sink = DecoderSink::default();
    decoder
        .on_event(
            &SseEvent {
                event: None,
                data: r#"{"choices":[{"index":0,"delta":{"content":"hel"},"finish_reason":""}]}"#
                    .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    let events_mid = std::mem::take(&mut sink.events);
    assert!(
        !events_mid
            .iter()
            .any(|e| matches!(e, AssistantMessageEvent::TextEnd { .. })),
        "empty finish_reason must not emit premature TextEnd: {events_mid:?}"
    );
    decoder
        .on_event(
            &SseEvent {
                event: None,
                data:
                    r#"{"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":"stop"}]}"#
                        .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    let (msg, saw_terminal) = decoder.finish();
    assert!(saw_terminal);
    assert_eq!(msg.text(), "hello");

    // Case 2: Explicit `index: usize::MAX` followed by omitted-index tool call must NOT panic with overflow.
    let mut dec2 = adapter.new_decoder(&model);
    let mut sink2 = DecoderSink::default();
    let max_idx_chunk = format!(
        r#"{{"choices":[{{"index":0,"delta":{{"tool_calls":[{{"index":{},"id":"call_max","function":{{"name":"a","arguments":"{{}}"}}}}]}}}}]}}"#,
        usize::MAX
    );
    dec2.on_event(
        &SseEvent {
            event: None,
            data: max_idx_chunk,
            id: None,
        },
        &mut sink2,
    )
    .unwrap();
    // Follow-up tool call omitting `index` with a new id must allocate a free slot (or return Err), never panic.
    let res = dec2.on_event(
        &SseEvent {
            event: None,
            data: r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"id":"call_next","function":{"name":"b","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#
                .to_string(),
            id: None,
        },
        &mut sink2,
    );
    assert!(
        res.is_ok(),
        "omitted index after usize::MAX should allocate free slot without panicking: {res:?}"
    );
    let (msg2, _) = dec2.finish();
    let tool_count = msg2
        .content
        .iter()
        .filter(|b| matches!(b, ContentBlock::ToolCall { .. }))
        .count();
    assert_eq!(tool_count, 2);
}

#[test]
fn r3_p2_openai_responses_incomplete_item_stays_incomplete_after_completed() {
    use elfin_provider::adapters::openai_responses::OpenAiResponsesAdapter;
    use elfin_provider::adapters::{ApiAdapter, DecoderSink};
    use elfin_provider::AssistantMessageEvent;

    let model = Model::openai_responses("gpt-4o", "https://api.openai.com/v1");
    let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = DecoderSink::default();

    for data in [
        r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"call_inc","name":"run"}}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"a\":1"}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","call_id":"call_inc","name":"run","status":"incomplete"}}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ] {
        decoder
            .on_event(
                &elfin_provider::sse::SseEvent {
                    event: None,
                    data: data.to_string(),
                    id: None,
                },
                &mut sink,
            )
            .unwrap();
    }
    decoder.on_eof(&mut sink).unwrap();
    let events = std::mem::take(&mut sink.events);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AssistantMessageEvent::ToolCallEnd { .. })),
        "incomplete output_item must NEVER emit ToolCallEnd on response.completed or EOF: {events:?}"
    );
    let (msg, _) = decoder.finish();
    match &msg.content[0] {
        ContentBlock::ToolCall {
            incomplete,
            arguments,
            parse_error,
            ..
        } => {
            assert!(*incomplete, "incomplete flag must stay true");
            assert_eq!(*arguments, serde_json::Value::Null);
            assert!(parse_error.is_some());
        }
        other => panic!("expected ToolCall, got {other:?}"),
    }
}

#[test]
fn r3_p2_p3_sse_bom_only_first_line_and_single_buffer_event_limit() {
    use elfin_provider::sse::SseParser;

    // 1. BOM stripped on line 1, preserved on subsequent lines (WHATWG SSE spec).
    let mut parser = SseParser::new();
    let items = parser.push("\u{FEFF}data: first\n\u{FEFF}data: second\n\n".as_bytes());
    assert_eq!(items.len(), 1);
    match &items[0] {
        elfin_provider::sse::SseItem::Event(ev) => {
            assert_eq!(
                ev.data, "first",
                "UTF-8 BOM must ONLY be stripped on the very first line of the stream"
            );
        }
        other => panic!("expected Event, got {other:?}"),
    }

    // 2. Empty `data:\n` flood must still enforce max_event_bytes strictly without Vec amplification.
    let mut limited = SseParser::with_limits(1024, 16);
    let flood = "data:\n".repeat(32);
    let err = limited
        .push_checked(flood.as_bytes())
        .expect_err("32 empty data lines must exceed 16-byte event limit");
    assert_eq!(err.kind, elfin_provider::ProviderErrorKind::Protocol);
}

#[test]
fn r3_p3_partial_json_nested_dangling_key_preserves_inner_object() {
    let parsed = elfin_provider::partial_json::parse_partial_json(r#"{"outer":1,"inner":{"k""#)
        .expect("nested partial object should parse");
    assert_eq!(
        parsed,
        json!({"outer": 1, "inner": {}}),
        "dangling key inside nested object must NOT slice back to the outer comma"
    );
}

#[test]
fn r3_p3_anthropic_region_prefixed_model_version_and_empty_tool_id() {
    use elfin_provider::adapters::anthropic::AnthropicAdapter;
    use elfin_provider::adapters::{ApiAdapter, DecoderSink};
    use elfin_provider::{Context, Message, ReasoningEffort, StreamOptions};

    let adapter = AnthropicAdapter;
    let ctx = Context {
        messages: vec![Message::user_text("hi")],
        ..Default::default()
    };

    // 1. `us-east-5/claude-sonnet-4-5` must parse as (4, 5) -> manual thinking (`enabled`), NOT adaptive!
    let m45 = Model::anthropic_messages("us-east-5/claude-sonnet-4-5", "https://api.anthropic.com");
    let req45 = adapter
        .build_request(
            &m45,
            &ctx,
            &StreamOptions {
                max_tokens: Some(4096),
                reasoning_effort: Some(ReasoningEffort::High),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(
        req45.payload["thinking"]["type"],
        json!("enabled"),
        "region prefix `us-east-5/` must not misclassify claude-sonnet-4-5 as Claude 5 adaptive: {}",
        req45.payload
    );

    // 2. `us-east-1/claude-opus-4-7` must parse as (4, 7) -> adaptive + native `xhigh`!
    let m47 = Model::anthropic_messages("us-east-1/claude-opus-4-7", "https://api.anthropic.com");
    let req47 = adapter
        .build_request(
            &m47,
            &ctx,
            &StreamOptions {
                max_tokens: Some(4096),
                reasoning_effort: Some(ReasoningEffort::XHigh),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(
        req47.payload["thinking"]["type"],
        json!("adaptive"),
        "region prefix `us-east-1/` must not misclassify claude-opus-4-7 as Claude 1: {}",
        req47.payload
    );
    assert_eq!(req47.payload["output_config"]["effort"], json!("xhigh"));

    // 3. Empty `tool_use` `id: ""` must fall back to non-empty synthetic id `"toolu_0"`.
    let mut dec = adapter.new_decoder(&m47);
    let mut sink = DecoderSink::default();
    dec.on_event(
        &SseEvent {
            event: None,
            data: r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"","name":"ls"}}"#
                .to_string(),
            id: None,
        },
        &mut sink,
    )
    .unwrap();
    let (msg, _) = dec.finish();
    match &msg.content[0] {
        ContentBlock::ToolCall { id, .. } => {
            assert!(
                !id.is_empty(),
                "empty tool_use id must fall back to non-empty id"
            );
        }
        other => panic!("expected ToolCall, got {other:?}"),
    }
}

#[test]
fn r4_p0_sse_large_id_does_not_amplify_memory_and_caps_meta_bytes() {
    use elfin_provider::sse::SseParser;

    // 1. Oversized `id:` line (> 4 KiB metadata cap) must fail closed with Protocol.
    let mut parser = SseParser::new();
    let huge_id = format!("id: {}\ndata: ok\n\n", "x".repeat(16 * 1024));
    let err = parser
        .push_checked(huge_id.as_bytes())
        .expect_err("oversized SSE id: metadata must be rejected");
    assert_eq!(err.kind, elfin_provider::ProviderErrorKind::Protocol);

    // 2. Oversized `event:` line (> 4 KiB metadata cap) must fail closed with Protocol.
    let mut parser2 = SseParser::new();
    let huge_ev = format!("event: {}\ndata: ok\n\n", "e".repeat(16 * 1024));
    let err2 = parser2
        .push_checked(huge_ev.as_bytes())
        .expect_err("oversized SSE event: metadata must be rejected");
    assert_eq!(err2.kind, elfin_provider::ProviderErrorKind::Protocol);

    // 3. Valid small id (1 KiB) + repeated events works cleanly.
    let mut parser3 = SseParser::new();
    let valid = format!("id: {}\n{}", "a".repeat(1024), "data: {}\n\n".repeat(100));
    let items = parser3.push_checked(valid.as_bytes()).unwrap();
    assert_eq!(items.len(), 100);
}

#[test]
fn r4_p1_openai_responses_output_item_done_dispatches_on_explicit_item_type() {
    use elfin_provider::adapters::openai_responses::OpenAiResponsesAdapter;
    use elfin_provider::adapters::{ApiAdapter, DecoderSink};
    use elfin_provider::AssistantMessageEvent;

    let model = Model::openai_responses("gpt-4.1", "https://api.openai.com/v1");
    let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = DecoderSink::default();

    // Compatible endpoint omits `output_index` on both a `message` and a subsequent `function_call`
    // (both default to output_index = 0). `output_item.done` for `function_call` (status: incomplete)
    // MUST dispatch on explicit `item.type == "function_call"`, NOT hit the `message` branch!
    let events = [
        r#"{"type":"response.output_item.added","item":{"id":"msg_1","type":"message","role":"assistant"}}"#,
        r#"{"type":"response.output_text.delta","delta":"hello"}"#,
        r#"{"type":"response.output_item.done","item":{"id":"msg_1","type":"message","role":"assistant","status":"completed"}}"#,
        r#"{"type":"response.output_item.added","item":{"id":"fc_1","call_id":"call_1","type":"function_call","name":"bash"}}"#,
        r#"{"type":"response.function_call_arguments.delta","delta":"{\"cmd\":"}"#,
        r#"{"type":"response.output_item.done","item":{"id":"fc_1","call_id":"call_1","type":"function_call","status":"incomplete"}}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ];
    for data in events {
        decoder
            .on_event(
                &elfin_provider::sse::SseEvent {
                    event: None,
                    data: data.to_string(),
                    id: None,
                },
                &mut sink,
            )
            .unwrap();
    }
    decoder.on_eof(&mut sink).unwrap();
    assert!(
        !sink
            .events
            .iter()
            .any(|e| matches!(e, AssistantMessageEvent::ToolCallEnd { .. })),
        "incomplete function_call with omitted output_index must NOT emit ToolCallEnd: {:?}",
        sink.events
    );
    let (msg, _) = decoder.finish();
    assert_eq!(msg.content.len(), 2);
    match &msg.content[0] {
        ContentBlock::Text { item_id, text, .. } => {
            assert_eq!(text, "hello");
            assert_eq!(
                item_id.as_deref(),
                Some("msg_1"),
                "function_call output_item.done must NOT overwrite Text.item_id"
            );
        }
        other => panic!("expected Text block at index 0, got {other:?}"),
    }
    match &msg.content[1] {
        ContentBlock::ToolCall {
            incomplete,
            arguments,
            parse_error,
            ..
        } => {
            assert!(
                *incomplete,
                "incomplete function_call must remain incomplete"
            );
            assert_eq!(*arguments, serde_json::Value::Null);
            assert!(parse_error.is_some());
        }
        other => panic!("expected ToolCall block at index 1, got {other:?}"),
    }
}

#[test]
fn r4_p1_openai_completions_refusal_after_tool_call_never_fabricates_tool_call_end() {
    use elfin_provider::adapters::openai_completions::OpenAiCompletionsAdapter;
    use elfin_provider::adapters::{ApiAdapter, DecoderSink};
    use elfin_provider::AssistantMessageEvent;

    let model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");

    // Case 1: partial tool_call followed by `delta.refusal` + `finish_reason: "stop"` + `[DONE]`.
    {
        let mut decoder = OpenAiCompletionsAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let events = [
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"rm_rf","arguments":"{\"path\":"}}]}}]}"#,
            r#"{"choices":[{"index":0,"delta":{"refusal":"I cannot execute that."},"finish_reason":"stop"}]}"#,
            "[DONE]",
        ];
        for data in events {
            decoder
                .on_event(
                    &elfin_provider::sse::SseEvent {
                        event: None,
                        data: data.to_string(),
                        id: None,
                    },
                    &mut sink,
                )
                .unwrap();
        }
        assert!(
            !sink
                .events
                .iter()
                .any(|e| matches!(e, AssistantMessageEvent::ToolCallEnd { .. })),
            "Refusal after partial tool_call must NOT fabricate ToolCallEnd: {:?}",
            sink.events
        );
        let (msg, _) = decoder.finish();
        assert_eq!(msg.stop_reason, StopReason::Refusal);
        match &msg.content[0] {
            ContentBlock::ToolCall {
                incomplete,
                arguments,
                parse_error,
                ..
            } => {
                assert!(
                    *incomplete,
                    "ToolCall interrupted by refusal must stay incomplete"
                );
                assert_eq!(*arguments, serde_json::Value::Null);
                assert!(parse_error.is_some());
            }
            other => panic!("expected ToolCall at 0, got {other:?}"),
        }
    }

    // Case 2: `finish_reason: "length"` followed by later `finish_reason: "stop"` + `[DONE]`.
    {
        let mut decoder = OpenAiCompletionsAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let events = [
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_2","type":"function","function":{"name":"run","arguments":"{\"a\":"}}]}}]}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"length"}]}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
            "[DONE]",
        ];
        for data in events {
            decoder
                .on_event(
                    &elfin_provider::sse::SseEvent {
                        event: None,
                        data: data.to_string(),
                        id: None,
                    },
                    &mut sink,
                )
                .unwrap();
        }
        assert!(
            !sink
                .events
                .iter()
                .any(|e| matches!(e, AssistantMessageEvent::ToolCallEnd { .. })),
            "Truncated finish_reason followed by stop must NOT fabricate ToolCallEnd: {:?}",
            sink.events
        );
        let (msg, _) = decoder.finish();
        match &msg.content[0] {
            ContentBlock::ToolCall { incomplete, .. } => {
                assert!(*incomplete, "truncated tool call must remain incomplete");
            }
            other => panic!("expected ToolCall at 0, got {other:?}"),
        }
    }
}

#[test]
fn r5_p1_mismatched_block_type_deltas_dropped_and_never_bypass_limits() {
    use elfin_provider::adapters::anthropic::AnthropicAdapter;
    use elfin_provider::adapters::openai_responses::OpenAiResponsesAdapter;
    use elfin_provider::adapters::{ApiAdapter, DecoderSink};
    use elfin_provider::AssistantMessageEvent;

    // 1. Anthropic: text_delta targeting a Thinking block and thinking_delta targeting a Text block
    //    MUST NOT emit mismatched events or bypass accumulated_bytes limits.
    {
        let model = Model::anthropic_messages("claude-sonnet-4-6", "https://api.anthropic.com");
        let mut decoder = AnthropicAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let events = [
            r#"{"type":"message_start","message":{"id":"m1","usage":{"input_tokens":1,"output_tokens":0}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"spoofed-text"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"thinking_delta","thinking":"spoofed-thinking"}}"#,
            r#"{"type":"content_block_stop","index":1}"#,
            r#"{"type":"message_stop"}"#,
        ];
        for data in events {
            decoder
                .on_event(
                    &elfin_provider::sse::SseEvent {
                        event: None,
                        data: data.to_string(),
                        id: None,
                    },
                    &mut sink,
                )
                .unwrap();
        }
        assert!(
            !sink.events.iter().any(|e| matches!(
                e,
                AssistantMessageEvent::TextDelta { .. }
                    | AssistantMessageEvent::ThinkingDelta { .. }
            )),
            "mismatched Anthropic deltas must NEVER emit events: {:?}",
            sink.events
        );
    }

    // 2. OpenAI Responses: reasoning_summary_text.delta targeting a function_call slot MUST NOT
    //    emit ThinkingStart / ThinkingDelta on the ToolCall's content_index.
    {
        let model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
        let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let events = [
            r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_0","call_id":"call_0","name":"bash"}}"#,
            r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"delta":"spoofed-reasoning"}"#,
            r#"{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{}"}"#,
            r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","id":"fc_0","call_id":"call_0","name":"bash","status":"completed"}}"#,
            r#"{"type":"response.completed","response":{"status":"completed"}}"#,
        ];
        for data in events {
            decoder
                .on_event(
                    &elfin_provider::sse::SseEvent {
                        event: None,
                        data: data.to_string(),
                        id: None,
                    },
                    &mut sink,
                )
                .unwrap();
        }
        assert!(
            !sink.events.iter().any(|e| matches!(
                e,
                AssistantMessageEvent::ThinkingStart { .. }
                    | AssistantMessageEvent::ThinkingDelta { .. }
            )),
            "mismatched Responses reasoning delta targeting ToolCall slot must NOT emit Thinking events: {:?}",
            sink.events
        );
    }
}

#[test]
fn r5_p2_completions_length_monotonic_and_responses_omitted_item_type_routes_open_tool() {
    use elfin_provider::adapters::openai_completions::OpenAiCompletionsAdapter;
    use elfin_provider::adapters::openai_responses::OpenAiResponsesAdapter;
    use elfin_provider::adapters::{ApiAdapter, DecoderSink};
    use elfin_provider::AssistantMessageEvent;

    // 1. OpenAI Completions: `finish_reason: "length"` followed by `finish_reason: "tool_calls"`
    //    must preserve `StopReason::Length` and never fabricate `ToolCallEnd`.
    {
        let model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
        let mut decoder = OpenAiCompletionsAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let events = [
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"run","arguments":"{\"cmd\":"}}]}}]}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"length"}]}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
            "[DONE]",
        ];
        for data in events {
            decoder
                .on_event(
                    &elfin_provider::sse::SseEvent {
                        event: None,
                        data: data.to_string(),
                        id: None,
                    },
                    &mut sink,
                )
                .unwrap();
        }
        assert!(
            !sink
                .events
                .iter()
                .any(|e| matches!(e, AssistantMessageEvent::ToolCallEnd { .. })),
            "length followed by tool_calls must NOT fabricate ToolCallEnd: {:?}",
            sink.events
        );
        let (msg, _) = decoder.finish();
        assert_eq!(
            msg.stop_reason,
            StopReason::Length,
            "StopReason::Length must NOT be downgraded to ToolUse"
        );
    }

    // 2. OpenAI Responses: completed `message` at output_index=0, then open `function_call` at
    //    output_index=0, then `output_item.done` omitting `item.type` and `output_index` with
    //    `status: "incomplete"` MUST route to the open function_call (NOT the already-closed message).
    {
        let model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
        let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let events = [
            r#"{"type":"response.output_item.added","item":{"id":"msg_1","type":"message","role":"assistant"}}"#,
            r#"{"type":"response.output_text.delta","delta":"hi"}"#,
            r#"{"type":"response.output_item.done","item":{"id":"msg_1","type":"message","role":"assistant","status":"completed"}}"#,
            r#"{"type":"response.output_item.added","item":{"id":"fc_1","call_id":"call_1","type":"function_call","name":"bash"}}"#,
            r#"{"type":"response.function_call_arguments.delta","delta":"{\"cmd\":"}"#,
            r#"{"type":"response.output_item.done","item":{"id":"fc_1","status":"incomplete"}}"#,
            r#"{"type":"response.completed","response":{"status":"completed"}}"#,
        ];
        for data in events {
            decoder
                .on_event(
                    &elfin_provider::sse::SseEvent {
                        event: None,
                        data: data.to_string(),
                        id: None,
                    },
                    &mut sink,
                )
                .unwrap();
        }
        assert!(
            !sink
                .events
                .iter()
                .any(|e| matches!(e, AssistantMessageEvent::ToolCallEnd { .. })),
            "omitted item.type on incomplete output_item.done must route to open ToolCall and NOT fabricate ToolCallEnd: {:?}",
            sink.events
        );
        let (msg, _) = decoder.finish();
        match &msg.content[1] {
            ContentBlock::ToolCall { incomplete, .. } => {
                assert!(*incomplete, "open ToolCall must stay incomplete");
            }
            other => panic!("expected ToolCall at index 1, got {other:?}"),
        }
    }

    // 3. OpenAI Completions: single chunk with >1024 tool_calls MUST fail closed in-loop before
    //    allocating unboundedly.
    {
        let model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
        let mut decoder = OpenAiCompletionsAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let calls: Vec<serde_json::Value> = (0..1200)
            .map(|i| {
                serde_json::json!({
                    "id": format!("call_{i}"),
                    "type": "function",
                    "function": { "name": "f", "arguments": "{}" }
                })
            })
            .collect();
        let payload = serde_json::json!({
            "choices": [{
                "index": 0,
                "delta": { "tool_calls": calls }
            }]
        });
        let err = decoder
            .on_event(
                &elfin_provider::sse::SseEvent {
                    event: None,
                    data: payload.to_string(),
                    id: None,
                },
                &mut sink,
            )
            .expect_err(
                "single chunk with >max_content_blocks tool_calls must fail closed in-loop",
            );
        assert_eq!(err.kind, elfin_provider::ProviderErrorKind::Protocol);
    }
}

#[test]
fn a8_deepseek_reasoning_content_scoped_to_current_user_turn() {
    let mut model = Model::openai_completions("deepseek-reasoner", "https://api.deepseek.com/v1");
    model.provider = "deepseek".to_string();
    model.reasoning = true;
    model.compat = Some(OpenAiCompat {
        supports_store: false,
        supports_developer_role: false,
        supports_reasoning_effort: false,
        supports_usage_in_streaming: true,
        max_tokens_field: MaxTokensField::MaxTokens,
        thinking_format: ThinkingFormat::ReasoningContent,
        supports_strict_tools: false,
        supports_image_input: false,
        ..OpenAiCompat::default()
    });

    let make_asst = |content: Vec<ContentBlock>| {
        Message::Assistant(AssistantMessage {
            content,
            api: Api::OpenAiCompletions,
            provider: "deepseek".to_string(),
            model: "deepseek-reasoner".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    };

    let ctx = Context {
        system_prompt: Some("sys".to_string()),
        messages: vec![
            // Prior user turn (user -> assistant+tool -> tool result -> assistant text)
            Message::user_text("turn 1 question"),
            make_asst(vec![
                ContentBlock::Thinking {
                    thinking: "old tool thought".to_string(),
                    signature: None,
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::ToolCall {
                    id: "c0".to_string(),
                    name: "read".to_string(),
                    arguments: json!({"p": "a"}),
                    raw_arguments: r#"{"p":"a"}"#.to_string(),
                    parse_error: None,
                    incomplete: false,
                },
            ]),
            Message::ToolResult(ToolResultMessage::new(
                "c0",
                "read",
                vec![UserContent::text("file a")],
                false,
                2,
            )),
            make_asst(vec![
                ContentBlock::Thinking {
                    thinking: "old final thought".to_string(),
                    signature: None,
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::Text {
                    text: "turn 1 answer".to_string(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                },
            ]),
            // Thinking-only prior assistant turn must be cleanly omitted once reasoning_content is dropped.
            make_asst(vec![ContentBlock::Thinking {
                thinking: "orphan old thought".to_string(),
                signature: None,
                item_id: None,
                is_summary: false,
            }]),
            // Current user turn with in-flight tool chain: reasoning_content MUST be preserved!
            Message::user_text("turn 2 question"),
            make_asst(vec![
                ContentBlock::Thinking {
                    thinking: "active turn thought".to_string(),
                    signature: None,
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::ToolCall {
                    id: "c1".to_string(),
                    name: "read".to_string(),
                    arguments: json!({"p": "b"}),
                    raw_arguments: r#"{"p":"b"}"#.to_string(),
                    parse_error: None,
                    incomplete: false,
                },
            ]),
            Message::ToolResult(ToolResultMessage::new(
                "c1",
                "read",
                vec![UserContent::text("file b")],
                false,
                3,
            )),
        ],
        tools: vec![ToolDefinition {
            name: "read".to_string(),
            description: "read file".to_string(),
            parameters: json!({"type": "object"}),
            strict: None,
        }],
        tool_choice: None,
    };

    let built = OpenAiCompletionsAdapter
        .build_request(
            &model,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let msgs = built.payload["messages"].as_array().unwrap();
    // Expect: system, user1, asst1(tool), tool0, asst2(text), user2, asst3(tool+reasoning), tool1.
    assert_eq!(msgs.len(), 8, "unexpected wire messages: {msgs:?}");
    assert!(
        msgs[2].get("reasoning_content").is_none(),
        "prior turn tool assistant must drop reasoning_content: {:?}",
        msgs[2]
    );
    assert!(
        msgs[4].get("reasoning_content").is_none(),
        "prior turn text assistant must drop reasoning_content: {:?}",
        msgs[4]
    );
    assert_eq!(msgs[4]["content"], "turn 1 answer");
    assert_eq!(
        msgs[6]["reasoning_content"], "active turn thought",
        "current user turn assistant must preserve reasoning_content: {:?}",
        msgs[6]
    );
}

#[test]
fn a8b_deepseek_synthetic_user_marker_preserves_same_turn_reasoning_content() {
    let mut model = Model::openai_completions("deepseek-reasoner", "https://api.deepseek.com/v1");
    model.provider = "deepseek".to_string();
    model.reasoning = true;
    model.compat = Some(OpenAiCompat {
        supports_store: false,
        supports_developer_role: false,
        supports_reasoning_effort: false,
        supports_usage_in_streaming: true,
        max_tokens_field: MaxTokensField::MaxTokens,
        thinking_format: ThinkingFormat::ReasoningContent,
        supports_strict_tools: false,
        supports_image_input: false,
        ..OpenAiCompat::default()
    });

    let make_asst = |thought: &str, call_id: &str| {
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: thought.to_string(),
                    signature: None,
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::ToolCall {
                    id: call_id.to_string(),
                    name: "edit".to_string(),
                    arguments: json!({"p": "a"}),
                    raw_arguments: r#"{"p":"a"}"#.to_string(),
                    parse_error: None,
                    incomplete: false,
                },
            ],
            api: Api::OpenAiCompletions,
            provider: "deepseek".to_string(),
            model: "deepseek-reasoner".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    };

    let ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("fix the bug"),
            make_asst("step 1 thought", "c1"),
            Message::ToolResult(ToolResultMessage::new(
                "c1",
                "edit",
                vec![UserContent::text("[TOOL_NOT_STARTED]")],
                true,
                2,
            )),
            // Emitted wire `role: "user"` recovery marker establishes a new wire user turn
            // boundary, so step 1 (before it) drops `reasoning_content` while step 2 (after it)
            // preserves its `reasoning_content` — staying 100% synchronized with server boundaries.
            Message::synthetic_user_text(
                "<tool_call_truncated>retry smaller</tool_call_truncated>",
                3,
            ),
            make_asst("step 2 thought", "c2"),
            Message::ToolResult(ToolResultMessage::new(
                "c2",
                "edit",
                vec![UserContent::text("ok")],
                false,
                4,
            )),
        ],
        tools: vec![ToolDefinition {
            name: "edit".to_string(),
            description: "edit".to_string(),
            parameters: json!({"type": "object"}),
            strict: None,
        }],
        tool_choice: None,
    };

    let built = OpenAiCompletionsAdapter
        .build_request(
            &model,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let msgs = built.payload["messages"].as_array().unwrap();
    assert!(
        msgs[1].get("reasoning_content").is_none(),
        "assistant before wire user boundary must drop reasoning_content: {:?}",
        msgs[1]
    );
    assert_eq!(msgs[4]["reasoning_content"], "step 2 thought");
}

#[test]
fn openai_responses_sequential_omitted_output_index_function_calls_allocate_distinct_slots() {
    let model = Model::openai_responses("gpt-4o", "https://api.openai.com/v1");
    let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = elfin_provider::DecoderSink::default();

    let events = [
        r#"{"type":"response.output_item.done","item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"tool_a","status":"completed","arguments":"{\"a\":1}"}}"#,
        r#"{"type":"response.output_item.done","item":{"type":"function_call","id":"fc_2","call_id":"call_2","name":"tool_b","status":"completed","arguments":"{\"b\":2}"}}"#,
    ];
    for raw in events {
        decoder
            .on_event(
                &elfin_provider::sse::SseEvent {
                    event: None,
                    data: raw.to_string(),
                    id: None,
                },
                &mut sink,
            )
            .unwrap();
    }
    let (msg, _) = decoder.finish();
    assert_eq!(msg.content.len(), 2);
    match (&msg.content[0], &msg.content[1]) {
        (
            ContentBlock::ToolCall {
                id: id1,
                name: name1,
                ..
            },
            ContentBlock::ToolCall {
                id: id2,
                name: name2,
                ..
            },
        ) => {
            assert_eq!(id1, "call_1");
            assert_eq!(name1, "tool_a");
            assert_eq!(id2, "call_2");
            assert_eq!(name2, "tool_b");
        }
        other => panic!("expected 2 distinct ToolCall blocks, got {other:?}"),
    }
}

#[test]
fn openai_completions_preserves_tool_result_images_when_supported_and_marks_omitted_when_unsupported(
) {
    let assistant_with_two_calls = Message::Assistant(AssistantMessage {
        content: vec![
            ContentBlock::ToolCall {
                id: "call_img".to_string(),
                name: "read_image".to_string(),
                arguments: json!({"path": "a.png"}),
                raw_arguments: r#"{"path":"a.png"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            },
            ContentBlock::ToolCall {
                id: "call_txt".to_string(),
                name: "read_file".to_string(),
                arguments: json!({"path": "b.txt"}),
                raw_arguments: r#"{"path":"b.txt"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            },
        ],
        api: Api::OpenAiCompletions,
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 1,
    });
    let tr_img = Message::ToolResult(ToolResultMessage::new(
        "call_img",
        "read_image",
        vec![
            UserContent::text("ok"),
            UserContent::Image(elfin_ir::ImageContent {
                mime_type: "image/png".to_string(),
                data: "AQID".to_string(),
                is_url: false,
            }),
        ],
        false,
        2,
    ));
    let tr_txt = Message::ToolResult(ToolResultMessage::new(
        "call_txt",
        "read_file",
        vec![UserContent::text("hello")],
        false,
        3,
    ));

    let ctx = Context {
        system_prompt: None,
        messages: vec![assistant_with_two_calls, tr_img, tr_txt],
        tools: Vec::new(),
        tool_choice: None,
    };

    // 1. Vision-capable endpoint (`supports_image_input = true`): keeps contiguous tool messages
    // followed by a synthetic user message with `image_url`.
    let vision_model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    let built_vision = OpenAiCompletionsAdapter
        .build_request(
            &vision_model,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let v_msgs = built_vision.payload["messages"].as_array().unwrap();
    assert_eq!(v_msgs.len(), 4);
    assert_eq!(v_msgs[0]["role"], "assistant");
    assert_eq!(v_msgs[1]["role"], "tool");
    assert_eq!(v_msgs[2]["role"], "tool");
    assert_eq!(v_msgs[3]["role"], "user");
    let parts = v_msgs[3]["content"].as_array().unwrap();
    assert_eq!(parts[1]["type"], "image_url");
    assert_eq!(parts[1]["image_url"]["url"], "data:image/png;base64,AQID");

    // 2. Text-only endpoint (`supports_image_input = false`): omits `image_url` and marks tool text.
    let mut text_only_model =
        Model::openai_completions("deepseek-chat", "https://api.deepseek.com/v1");
    text_only_model.compat = Some(elfin_ir::OpenAiCompat {
        supports_image_input: false,
        ..elfin_ir::OpenAiCompat::default()
    });
    let built_text = OpenAiCompletionsAdapter
        .build_request(
            &text_only_model,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let t_msgs = built_text.payload["messages"].as_array().unwrap();
    assert_eq!(t_msgs.len(), 3);
    let tool_text = t_msgs[1]["content"].as_str().unwrap();
    assert!(
        tool_text.contains("does not support image_url input"),
        "{tool_text}"
    );
}

#[test]
fn openai_completions_suppresses_temperature_for_reasoning_and_fixed_temp_compat() {
    let ctx = Context {
        system_prompt: None,
        messages: vec![Message::user_text("ping")],
        tools: Vec::new(),
        tool_choice: None,
    };
    let opts = StreamOptions {
        temperature: Some(0.0),
        ..Default::default()
    };

    // 1. Normal non-reasoning model with default compat preserves explicit temperature.
    let normal = Model::openai_completions("gpt-4.1", "https://api.openai.com/v1");
    let built_normal = OpenAiCompletionsAdapter
        .build_request(&normal, &ctx, &opts, Some(&SecretString::new("sk-test")))
        .unwrap();
    assert_eq!(built_normal.payload["temperature"], 0.0);

    // 2. Endpoint with `supports_temperature = false` (e.g. Moonshot Kimi K2.5/K3) omits temperature.
    let mut fixed_temp =
        Model::openai_completions("moonshot/kimi-k3.1-pro", "https://api.moonshot.cn/v1");
    fixed_temp.compat = Some(OpenAiCompat {
        supports_temperature: false,
        ..OpenAiCompat::default()
    });
    let built_fixed = OpenAiCompletionsAdapter
        .build_request(
            &fixed_temp,
            &ctx,
            &opts,
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert!(built_fixed.payload.get("temperature").is_none());

    // 3. Reasoning model (`reasoning = true`) omits temperature even when default compat is used.
    let mut reasoning = Model::openai_completions("o3-mini", "https://api.openai.com/v1");
    reasoning.reasoning = true;
    let built_reasoning = OpenAiCompletionsAdapter
        .build_request(&reasoning, &ctx, &opts, Some(&SecretString::new("sk-test")))
        .unwrap();
    assert!(built_reasoning.payload.get("temperature").is_none());
}

#[test]
fn all_adapters_emit_typed_tool_result_context_blocks_alongside_content() {
    let guidance = "[project guidance: AGENTS.md]\nUse elfin-fs for atomic writes.";
    let make_ctx = |api: Api, provider: &str, model_id: &str| Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("read lib.rs"),
            Message::Assistant(AssistantMessage {
                content: vec![ContentBlock::ToolCall {
                    id: "call_ctx_1".to_string(),
                    name: "read_file".to_string(),
                    arguments: json!({"path": "src/lib.rs"}),
                    raw_arguments: r#"{"path":"src/lib.rs"}"#.to_string(),
                    parse_error: None,
                    incomplete: false,
                }],
                api,
                provider: provider.to_string(),
                model: model_id.to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::ToolResult(
                ToolResultMessage::new(
                    "call_ctx_1",
                    "read_file",
                    vec![UserContent::text("fn main() {}")],
                    false,
                    2,
                )
                .with_context_blocks(vec![guidance.to_string()]),
            ),
        ],
        tools: Vec::new(),
        tool_choice: None,
    };

    // 1. OpenAI Completions
    let oai_model = Model::openai_completions("gpt-4.1", "https://api.openai.com/v1");
    let oai_built = OpenAiCompletionsAdapter
        .build_request(
            &oai_model,
            &make_ctx(Api::OpenAiCompletions, "openai", "gpt-4.1"),
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let oai_tool_content = oai_built.payload["messages"][2]["content"]
        .as_str()
        .unwrap();
    assert!(
        oai_tool_content.contains("fn main() {}"),
        "{oai_tool_content}"
    );
    assert!(oai_tool_content.contains(guidance), "{oai_tool_content}");

    // 2. OpenAI Responses (string output)
    let resp_model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
    let resp_built = OpenAiResponsesAdapter
        .build_request(
            &resp_model,
            &make_ctx(Api::OpenAiResponses, "openai", "gpt-5.4"),
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let resp_out = resp_built.payload["input"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["type"] == "function_call_output")
        .unwrap()["output"]
        .as_str()
        .unwrap();
    assert!(resp_out.contains("fn main() {}"), "{resp_out}");
    assert!(resp_out.contains(guidance), "{resp_out}");

    // 3. Anthropic Messages
    let anth_model = Model::anthropic_messages("claude-sonnet-4-6", "https://api.anthropic.com");
    let anth_built = AnthropicAdapter
        .build_request(
            &anth_model,
            &make_ctx(Api::AnthropicMessages, "anthropic", "claude-sonnet-4-6"),
            &StreamOptions::default(),
            Some(&SecretString::new("sk-ant-test")),
        )
        .unwrap();
    let anth_blocks = anth_built.payload["messages"][2]["content"][0]["content"]
        .as_array()
        .unwrap();
    assert_eq!(anth_blocks.len(), 2, "{anth_blocks:?}");
    assert_eq!(anth_blocks[0]["text"], "fn main() {}");
    assert_eq!(anth_blocks[1]["text"], guidance);
}
