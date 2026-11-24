use cordis_agent_provider::config::expand_env_vars_with;
use cordis_agent_provider::partial_json::{parse_final_tool_args, parse_partial_json};
use cordis_agent_provider::sse::{SseItem, SseParser};
use cordis_agent_provider::{
    canonicalize_json, normalize_tool_call_id, transform_messages, AnthropicAdapter, Api,
    ApiAdapter, AssistantMessage, CacheRetention, ContentBlock, Context, MaxTokensField, Message,
    Model, OpenAiCompat, OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ReasoningEffort,
    SecretString, StopReason, StreamOptions, ThinkingFormat, ToolChoice, ToolDefinition, Usage,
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
    //    - thinking downgraded to Text (no signature)
    //    - redacted_thinking dropped
    //    - long_id normalized <= 40 chars consistently on both ToolCall and ToolResult
    let cross = transform_messages(&history, &gpt);
    let expected_id = normalize_tool_call_id(long_id, &Api::OpenAiCompletions);
    assert!(expected_id.len() <= 40);
    if let Message::Assistant(a) = &cross[1] {
        assert!(matches!(&a.content[0], ContentBlock::Text { text, .. } if text == "let me check"));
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
    assert_eq!(built.payload["input"][1]["id"], "rs_123");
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

    // Canonicalization stability check
    let s1 = serde_json::to_string(&canonicalize_json(&built.payload)).unwrap();
    let s2 = serde_json::to_string(&canonicalize_json(&built.payload)).unwrap();
    assert_eq!(s1, s2);
    assert!(s1.find("\"a\"").unwrap() < s1.find("\"z\"").unwrap());
}
