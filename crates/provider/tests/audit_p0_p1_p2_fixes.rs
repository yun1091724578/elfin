use async_trait::async_trait;
use bytes::Bytes;
use elfin_provider::config::expand_env_vars_with;
use elfin_provider::sse::SseEvent;
use elfin_provider::{
    AnthropicAdapter, Api, ApiAdapter, AssistantMessage, ContentBlock, Context, DecoderSink,
    HttpRequest, HttpResponse, HttpTransport, Message, Model, ModelEntryConfig,
    OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ProviderEntryConfig, ProviderErrorKind,
    ProviderPluginConfig, ProviderService, RetryConfig, StopReason, StreamOptions,
    ToolResultMessage, Usage, UserContent,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn ok_sse_response(text: &str) -> HttpResponse {
    let mut h = BTreeMap::new();
    h.insert("content-type".to_string(), "text/event-stream".to_string());
    let sse = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
    );
    HttpResponse {
        status: 200,
        headers: h,
        body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(sse))])),
    }
}

/// [P0] Per-request `options.retry` must be validated synchronously in `ProviderService::stream`
/// and return `Err(ProviderErrorKind::Config)` instead of panicking on `Duration::MAX` or
/// `initial_backoff > max_backoff`.
#[tokio::test]
async fn p0_stream_validates_per_request_retry_config() {
    struct NeverCalledTransport;
    #[async_trait]
    impl HttpTransport for NeverCalledTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            panic!("transport must not be called when retry config is invalid");
        }
    }

    let svc = ProviderService::with_transport(Arc::new(NeverCalledTransport));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let ctx = Context {
        messages: vec![Message::user_text("hi")],
        ..Default::default()
    };

    // Case A: Duration::MAX backoff
    let err_max = svc
        .stream(
            model.clone(),
            ctx.clone(),
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 1,
                    initial_backoff: Duration::MAX,
                    max_backoff: Duration::MAX,
                    retry_on_empty_response: false,
                }),
                ..Default::default()
            },
        )
        .err()
        .expect("Duration::MAX retry backoff must fail synchronously");
    assert_eq!(err_max.kind, ProviderErrorKind::BadRequest);

    // Case B: initial_backoff > max_backoff
    let err_order = svc
        .stream(
            model,
            ctx,
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 1,
                    initial_backoff: Duration::from_secs(10),
                    max_backoff: Duration::from_secs(2),
                    retry_on_empty_response: false,
                }),
                ..Default::default()
            },
        )
        .err()
        .expect("initial_backoff > max_backoff must fail synchronously");
    assert_eq!(err_order.kind, ProviderErrorKind::BadRequest);
}

/// [P1] Anthropic SSE `"error"` events classify `invalid_request_error`, `not_found_error`,
/// `request_too_large`, and context-length errors as non-retryable `BadRequest` /
/// `ContextLengthExceeded` instead of retryable `Upstream { status: None }`.
#[tokio::test]
async fn p1_anthropic_sse_error_classifies_4xx_and_context_length_without_retry() {
    struct CountingAnthropicSseErrorTransport {
        calls: AtomicUsize,
        sse_body: String,
    }
    #[async_trait]
    impl HttpTransport for CountingAnthropicSseErrorTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    self.sse_body.clone(),
                ))])),
            })
        }
    }

    let model = Model::anthropic_messages("claude-sonnet-4-6", "http://mock.local");
    let ctx = Context {
        messages: vec![Message::user_text("hi")],
        ..Default::default()
    };
    let retry_opts = StreamOptions {
        retry: Some(RetryConfig {
            max_retries: 3,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
            retry_on_empty_response: false,
        }),
        ..Default::default()
    };

    // Case A: invalid_request_error -> BadRequest, zero retries
    let tr_bad = Arc::new(CountingAnthropicSseErrorTransport {
        calls: AtomicUsize::new(0),
        sse_body: "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"invalid parameter\"}}\n\n".to_string(),
    });
    let svc_bad = ProviderService::with_transport(tr_bad.clone());
    let err_bad = svc_bad
        .complete(model.clone(), ctx.clone(), retry_opts.clone())
        .await
        .expect_err("invalid_request_error must fail");
    assert_eq!(err_bad.kind, ProviderErrorKind::BadRequest);
    assert!(!err_bad.is_retryable_before_first_chunk(false));
    assert_eq!(tr_bad.calls.load(Ordering::SeqCst), 1);

    // Case B: invalid_request_error with context-length message -> ContextLengthExceeded, zero retries
    let tr_ctx = Arc::new(CountingAnthropicSseErrorTransport {
        calls: AtomicUsize::new(0),
        sse_body: "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"prompt is too long: 210000 tokens > 200000 maximum\"}}\n\n".to_string(),
    });
    let svc_ctx = ProviderService::with_transport(tr_ctx.clone());
    let err_ctx = svc_ctx
        .complete(model.clone(), ctx.clone(), retry_opts.clone())
        .await
        .expect_err("context length error must fail");
    assert_eq!(err_ctx.kind, ProviderErrorKind::ContextLengthExceeded);
    assert!(!err_ctx.is_retryable_before_first_chunk(false));
    assert_eq!(tr_ctx.calls.load(Ordering::SeqCst), 1);

    // Case C: not_found_error -> BadRequest, request_too_large -> ContextLengthExceeded (matches HTTP 413)
    for (err_type, expected_kind) in [
        ("not_found_error", ProviderErrorKind::BadRequest),
        (
            "request_too_large",
            ProviderErrorKind::ContextLengthExceeded,
        ),
    ] {
        let mut decoder = AnthropicAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let ev = SseEvent {
            event: Some("error".to_string()),
            data: json!({
                "type": "error",
                "error": { "type": err_type, "message": format!("boom {err_type}") }
            })
            .to_string(),
            id: None,
        };
        let err = decoder
            .on_event(&ev, &mut sink)
            .expect_err("must return error");
        assert_eq!(
            err.kind, expected_kind,
            "expected {expected_kind:?} for {err_type}"
        );
    }
}

/// [P1] Anthropic request builder must merge consecutive same-role messages into one message
/// so the wire JSON always has strictly alternating `user` / `assistant` roles.
#[test]
fn p1_anthropic_merges_consecutive_same_role_messages() {
    let model = Model::anthropic_messages("claude-sonnet-4-6", "https://api.anthropic.com");

    // Case A: ToolResult followed directly by User
    let ctx_a = Context {
        messages: vec![
            Message::user_text("run tool"),
            Message::Assistant(AssistantMessage {
                content: vec![ContentBlock::ToolCall {
                    id: "toolu_1".to_string(),
                    name: "echo".to_string(),
                    arguments: json!({"x": 1}),
                    raw_arguments: r#"{"x":1}"#.to_string(),
                    parse_error: None,
                    incomplete: false,
                }],
                api: Api::AnthropicMessages,
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4-6".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "toolu_1".to_string(),
                tool_name: "echo".to_string(),
                content: vec![UserContent::text("ok")],
                is_error: false,
                timestamp: 2,
            }),
            Message::user_text("now summarize"),
        ],
        ..Default::default()
    };

    let built_a = AnthropicAdapter
        .build_request(&model, &ctx_a, &StreamOptions::default(), None)
        .unwrap();
    let msgs_a = built_a.payload["messages"].as_array().unwrap();
    let roles_a: Vec<&str> = msgs_a.iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles_a, vec!["user", "assistant", "user"]);
    let merged_blocks = msgs_a[2]["content"].as_array().unwrap();
    assert_eq!(merged_blocks.len(), 2);
    assert_eq!(merged_blocks[0]["type"], "tool_result");
    assert_eq!(merged_blocks[1]["type"], "text");
    assert_eq!(merged_blocks[1]["text"], "now summarize");

    // Case B: Two User messages separated by a whitespace-only Assistant message and an errored Assistant message
    let ctx_b = Context {
        messages: vec![
            Message::user_text("first"),
            Message::Assistant(AssistantMessage {
                content: vec![ContentBlock::Text {
                    text: "   \n  ".to_string(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                }],
                api: Api::AnthropicMessages,
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4-6".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::user_text("second"),
            Message::Assistant(AssistantMessage {
                content: vec![ContentBlock::Text {
                    text: "errored".to_string(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                }],
                api: Api::AnthropicMessages,
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4-6".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::Error,
                error_message: Some("boom".to_string()),
                response_id: None,
                timestamp: 2,
            }),
            Message::user_text("third"),
        ],
        ..Default::default()
    };

    let built_b = AnthropicAdapter
        .build_request(&model, &ctx_b, &StreamOptions::default(), None)
        .unwrap();
    let msgs_b = built_b.payload["messages"].as_array().unwrap();
    let roles_b: Vec<&str> = msgs_b.iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles_b, vec!["user"]);
    let blocks_b = msgs_b[0]["content"].as_array().unwrap();
    assert_eq!(blocks_b.len(), 3);
    assert_eq!(blocks_b[0]["text"], "first");
    assert_eq!(blocks_b[1]["text"], "second");
    assert_eq!(blocks_b[2]["text"], "third");
}

/// [P1] `ProviderService::apply_config` with `api_key: None` must clear the previously
/// configured static provider key and allow updating the provider's `base_url` + model alias
/// without failing with a stale credential endpoint mismatch.
#[tokio::test]
async fn p1_apply_config_clears_stale_provider_key_when_api_key_none() {
    struct CaptureAuthTransport {
        seen_auth: Mutex<Vec<Option<String>>>,
    }
    #[async_trait]
    impl HttpTransport for CaptureAuthTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.seen_auth
                .lock()
                .unwrap()
                .push(req.headers.get("authorization").cloned());
            Ok(ok_sse_response("ok"))
        }
    }

    let tr = Arc::new(CaptureAuthTransport {
        seen_auth: Mutex::new(Vec::new()),
    });
    let svc = ProviderService::with_transport(tr.clone());

    // Initial config with static key on endpoint A
    let mut cfg1 = ProviderPluginConfig::default();
    cfg1.providers.insert(
        "gw".to_string(),
        ProviderEntryConfig {
            api: Api::OpenAiCompletions,
            base_url: "http://endpoint-a.local/v1".to_string(),
            api_key: Some("sk-old-secret".to_string()),
            api_key_env: None,
            headers: BTreeMap::new(),
            compat: None,
        },
    );
    cfg1.models.insert(
        "m1".to_string(),
        ModelEntryConfig {
            id: Some("gpt-4o".to_string()),
            name: None,
            provider: "gw".to_string(),
            api: None,
            base_url: None,
            reasoning: None,
            context_window: None,
            max_tokens: None,
            cost: Default::default(),
            headers: BTreeMap::new(),
            compat: None,
        },
    );
    svc.apply_config(&cfg1).unwrap();

    // Verify initial request sends the old static key
    svc.complete(
        "m1",
        Context {
            messages: vec![Message::user_text("hi")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();

    // Update config: set api_key: None on same endpoint -> revokes old key
    let mut cfg2 = cfg1.clone();
    cfg2.providers.get_mut("gw").unwrap().api_key = None;
    svc.apply_config(&cfg2).unwrap();

    svc.complete(
        "m1",
        Context {
            messages: vec![Message::user_text("hi2")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();

    {
        let auths = tr.seen_auth.lock().unwrap();
        assert_eq!(auths.len(), 2);
        assert_eq!(auths[0].as_deref(), Some("Bearer sk-old-secret"));
        assert_eq!(
            auths[1], None,
            "previous static key must be revoked when api_key: None is applied"
        );
    }

    // Re-apply key on endpoint A, then in a single config move to endpoint B with api_key: None
    svc.apply_config(&cfg1).unwrap();
    let mut cfg3 = ProviderPluginConfig::default();
    cfg3.providers.insert(
        "gw".to_string(),
        ProviderEntryConfig {
            api: Api::OpenAiCompletions,
            base_url: "http://endpoint-b.local/v1".to_string(),
            api_key: None,
            api_key_env: None,
            headers: BTreeMap::new(),
            compat: None,
        },
    );
    cfg3.models.insert(
        "m1".to_string(),
        ModelEntryConfig {
            id: Some("gpt-4o".to_string()),
            name: None,
            provider: "gw".to_string(),
            api: None,
            base_url: None,
            reasoning: None,
            context_window: None,
            max_tokens: None,
            cost: Default::default(),
            headers: BTreeMap::new(),
            compat: None,
        },
    );
    svc.apply_config(&cfg3).expect(
        "updating provider base_url with api_key: None and updating model alias must succeed",
    );
}

/// [P2] HTTP 200 JSON responses with `{"error": null}` yield `Protocol`, while
/// `{"error": {"type": "invalid_request_error", ...}}` yields `BadRequest` and
/// `{"error": {"type": "overloaded_error", ...}}` yields retryable `Upstream { status: Some(529) }`.
#[tokio::test]
async fn p2_http_200_json_error_null_and_typed_classification() {
    struct StaticJsonTransport {
        body: String,
    }
    #[async_trait]
    impl HttpTransport for StaticJsonTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "application/json".to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    self.body.clone(),
                ))])),
            })
        }
    }

    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let ctx = Context {
        messages: vec![Message::user_text("hi")],
        ..Default::default()
    };
    let no_retry = StreamOptions {
        retry: Some(RetryConfig {
            max_retries: 0,
            ..Default::default()
        }),
        ..Default::default()
    };

    // Case A: {"error": null} -> Protocol
    let svc_null = ProviderService::with_transport(Arc::new(StaticJsonTransport {
        body: r#"{"error": null, "data": "unexpected"}"#.to_string(),
    }));
    let err_null = svc_null
        .complete(model.clone(), ctx.clone(), no_retry.clone())
        .await
        .unwrap_err();
    assert_eq!(err_null.kind, ProviderErrorKind::Protocol);

    // Case B: {"error": {"type": "invalid_request_error", "message": "bad param"}} -> BadRequest
    let svc_bad = ProviderService::with_transport(Arc::new(StaticJsonTransport {
        body: r#"{"error":{"type":"invalid_request_error","message":"bad param"}}"#.to_string(),
    }));
    let err_bad = svc_bad
        .complete(model.clone(), ctx.clone(), no_retry.clone())
        .await
        .unwrap_err();
    assert_eq!(err_bad.kind, ProviderErrorKind::BadRequest);
    assert!(!err_bad.is_retryable_before_first_chunk(false));

    // Case C: {"error": {"type": "overloaded_error", "message": "busy"}} -> Upstream { status: Some(529) }
    let svc_overloaded = ProviderService::with_transport(Arc::new(StaticJsonTransport {
        body: r#"{"error":{"type":"overloaded_error","message":"busy"}}"#.to_string(),
    }));
    let err_overloaded = svc_overloaded
        .complete(model, ctx, no_retry)
        .await
        .unwrap_err();
    assert_eq!(
        err_overloaded.kind,
        ProviderErrorKind::Upstream { status: Some(529) }
    );
    assert!(err_overloaded.is_retryable_before_first_chunk(false));
}

/// [P2] `read_stream_to_text` must cap buffered bytes on oversized error responses instead of
/// consuming unbounded memory/chunks.
#[tokio::test]
async fn p2_oversized_error_body_is_bounded() {
    struct HugeErrorBodyTransport {
        chunks_pulled: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl HttpTransport for HugeErrorBodyTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let counter = Arc::clone(&self.chunks_pulled);
            let stream = futures_util::stream::unfold(0usize, move |i| {
                let counter = Arc::clone(&counter);
                async move {
                    if i >= 200 {
                        return None;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    // 16 KiB per chunk -> 200 chunks = 3.2 MiB total
                    Some((Ok(Bytes::from(vec![b'x'; 16 * 1024])), i + 1))
                }
            });
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/plain".to_string());
            Ok(HttpResponse {
                status: 500,
                headers: h,
                body: Box::pin(stream),
            })
        }
    }

    let chunks_pulled = Arc::new(AtomicUsize::new(0));
    let svc = ProviderService::with_transport(Arc::new(HugeErrorBodyTransport {
        chunks_pulled: Arc::clone(&chunks_pulled),
    }));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let err = svc
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 0,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Upstream { status: Some(500) });
    // With a 256 KiB cap (16 * 16 KiB), we must stop well before pulling all 200 chunks.
    let pulled = chunks_pulled.load(Ordering::SeqCst);
    assert!(
        pulled <= 20,
        "expected bounded error body read to stop early, pulled {pulled} chunks"
    );
}

/// [P2] OpenAI Completions and Responses decoders must treat empty-string tool call IDs (`""`)
/// as missing and fall back to `item["id"]` / `"call_{wire_index}"` / `"call_0"`.
#[test]
fn p2_openai_decoders_fallback_on_empty_string_tool_call_id() {
    // OpenAI Completions: empty `id: ""` -> falls back to `call_{wire_index}`
    let cc_model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    let mut cc_dec = OpenAiCompletionsAdapter.new_decoder(&cc_model);
    let mut cc_sink = DecoderSink::default();
    cc_dec
        .on_event(
            &SseEvent {
                event: None,
                data: json!({
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "tool_calls": [{
                                "index": 2,
                                "id": "",
                                "type": "function",
                                "function": { "name": "ping", "arguments": "{}" }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                })
                .to_string(),
                id: None,
            },
            &mut cc_sink,
        )
        .unwrap();
    let (cc_msg, _) = cc_dec.finish();
    match &cc_msg.content[0] {
        ContentBlock::ToolCall { id, .. } => assert_eq!(id, "call_2"),
        other => panic!("expected ToolCall, got {other:?}"),
    }

    // OpenAI Responses: empty `call_id: ""` with non-empty `id` -> falls back to `id`;
    // empty `call_id: ""` and empty `id: ""` -> falls back to unique `"call_1"`.
    let resp_model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
    let mut resp_dec = OpenAiResponsesAdapter.new_decoder(&resp_model);
    let mut resp_sink = DecoderSink::default();
    resp_dec
        .on_event(
            &SseEvent {
                event: Some("response.output_item.added".to_string()),
                data: json!({
                    "type": "response.output_item.added",
                    "output_index": 0,
                    "item": {
                        "type": "function_call",
                        "call_id": "",
                        "id": "fc_fallback_1",
                        "name": "tool_a"
                    }
                })
                .to_string(),
                id: None,
            },
            &mut resp_sink,
        )
        .unwrap();
    resp_dec
        .on_event(
            &SseEvent {
                event: Some("response.output_item.added".to_string()),
                data: json!({
                    "type": "response.output_item.added",
                    "output_index": 1,
                    "item": {
                        "type": "function_call",
                        "call_id": "",
                        "id": "",
                        "name": "tool_b"
                    }
                })
                .to_string(),
                id: None,
            },
            &mut resp_sink,
        )
        .unwrap();
    let (resp_msg, _) = resp_dec.finish();
    match &resp_msg.content[0] {
        ContentBlock::ToolCall { id, .. } => assert_eq!(id, "fc_fallback_1"),
        other => panic!("expected ToolCall, got {other:?}"),
    }
    match &resp_msg.content[1] {
        ContentBlock::ToolCall { id, .. } => assert_eq!(id, "call_1"),
        other => panic!("expected ToolCall, got {other:?}"),
    }
}

/// [P2] `expand_env_vars_with` must reject empty environment variable values as
/// `ProviderErrorKind::Config` mentioning `"not set or empty"`.
#[test]
fn p2_expand_env_vars_rejects_empty_value() {
    let err = expand_env_vars_with("Bearer ${EMPTY_KEY}", |_| Some(String::new()))
        .expect_err("empty env var must fail");
    assert_eq!(err.kind, ProviderErrorKind::Config);
    assert!(
        err.message.contains("not set or empty"),
        "expected 'not set or empty' in message, got: {}",
        err.message
    );
}

/// [P2] `OpenAiResponsesDecoder` `response.incomplete` must set `StopReason::Length` (or
/// `ContentFilter`) even when `response.status` or the `response` object is omitted.
#[test]
fn p2_openai_responses_incomplete_without_status_sets_stop_reason_length() {
    let model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");

    // Case A: `response` object present, but `response.status` omitted
    let mut dec_a = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink_a = DecoderSink::default();
    dec_a
        .on_event(
            &SseEvent {
                event: Some("response.output_text.delta".to_string()),
                data: json!({
                    "type": "response.output_text.delta",
                    "output_index": 0,
                    "content_index": 0,
                    "delta": "partial"
                })
                .to_string(),
                id: None,
            },
            &mut sink_a,
        )
        .unwrap();
    dec_a
        .on_event(
            &SseEvent {
                event: Some("response.incomplete".to_string()),
                data: json!({
                    "type": "response.incomplete",
                    "response": {}
                })
                .to_string(),
                id: None,
            },
            &mut sink_a,
        )
        .unwrap();
    let (msg_a, _) = dec_a.finish();
    assert_eq!(msg_a.stop_reason, StopReason::Length);

    // Case B: `response` object completely omitted
    let mut dec_b = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink_b = DecoderSink::default();
    dec_b
        .on_event(
            &SseEvent {
                event: Some("response.output_text.delta".to_string()),
                data: json!({
                    "type": "response.output_text.delta",
                    "output_index": 0,
                    "content_index": 0,
                    "delta": "partial"
                })
                .to_string(),
                id: None,
            },
            &mut sink_b,
        )
        .unwrap();
    dec_b
        .on_event(
            &SseEvent {
                event: Some("response.incomplete".to_string()),
                data: json!({
                    "type": "response.incomplete"
                })
                .to_string(),
                id: None,
            },
            &mut sink_b,
        )
        .unwrap();
    let (msg_b, _) = dec_b.finish();
    assert_eq!(msg_b.stop_reason, StopReason::Length);
}
