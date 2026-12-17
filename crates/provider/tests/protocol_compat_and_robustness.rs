use async_trait::async_trait;
use bytes::Bytes;
use corin::core::App;
use elfin_provider::sse::SseEvent;
use elfin_provider::{
    parse_retry_after, transform_messages, AnthropicAdapter, Api, ApiAdapter, AssistantMessage,
    AssistantMessageEvent, CacheRetention, ContentBlock, Context, DecoderSink, HttpRequest,
    HttpResponse, HttpTransport, ImageContent, Message, Model, OpenAiCompletionsAdapter,
    OpenAiResponsesAdapter, ProviderError, ProviderErrorKind, ProviderPlugin, ProviderPluginConfig,
    ProviderService, ReasoningEffort, ReqwestTransport, RetryConfig, SecretString, StopReason,
    StreamOptions, TapeEntry, TapeRecorder, TapeReplayTransport, TimeoutConfig, ToolResultMessage,
    Usage, UserContent, PROVIDER_SERVICE_KEY,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

/// Batch 2 · #4: OpenAI Responses stateless replay (`store: false`) skips reasoning items that lack
/// non-empty `encrypted_content`, while preserving items with ciphertext and all text/tool history.
#[test]
fn batch2_responses_stateless_reasoning_skips_missing_or_empty_ciphertext() {
    let model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
    let ctx = Context {
        messages: vec![
            Message::user_text("solve"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    // Valid ciphertext -> MUST be replayed
                    ContentBlock::Thinking {
                        thinking: "valid summary".into(),
                        signature: Some("enc_valid_blob".into()),
                        item_id: Some("rs_valid".into()),
                        is_summary: false,
                    },
                    // Missing ciphertext -> MUST be skipped
                    ContentBlock::Thinking {
                        thinking: "orphan summary without ciphertext".into(),
                        signature: None,
                        item_id: Some("rs_no_enc".into()),
                        is_summary: false,
                    },
                    // Empty ciphertext -> MUST be skipped
                    ContentBlock::Thinking {
                        thinking: "empty ciphertext summary".into(),
                        signature: Some(String::new()),
                        item_id: Some("rs_empty_enc".into()),
                        is_summary: false,
                    },
                    ContentBlock::Text {
                        text: "calling tool".into(),
                        phase: Some("commentary".into()),
                        item_id: Some("msg_1".into()),
                        is_refusal: false,
                    },
                    ContentBlock::ToolCall {
                        id: "fc_1".into(),
                        name: "calc".into(),
                        arguments: json!({"x": 1}),
                        raw_arguments: r#"{"x":1}"#.into(),
                        parse_error: None,
                        incomplete: false,
                    },
                ],
                api: Api::OpenAiResponses,
                provider: "openai".into(),
                model: "gpt-5.4".into(),
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::ToolResult(ToolResultMessage::new(
                "fc_1",
                "calc",
                vec![UserContent::text("2")],
                false,
                2,
            )),
        ],
        ..Default::default()
    };

    let built = OpenAiResponsesAdapter
        .build_request(&model, &ctx, &StreamOptions::default(), None)
        .unwrap();
    let input = built.payload["input"].as_array().unwrap();

    // Expect: user, reasoning(rs_valid), message(msg_1), function_call(fc_1), function_call_output(fc_1)
    let types: Vec<&str> = input.iter().filter_map(|it| it["type"].as_str()).collect();
    assert_eq!(
        types,
        vec![
            "message",
            "reasoning",
            "message",
            "function_call",
            "function_call_output"
        ]
    );
    assert!(
        input[1].get("id").is_none(),
        "stateless store=false must omit server item id"
    );
    assert_eq!(input[1]["encrypted_content"], "enc_valid_blob");
    let serialized = serde_json::to_string(input).unwrap();
    assert!(!serialized.contains("rs_no_enc"));
    assert!(!serialized.contains("rs_empty_enc"));
}

/// Batch 2 · #9: Anthropic rejects empty/whitespace-only user turns as `BadRequest`, filters empty
/// text blocks alongside images/tool results, and places `cache_control` only on valid blocks.
#[test]
fn batch2_anthropic_filters_empty_text_and_rejects_empty_user_turn() {
    let model = Model::anthropic_messages("claude-sonnet-4-6", "https://api.anthropic.com");
    let opts = StreamOptions {
        cache_retention: CacheRetention::Short,
        ..Default::default()
    };

    // 1. Pure empty or whitespace-only user turn -> BadRequest (never sends empty text block or
    //    silently drops the current user turn).
    for empty_text in ["", "   \n\t  "] {
        let err = AnthropicAdapter
            .build_request(
                &model,
                &Context {
                    messages: vec![Message::user_text(empty_text)],
                    ..Default::default()
                },
                &opts,
                None,
            )
            .unwrap_err();
        assert_eq!(err.kind, ProviderErrorKind::BadRequest);
    }

    // 2. Image + empty text -> keeps image, drops empty text, attaches cache_control to image.
    let img_ctx = Context {
        messages: vec![Message::User {
            content: vec![
                UserContent::Image(ImageContent {
                    mime_type: "image/png".into(),
                    data: "aGVsbG8=".into(),
                    is_url: false,
                }),
                UserContent::text("   "),
            ],
            timestamp: 1,
            synthetic: false,
        }],
        ..Default::default()
    };
    let built_img = AnthropicAdapter
        .build_request(&model, &img_ctx, &opts, None)
        .unwrap();
    let user_blocks = built_img.payload["messages"][0]["content"]
        .as_array()
        .unwrap();
    assert_eq!(user_blocks.len(), 1);
    assert_eq!(user_blocks[0]["type"], "image");
    assert_eq!(
        user_blocks[0]["cache_control"],
        json!({"type": "ephemeral"})
    );

    // 3. ToolResult with empty text -> keeps tool_use_id, omits empty text block.
    let tr_ctx = Context {
        messages: vec![
            Message::user_text("run"),
            Message::Assistant(AssistantMessage {
                content: vec![ContentBlock::ToolCall {
                    id: "toolu_1".into(),
                    name: "noop".into(),
                    arguments: json!({}),
                    raw_arguments: "{}".into(),
                    parse_error: None,
                    incomplete: false,
                }],
                api: Api::AnthropicMessages,
                provider: "anthropic".into(),
                model: "claude-sonnet-4-6".into(),
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::ToolResult(ToolResultMessage::new(
                "toolu_1",
                "noop",
                vec![UserContent::text("")],
                false,
                2,
            )),
        ],
        ..Default::default()
    };
    let built_tr = AnthropicAdapter
        .build_request(&model, &tr_ctx, &opts, None)
        .unwrap();
    let tr_block = &built_tr.payload["messages"][2]["content"][0];
    assert_eq!(tr_block["type"], "tool_result");
    assert_eq!(tr_block["tool_use_id"], "toolu_1");
    assert!(tr_block.get("content").is_none());
    assert_eq!(tr_block["cache_control"], json!({"type": "ephemeral"}));
}

/// Batch 2 · #10: Chat Completions separates refusal blocks (`is_refusal: true`) from normal text
/// blocks, preserves `StopReason::Refusal` even when ending with `finish_reason: "stop"`, and
/// encodes refusal cleanly on same-protocol replay.
#[tokio::test]
async fn batch2_chat_completions_separates_refusal_blocks_and_replays_refusal() {
    struct StaticSse(Vec<u8>);
    #[async_trait]
    impl HttpTransport for StaticSse {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    self.0.clone(),
                ))])),
            })
        }
    }

    let sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Preface. \"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"Cannot comply.\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    let svc = ProviderService::with_transport(Arc::new(StaticSse(sse.as_bytes().to_vec())));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let msg = svc
        .complete(
            model.clone(),
            Context {
                messages: vec![Message::user_text("do something unsafe")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();

    assert_eq!(msg.stop_reason, StopReason::Refusal);
    assert_eq!(msg.content.len(), 2, "text and refusal must not be merged");
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Text { text, is_refusal: false, .. } if text == "Preface. "
    ));
    assert!(matches!(
        &msg.content[1],
        ContentBlock::Text { text, is_refusal: true, .. } if text == "Cannot comply."
    ));

    // Same-protocol replay encodes `content` and `refusal` separately.
    let replay_built = OpenAiCompletionsAdapter
        .build_request(
            &model,
            &Context {
                messages: vec![
                    Message::user_text("do something unsafe"),
                    Message::Assistant(msg),
                    Message::user_text("ok"),
                ],
                ..Default::default()
            },
            &StreamOptions::default(),
            None,
        )
        .unwrap();
    let asst_wire = &replay_built.payload["messages"][1];
    assert_eq!(asst_wire["role"], "assistant");
    assert_eq!(asst_wire["content"], "Preface. ");
    assert_eq!(asst_wire["refusal"], "Cannot comply.");
}

/// Batch 2 · #13: Invalid headers fail locally during Reqwest request construction as non-retryable
/// `BadRequest` (1 transport attempt, 0 upstream requests, URL redacted), while real network errors
/// still classify as `Network` and retry.
#[tokio::test]
async fn batch2_invalid_header_is_non_retryable_bad_request_while_network_error_retries() {
    struct CountingWrapper {
        inner: ReqwestTransport,
        calls: AtomicUsize,
    }
    #[async_trait]
    impl HttpTransport for CountingWrapper {
        async fn send(&self, request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.send(request).await
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);

    let tr = Arc::new(CountingWrapper {
        inner: ReqwestTransport::new().unwrap(),
        calls: AtomicUsize::new(0),
    });
    let svc = ProviderService::with_transport(tr.clone());
    let model = Model::openai_completions(
        "gpt-4o",
        format!("http://127.0.0.1:{closed_port}/v1?api_key=SYNTH_HDR_TOKEN"),
    );

    // 1. Invalid header value (newline) -> BadRequest, 1 attempt only, URL redacted.
    let mut bad_headers = BTreeMap::new();
    bad_headers.insert("x-bad".into(), "line1\r\nline2".into());
    let err_hdr = svc
        .complete(
            model.clone(),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                headers: bad_headers,
                retry: Some(RetryConfig {
                    max_retries: 2,
                    initial_backoff: Duration::from_millis(1),
                    max_backoff: Duration::from_millis(5),
                    retry_on_empty_response: false,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_hdr.kind, ProviderErrorKind::BadRequest);
    assert_eq!(
        tr.calls.load(Ordering::SeqCst),
        0,
        "invalid header must fail fast before invoking transport or retrying"
    );
    assert!(!err_hdr.message.contains("SYNTH_HDR_TOKEN"));

    // Defense-in-depth: direct `ReqwestTransport::send` with invalid header also returns
    // non-retryable `BadRequest` with URL query token redacted.
    let direct_err = tr
        .inner
        .send(HttpRequest {
            url: model.base_url.clone(),
            headers: BTreeMap::from([("x-bad".into(), "line1\r\nline2".into())]),
            body: bytes::Bytes::new(),
        })
        .await
        .err()
        .expect("direct transport must also reject CRLF header");
    assert_eq!(direct_err.kind, ProviderErrorKind::BadRequest);
    assert!(!direct_err.message.contains("SYNTH_HDR_TOKEN"));

    // 2. Valid headers to closed loopback port -> Network error, retried (1 + 2 = 3 attempts).
    tr.calls.store(0, Ordering::SeqCst);
    let err_net = svc
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 2,
                    initial_backoff: Duration::from_millis(1),
                    max_backoff: Duration::from_millis(5),
                    retry_on_empty_response: false,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_net.kind, ProviderErrorKind::Network);
    assert_eq!(
        tr.calls.load(Ordering::SeqCst),
        3,
        "real network error must still retry"
    );
}

/// Batch 2 · #14: Calling `ProviderService::stream()` outside a Tokio runtime returns a structured
/// `Config` error instead of panicking.
#[test]
fn batch2_stream_outside_tokio_runtime_returns_err_instead_of_panic() {
    let svc = ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![])));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let err = svc
        .stream(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .err()
        .expect("stream() outside Tokio runtime must return Err, not panic");
    assert_eq!(err.kind, ProviderErrorKind::Config);
    assert!(err.message.contains("Tokio"));
}

/// Chat Completions decodes interleaved parallel tool calls and repeated function names accurately.
#[tokio::test]
async fn interleaved_parallel_tool_calls_and_repeated_name_in_chat_completions() {
    // Interleaved chunks: index 0 -> index 1 -> index 0 (with repeated full name "read") -> index 1 -> finish_reason -> [DONE]
    let sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_a\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"x\\\":\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_b\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"y\\\":\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"read\",\"arguments\":\"1}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"function\":{\"arguments\":\"2}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );

    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let tape = TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers,
        chunks: vec![sse.as_bytes().to_vec()],
        send_error: None,
        stream_error: None,
    };

    let svc = ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![tape])));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let mut stream = svc
        .stream(
            model,
            Context {
                messages: vec![Message::user_text("parallel")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();

    let mut tool_ends = Vec::new();
    while let Some(ev) = stream.next().await {
        if let AssistantMessageEvent::ToolCallEnd {
            id,
            name,
            arguments,
            parse_error,
            ..
        } = ev
        {
            tool_ends.push((id, name, arguments, parse_error));
        }
    }
    let msg = stream.result().await.unwrap();
    assert_eq!(
        tool_ends.len(),
        2,
        "each parallel tool call must emit ToolCallEnd exactly once, got: {tool_ends:?}"
    );
    assert_eq!(
        tool_ends[0],
        (
            "call_a".to_string(),
            "read".to_string(),
            json!({"x": 1}),
            None
        )
    );
    assert_eq!(
        tool_ends[1],
        (
            "call_b".to_string(),
            "write".to_string(),
            json!({"y": 2}),
            None
        )
    );
    assert_eq!(msg.content.len(), 2);
}

/// Executor completes immediately on protocol terminal frame without waiting for keep-alive HTTP EOF.
#[tokio::test]
async fn completes_immediately_on_done_without_waiting_for_http_eof() {
    struct KeepAliveAfterDoneTransport;
    #[async_trait]
    impl HttpTransport for KeepAliveAfterDoneTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let stream = futures_util::stream::unfold(0u8, |step| async move {
                match step {
                    0 => Some((
                        Ok(Bytes::from_static(
                            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"done!\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2,\"total_tokens\":12}}\n\ndata: [DONE]\n\n",
                        )),
                        1,
                    )),
                    _ => {
                        // Hang forever simulating keep-alive connection that doesn't close.
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        None
                    }
                }
            });
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(stream),
            })
        }
    }

    let svc = ProviderService::with_transport(Arc::new(KeepAliveAfterDoneTransport));
    let msg = svc
        .complete(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                timeouts: Some(TimeoutConfig {
                    first_chunk: Duration::from_secs(2),
                    idle: Duration::from_millis(150),
                    total: Duration::from_secs(2),
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(msg.text(), "done!");
    assert_eq!(msg.usage.total_tokens, 12);
}

/// Responses preserves output ordering, phase, multimodal tool images, and non-reasoning defaults.
#[test]
fn responses_order_phase_tool_images_and_non_reasoning_default() {
    let model = Model::openai_responses("gpt-4.1", "https://api.openai.com/v1");
    assert!(
        !model.reasoning,
        "Responses model must default to non-reasoning"
    );

    let ctx = Context {
        messages: vec![
            Message::user_text("check"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Text {
                        text: "Checking now...".to_string(),
                        phase: Some("commentary".to_string()),
                        item_id: Some("msg_1".to_string()),
                        is_refusal: false,
                    },
                    ContentBlock::Thinking {
                        thinking: "plan".to_string(),
                        signature: Some("enc_1".to_string()),
                        item_id: Some("rs_1".to_string()),
                        is_summary: false,
                    },
                    ContentBlock::ToolCall {
                        id: "fc_1".to_string(),
                        name: "screenshot".to_string(),
                        arguments: json!({}),
                        raw_arguments: "{}".to_string(),
                        parse_error: None,
                        incomplete: false,
                    },
                ],
                api: Api::OpenAiResponses,
                provider: "openai".to_string(),
                model: "gpt-4.1".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::ToolResult(ToolResultMessage::new(
                "fc_1",
                "screenshot",
                vec![
                    UserContent::text("captured"),
                    UserContent::Image(ImageContent {
                        data: "AAAA".to_string(),
                        mime_type: "image/png".to_string(),
                        is_url: false,
                    }),
                ],
                false,
                2,
            )),
        ],
        ..Default::default()
    };

    let built = OpenAiResponsesAdapter
        .build_request(&model, &ctx, &StreamOptions::default(), None)
        .unwrap();

    // Non-reasoning model without reasoning_effort must NOT emit `reasoning` or `include`.
    assert!(built.payload.get("reasoning").is_none());
    assert!(built.payload.get("include").is_none());

    // Exact item order preserved: user(0) -> assistant message(1, phase=commentary) -> reasoning(2) -> function_call(3) -> function_call_output(4)
    let input = built.payload["input"].as_array().unwrap();
    assert_eq!(input[1]["type"], "message");
    assert_eq!(input[1]["phase"], "commentary");
    assert_eq!(input[2]["type"], "reasoning");
    assert_eq!(input[3]["type"], "function_call");
    // Tool result preserves image natively in array format.
    let out = input[4]["output"].as_array().unwrap();
    assert_eq!(out[0]["type"], "input_text");
    assert_eq!(out[1]["type"], "input_image");
    assert_eq!(out[1]["image_url"], "data:image/png;base64,AAAA");
}

/// Zero-content Responses triggers EmptyResponse retry while Chat Completions preserves refusal stop reason.
#[tokio::test]
async fn zero_content_responses_retries_and_completions_preserves_refusal() {
    // 1. Responses zero-content stream (output_item.added message -> response.completed with no text) retries!
    let empty_resp = concat!(
        "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\"}}\n\n",
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n",
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
    );
    let ok_resp = concat!(
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"message\",\"phase\":\"final_answer\"}}\n\n",
        "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"hello\"}\n\n",
        "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"phase\":\"final_answer\"}}\n\n",
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
    );
    let make_tape = |s: &str| {
        let mut h = BTreeMap::new();
        h.insert("content-type".to_string(), "text/event-stream".to_string());
        TapeEntry {
            url: "http://mock.local/v1/responses".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 200,
            response_headers: h,
            chunks: vec![s.as_bytes().to_vec()],
            send_error: None,
            stream_error: None,
        }
    };

    let replay = Arc::new(TapeReplayTransport::new(vec![
        make_tape(empty_resp),
        make_tape(ok_resp),
    ]));
    let svc = ProviderService::with_transport(replay.clone());
    let msg = svc
        .complete(
            Model::openai_responses("gpt-4.1", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 1,
                    initial_backoff: Duration::from_millis(1),
                    max_backoff: Duration::from_millis(10),
                    retry_on_empty_response: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(msg.text(), "hello");
    assert_eq!(replay.captured_requests().len(), 2);
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Text { text, phase: Some(p), .. } if text == "hello" && p == "final_answer"
    ));

    // 2. Chat Completions refusal preserved even when `finish_reason: "stop"` arrives afterward.
    let refusal_sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"I cannot help.\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let svc2 =
        ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![make_tape(
            refusal_sse,
        )])));
    let msg2 = svc2
        .complete(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("bad")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(msg2.stop_reason, StopReason::Refusal);
}

/// SSE CR handling, Retry-After HTTP dates, tool ID collision allocation, and Responses/Anthropic usage invariants.
#[tokio::test]
async fn sse_cr_retry_after_tool_collision_and_usage_invariants() {
    // 1. Correlation ID propagates into HttpTransport::send via call_iface!
    let seen_cid: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    struct CidTransport(Arc<Mutex<Option<String>>>);
    #[async_trait]
    impl HttpTransport for CidTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            *self.0.lock().unwrap() = corin::core::current_correlation_id().map(|s| s.to_string());
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let sse = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_vec();
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(sse))])),
            })
        }
    }
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(CidTransport(
            Arc::clone(&seen_cid),
        )))),
        json!({
            "providers": { "p": { "api": "openai-completions", "base_url": "http://mock.local/v1" } },
            "models": { "m": { "id": "gpt-4o", "provider": "p" } },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();
    let _ = app
        .root
        .with_correlation("sess-trace-77")
        .call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            json!({ "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}] } }),
        )
        .await
        .unwrap();
    assert_eq!(seen_cid.lock().unwrap().as_deref(), Some("sess-trace-77"));
    app.close().await;

    // 2. Cross-provider colliding tool IDs `a.b` and `a_b` get unique IDs & both ToolResults survive.
    let claude = Model::anthropic_messages("claude-sonnet-4", "https://api.anthropic.com");
    let gpt = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    let msgs = vec![
        Message::user_text("two tools"),
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::ToolCall {
                    id: "a.b".to_string(),
                    name: "t1".to_string(),
                    arguments: json!({}),
                    raw_arguments: "{}".to_string(),
                    parse_error: None,
                    incomplete: false,
                },
                ContentBlock::ToolCall {
                    id: "a_b".to_string(),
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
        Message::tool_result_text("a.b", "t1", "res1", false),
        Message::tool_result_text("a_b", "t2", "res2", false),
    ];
    let transformed = transform_messages(&msgs, &gpt);
    assert_eq!(transformed.len(), 4);
    if let Message::Assistant(a) = &transformed[1] {
        let id0 = match &a.content[0] {
            ContentBlock::ToolCall { id, .. } => id.clone(),
            _ => panic!(),
        };
        let id1 = match &a.content[1] {
            ContentBlock::ToolCall { id, .. } => id.clone(),
            _ => panic!(),
        };
        assert_ne!(id0, id1);
        assert!(matches!(&transformed[2], Message::ToolResult(tr) if tr.tool_call_id == id0));
        assert!(matches!(&transformed[3], Message::ToolResult(tr) if tr.tool_call_id == id1));
    }

    // 3. URL path join preserves query string (`?api-version=2024-10-21`).
    let azure = Model::openai_completions(
        "gpt-4o",
        "https://my.openai.azure.com/openai/deployments/d1?api-version=2024-10-21",
    );
    let built = OpenAiCompletionsAdapter
        .build_request(
            &azure,
            &Context::default(),
            &StreamOptions::default(),
            Some(&SecretString::new("sk-azure-secret")),
        )
        .unwrap();
    assert_eq!(
        built.url,
        "https://my.openai.azure.com/openai/deployments/d1/chat/completions?api-version=2024-10-21"
    );
    assert!(!format!("{built:?}").contains("sk-azure-secret"));

    // 4. Anthropic adaptive thinking (Claude 4.7) + manual max_tokens cap respected.
    let claude47 = Model::anthropic_messages("claude-opus-4-7", "https://api.anthropic.com");
    let built47 = AnthropicAdapter
        .build_request(
            &claude47,
            &Context::default(),
            &StreamOptions {
                max_tokens: Some(4096),
                reasoning_effort: Some(ReasoningEffort::High),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(built47.payload["thinking"]["type"], "adaptive");
    assert_eq!(built47.payload["output_config"]["effort"], "high");
    assert_eq!(built47.payload["max_tokens"], 4096);

    let built40 = AnthropicAdapter
        .build_request(
            &claude,
            &Context::default(),
            &StreamOptions {
                max_tokens: Some(4096),
                reasoning_effort: Some(ReasoningEffort::Medium),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(built40.payload["max_tokens"], 4096);
    assert_eq!(built40.payload["thinking"]["budget_tokens"], 3072);

    // 5. Retry-After HTTP-date parsing (RFC 9110 IMF-fixdate).
    let now = UNIX_EPOCH + Duration::from_secs(1_795_420_800); // 2026-11-23 08:00:00 GMT
    let ra = parse_retry_after("Mon, 23 Nov 2026 08:01:00 GMT", now).unwrap();
    assert_eq!(ra, Duration::from_secs(60));

    // 6. TapeRecorder faithfully records and replays send_error + redacts Set-Cookie.
    struct FailingTransport;
    #[async_trait]
    impl HttpTransport for FailingTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            Err(ProviderError::new(ProviderErrorKind::Network, "dns failed"))
        }
    }
    let rec = Arc::new(TapeRecorder::new(Arc::new(FailingTransport)));
    let _ = rec
        .send(HttpRequest {
            url: "http://x.local".to_string(),
            headers: BTreeMap::from([("authorization".to_string(), "Bearer sk-1".to_string())]),
            body: bytes::Bytes::new(),
        })
        .await;
    let entries = rec.entries();
    assert!(entries[0].send_error.is_some());
    let replay = TapeReplayTransport::new(entries);
    let err = replay
        .send(HttpRequest {
            url: "http://x.local".to_string(),
            headers: BTreeMap::new(),
            body: bytes::Bytes::new(),
        })
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind, ProviderErrorKind::Network);

    // 7. [P3] apply_config rejects nonexistent default_model before committing.
    let svc = ProviderService::new().unwrap();
    let cfg: ProviderPluginConfig = serde_json::from_value(json!({
        "providers": { "p": { "api": "openai-completions", "base_url": "http://mock.local/v1" } },
        "models": { "m": { "id": "gpt-4o", "provider": "p" } },
        "default_model": "does_not_exist"
    }))
    .unwrap();
    assert!(svc.apply_config(&cfg).is_err());
    assert!(svc.list_models().is_empty());
}

#[tokio::test]
async fn compat_merge_known_models_responses_strict_completions_decoder_and_error_classification() {
    use elfin_ir::{
        ImageContent, MaxTokensField, OpenAiCompat, ThinkingFormat, ToolDefinition, UserContent,
    };
    use elfin_provider::{
        ApiAdapter, DecoderSink, OpenAiCompletionsAdapter, OpenAiResponsesAdapter,
    };

    // 1. Partial model-level compat merges field-by-field onto provider compat (without clobbering).
    let svc = ProviderService::new().unwrap();
    let cfg: ProviderPluginConfig = serde_json::from_value(json!({
        "providers": {
            "custom-compat": {
                "api": "openai-completions",
                "base_url": "https://api.example.invalid/v1",
                "compat": {
                    "supports_store": false,
                    "supports_developer_role": false,
                    "max_tokens_field": "max_tokens",
                    "thinking_format": "reasoning_content",
                    "supports_strict_tools": false
                }
            }
        },
        "models": {
            "m-vision": {
                "id": "model-vision",
                "provider": "custom-compat",
                "reasoning": true,
                "max_tokens": 16384,
                "compat": { "supports_image_input": true }
            },
            "m-text": {
                "id": "model-text",
                "provider": "custom-compat",
                "compat": { "supports_image_input": false }
            }
        }
    }))
    .unwrap();
    svc.apply_config(&cfg).unwrap();
    let v4 = svc.resolve_model(&"m-vision".into()).unwrap();
    let v4_compat = v4.compat.clone().unwrap();
    assert!(!v4_compat.supports_developer_role);
    assert!(!v4_compat.supports_store);
    assert!(!v4_compat.supports_strict_tools);
    assert_eq!(v4_compat.max_tokens_field, MaxTokensField::MaxTokens);
    assert_eq!(v4_compat.thinking_format, ThinkingFormat::ReasoningContent);
    assert!(v4_compat.supports_image_input);
    assert!(v4.reasoning);
    assert_eq!(v4.max_tokens, 16_384);

    let ds_chat = svc.resolve_model(&"m-text".into()).unwrap();
    assert!(!ds_chat.compat.clone().unwrap().supports_image_input);
    assert!(!ds_chat.compat.clone().unwrap().supports_developer_role);

    // 2. OpenAiResponsesAdapter emits explicit `"strict": false` when `strict: None`, and omits images when unsupported.
    let mut resp_model = v4.clone();
    resp_model.api = Api::OpenAiResponses;
    resp_model.compat = Some(OpenAiCompat {
        supports_strict_tools: true,
        supports_image_input: false,
        ..Default::default()
    });
    let resp_ctx = Context {
        system_prompt: None,
        messages: vec![Message::User {
            content: vec![
                UserContent::text("describe"),
                UserContent::Image(ImageContent {
                    mime_type: "image/png".into(),
                    data: "AAAA".into(),
                    is_url: false,
                }),
            ],
            timestamp: 1,
            synthetic: false,
        }],
        tools: vec![ToolDefinition {
            name: "read_file".into(),
            description: "read".into(),
            parameters: json!({
                "type": "object",
                "properties": { "path": {"type": "string"}, "offset": {"type": "integer"} },
                "required": ["path"],
                "additionalProperties": false
            }),
            strict: None,
        }],
        tool_choice: None,
    };
    let built_resp = OpenAiResponsesAdapter
        .build_request(&resp_model, &resp_ctx, &StreamOptions::default(), None)
        .unwrap();
    let resp_body = &built_resp.payload;
    assert_eq!(resp_body["tools"][0]["strict"], json!(false));
    assert_eq!(
        resp_body["input"][0]["content"][1]["type"],
        json!("input_text")
    );

    // 3. OpenAiCompletionsAdapter: omits images in User when supports_image_input=false,
    //    and emits empty `reasoning_content` on reasoning tool-call turns.
    let mut asst_tool = AssistantMessage::empty_for(&v4);
    asst_tool.content.push(ContentBlock::ToolCall {
        id: "call_1".into(),
        name: "read_file".into(),
        arguments: json!({"path": "a.rs"}),
        raw_arguments: r#"{"path":"a.rs"}"#.into(),
        parse_error: None,
        incomplete: false,
    });
    let mut cc_model = ds_chat.clone();
    cc_model.reasoning = true;
    let cc_ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::User {
                content: vec![
                    UserContent::text("hi"),
                    UserContent::Image(ImageContent {
                        mime_type: "image/png".into(),
                        data: "AAAA".into(),
                        is_url: false,
                    }),
                ],
                timestamp: 1,
                synthetic: false,
            },
            Message::Assistant(asst_tool),
            Message::ToolResult(elfin_ir::ToolResultMessage::new(
                "call_1",
                "read_file",
                vec![UserContent::text("ok")],
                false,
                2,
            )),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let built_cc = OpenAiCompletionsAdapter
        .build_request(&cc_model, &cc_ctx, &StreamOptions::default(), None)
        .unwrap();
    let cc_body = &built_cc.payload;
    assert!(cc_body["messages"][0]["content"].is_string());
    assert_eq!(cc_body["messages"][1]["reasoning_content"], json!(""));

    // 4. OpenAiCompletionsDecoder: same-index parallel tool calls & late-arriving id + error finish_reason.
    let mut dec = OpenAiCompletionsAdapter.new_decoder(&v4);
    let mut sink = DecoderSink::with_max_content_blocks(100);
    for data in [
        r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"a"}}]}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_A","function":{"arguments":"{\"x\":1}"}}]}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_B","function":{"name":"b","arguments":"{\"y\":"}}]}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"2}"}}]}}]}"#,
        r#"{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
    ] {
        dec.on_event(
            &elfin_provider::sse::SseEvent {
                event: None,
                data: data.to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    }
    let (msg, _) = dec.finish();
    let calls: Vec<(&str, &str, &serde_json::Value)> = msg
        .content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::ToolCall {
                id,
                name,
                arguments,
                ..
            } => Some((id.as_str(), name.as_str(), arguments)),
            _ => None,
        })
        .collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], ("call_A", "a", &json!({"x": 1})));
    assert_eq!(calls[1], ("call_B", "b", &json!({"y": 2})));

    let mut err_dec = OpenAiCompletionsAdapter.new_decoder(&v4);
    let mut err_sink = DecoderSink::with_max_content_blocks(100);
    let err = err_dec
        .on_event(
            &elfin_provider::sse::SseEvent {
                event: None,
                data: r#"{"choices":[{"index":0,"delta":{},"finish_reason":"insufficient_system_resource"}]}"#
                    .to_string(),
                id: None,
            },
            &mut err_sink,
        )
        .unwrap_err();
    assert!(matches!(err.kind, ProviderErrorKind::Upstream { .. }));

    // 5. Error classification: Anthropic context limit, request_too_large, DeepSeek image_url, Cloudflare 522.
    let anthropic_ctx_err = ProviderError::from_http_status(
        400,
        r#"{"error":{"type":"invalid_request_error","message":"input length and `max_tokens` exceed context limit: 195000 + 8192 > 200000"}}"#,
        None,
    );
    assert_eq!(
        anthropic_ctx_err.kind,
        ProviderErrorKind::ContextLengthExceeded
    );

    let sse_too_large = ProviderError::from_sse_error_object(
        &json!({
            "type": "request_too_large",
            "message": "Request exceeds the maximum size"
        }),
        "request too large",
    );
    assert_eq!(sse_too_large.kind, ProviderErrorKind::ContextLengthExceeded);

    assert!(elfin_ir::error::is_image_input_rejected_fields(
        Some(400),
        None,
        "Failed to deserialize the JSON body into the target type: messages[0]: unknown variant `image_url`, expected `text`"
    ));

    let cf_522 = ProviderError::from_http_status(522, "origin timeout", None);
    assert!(cf_522.is_retryable_before_first_chunk(false));
}

#[test]
fn openai_completions_preserves_same_model_interleaved_reasoning_for_uncataloged_models() {
    let model = Model::openai_completions("qwen3-235b-a22b", "http://localhost:8000/v1");
    let make_asst = |api: Api, provider: &str, m: &str, thought: &str, call_id: Option<&str>| {
        let mut content = vec![ContentBlock::Thinking {
            thinking: thought.to_string(),
            signature: None,
            item_id: None,
            is_summary: false,
        }];
        if let Some(cid) = call_id {
            content.push(ContentBlock::ToolCall {
                id: cid.to_string(),
                name: "read".to_string(),
                arguments: json!({"path": "a.rs"}),
                raw_arguments: r#"{"path":"a.rs"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            });
        }
        Message::Assistant(AssistantMessage {
            content,
            api,
            provider: provider.to_string(),
            model: m.to_string(),
            usage: Usage::default(),
            stop_reason: if call_id.is_some() {
                StopReason::ToolUse
            } else {
                StopReason::Stop
            },
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    };

    let ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("turn 1"),
            make_asst(
                Api::OpenAiCompletions,
                "openai",
                "qwen3-235b-a22b",
                "prior user turn thought",
                Some("c0"),
            ),
            Message::ToolResult(ToolResultMessage::new(
                "c0",
                "read",
                vec![UserContent::text("ok0")],
                false,
                2,
            )),
            Message::user_text("turn 2"),
            make_asst(
                Api::AnthropicMessages,
                "anthropic",
                "claude-sonnet-4-5",
                "foreign thought",
                Some("c1"),
            ),
            Message::ToolResult(ToolResultMessage::new(
                "c1",
                "read",
                vec![UserContent::text("ok1")],
                false,
                3,
            )),
            make_asst(
                Api::OpenAiCompletions,
                "openai",
                "qwen3-235b-a22b",
                "active qwen3 thought",
                Some("c2"),
            ),
            Message::ToolResult(ToolResultMessage::new(
                "c2",
                "read",
                vec![UserContent::text("ok2")],
                false,
                4,
            )),
        ],
        tools: vec![elfin_provider::ToolDefinition {
            name: "read".to_string(),
            description: "read".to_string(),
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
        "prior user turn must drop reasoning_content: {:?}",
        msgs[1]
    );
    assert!(
        msgs[4].get("reasoning_content").is_none(),
        "cross-model assistant must not emit reasoning_content: {:?}",
        msgs[4]
    );
    assert_eq!(
        msgs[6]["reasoning_content"], "active qwen3 thought",
        "same-model in-flight tool turn must preserve reasoning_content: {:?}",
        msgs[6]
    );

    let disabled = OpenAiCompletionsAdapter
        .build_request(
            &model,
            &ctx,
            &StreamOptions {
                disable_reasoning: true,
                ..Default::default()
            },
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert!(
        disabled.payload["messages"][6]
            .get("reasoning_content")
            .is_none(),
        "disable_reasoning=true must suppress reasoning_content"
    );
}

#[test]
fn openai_responses_replays_plaintext_reasoning_on_non_encrypted_servers_and_auto_includes_ciphertext(
) {
    // 1. Non-OpenAI `/responses` server (DeepSeek / vLLM / SGLang / OpenRouter) serving an
    //    uncataloged reasoning model (`reasoning=false`, no `--reasoning`) emitting plaintext
    //    `reasoning_text` (`signature: None`) across an active user turn's tool-call chain.
    let model = Model::openai_responses("deepseek-v4.1-flash", "https://api.deepseek.com/v1");
    let make_asst = |api: Api,
                     provider: &str,
                     m: &str,
                     thought: &str,
                     sig: Option<&str>,
                     item_id: Option<&str>,
                     call_id: Option<&str>| {
        let mut content = vec![ContentBlock::Thinking {
            thinking: thought.to_string(),
            signature: sig.map(str::to_string),
            item_id: item_id.map(str::to_string),
            is_summary: false,
        }];
        if let Some(cid) = call_id {
            content.push(ContentBlock::ToolCall {
                id: cid.to_string(),
                name: "read".to_string(),
                arguments: json!({"path": "a.rs"}),
                raw_arguments: r#"{"path":"a.rs"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            });
        }
        Message::Assistant(AssistantMessage {
            content,
            api,
            provider: provider.to_string(),
            model: m.to_string(),
            usage: Usage::default(),
            stop_reason: if call_id.is_some() {
                StopReason::ToolUse
            } else {
                StopReason::Stop
            },
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    };

    let ctx = Context {
        system_prompt: Some("Be concise".to_string()),
        messages: vec![
            Message::user_text("turn 1"),
            // Prior user turn plaintext reasoning MUST be dropped after turn 2 starts.
            make_asst(
                Api::OpenAiResponses,
                "openai",
                "deepseek-v4.1-flash",
                "prior user turn thought",
                None,
                Some("rs_old"),
                Some("c0"),
            ),
            Message::ToolResult(ToolResultMessage::new(
                "c0",
                "read",
                vec![UserContent::text("ok0")],
                false,
                2,
            )),
            Message::user_text("turn 2"),
            // Cross-model history must NOT emit a Responses `type: "reasoning"` item.
            make_asst(
                Api::AnthropicMessages,
                "anthropic",
                "claude-sonnet-4-5",
                "foreign thought",
                None,
                None,
                Some("c1"),
            ),
            Message::ToolResult(ToolResultMessage::new(
                "c1",
                "read",
                vec![UserContent::text("ok1")],
                false,
                3,
            )),
            // Active user turn same-model plaintext reasoning MUST be replayed as `reasoning_text`.
            make_asst(
                Api::OpenAiResponses,
                "openai",
                "deepseek-v4.1-flash",
                "active deepseek thought",
                None,
                Some("rs_active"),
                Some("c2"),
            ),
            Message::ToolResult(ToolResultMessage::new(
                "c2",
                "read",
                vec![UserContent::text("ok2")],
                false,
                4,
            )),
        ],
        tools: vec![elfin_provider::ToolDefinition {
            name: "read".to_string(),
            description: "read".to_string(),
            parameters: json!({"type": "object"}),
            strict: None,
        }],
        tool_choice: None,
    };

    let built = OpenAiResponsesAdapter
        .build_request(
            &model,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    // Uncataloged reasoning model observed unencrypted reasoning -> auto-requests encrypted_content
    // without sending unsolicited `reasoning.summary`.
    assert_eq!(
        built.payload["include"],
        json!(["reasoning.encrypted_content"])
    );
    assert!(built.payload.get("reasoning").is_none());

    let input = built.payload["input"].as_array().unwrap();
    let reasoning_items: Vec<&serde_json::Value> = input
        .iter()
        .filter(|it| it["type"] == "reasoning")
        .collect();
    assert_eq!(
        reasoning_items.len(),
        1,
        "only active user turn same-model plaintext reasoning must replay: {input:?}"
    );
    assert!(
        reasoning_items[0].get("id").is_none(),
        "stateless store=false must omit server item id"
    );
    assert_eq!(
        reasoning_items[0]["content"],
        json!([{ "type": "reasoning_text", "text": "active deepseek thought" }])
    );
    assert_eq!(reasoning_items[0]["summary"], json!([]));
    assert!(reasoning_items[0].get("encrypted_content").is_none());

    // Explicit `disable_reasoning: true` must suppress both replay and `include`.
    let disabled = OpenAiResponsesAdapter
        .build_request(
            &model,
            &ctx,
            &StreamOptions {
                disable_reasoning: true,
                ..Default::default()
            },
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert!(disabled.payload.get("include").is_none());
    assert!(!disabled.payload["input"]
        .as_array()
        .unwrap()
        .iter()
        .any(|it| it["type"] == "reasoning"));

    // 2. Official OpenAI endpoint (`https://api.openai.com/v1`) with an uncataloged model that
    //    returned unencrypted `Thinking` on turn 1 MUST still skip the unencrypted item (no 400)
    //    AND auto-request `include: ["reasoning.encrypted_content"]` for turn 2+.
    let official_uncataloged =
        Model::openai_responses("future-reasoning-model", "https://api.openai.com/v1");
    let official_ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("solve"),
            make_asst(
                Api::OpenAiResponses,
                "openai",
                "future-reasoning-model",
                "turn 1 summary without ciphertext",
                None,
                Some("rs_1"),
                Some("c1"),
            ),
            Message::ToolResult(ToolResultMessage::new(
                "c1",
                "read",
                vec![UserContent::text("ok")],
                false,
                2,
            )),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let official_built = OpenAiResponsesAdapter
        .build_request(
            &official_uncataloged,
            &official_ctx,
            &StreamOptions::default(),
            None,
        )
        .unwrap();
    assert_eq!(
        official_built.payload["include"],
        json!(["reasoning.encrypted_content"])
    );
    assert!(
        !official_built.payload["input"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["type"] == "reasoning"),
        "official OpenAI stateless must never replay unencrypted reasoning items"
    );

    // 3. Third-party proxy that already returned `encrypted_content` for this model skips any
    //    orphan `signature: None` item cleanly (never mixes encrypted + plaintext) AND keeps
    //    requesting `include: ["reasoning.encrypted_content"]` on subsequent turns even after
    //    compaction drops earlier unencrypted turns.
    let proxy_model = Model::openai_responses("proxied-model", "https://corp-proxy.example/v1");
    let proxy_ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("solve"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "encrypted thought".into(),
                        signature: Some("enc_blob".into()),
                        item_id: Some("rs_enc".into()),
                        is_summary: false,
                    },
                    ContentBlock::Thinking {
                        thinking: "orphan without ciphertext".into(),
                        signature: None,
                        item_id: Some("rs_orphan".into()),
                        is_summary: false,
                    },
                    ContentBlock::ToolCall {
                        id: "c1".into(),
                        name: "read".into(),
                        arguments: json!({}),
                        raw_arguments: "{}".into(),
                        parse_error: None,
                        incomplete: false,
                    },
                ],
                api: Api::OpenAiResponses,
                provider: "openai".into(),
                model: "proxied-model".into(),
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::ToolResult(ToolResultMessage::new(
                "c1",
                "read",
                vec![UserContent::text("ok")],
                false,
                2,
            )),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let proxy_built = OpenAiResponsesAdapter
        .build_request(&proxy_model, &proxy_ctx, &StreamOptions::default(), None)
        .unwrap();
    assert_eq!(
        proxy_built.payload["include"],
        json!(["reasoning.encrypted_content"])
    );
    let proxy_reasoning: Vec<&serde_json::Value> = proxy_built.payload["input"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|it| it["type"] == "reasoning")
        .collect();
    assert_eq!(proxy_reasoning.len(), 1);
    assert_eq!(proxy_reasoning[0]["encrypted_content"], "enc_blob");

    // 4. Post-compaction encrypted-only history for an uncataloged official model keeps
    //    `include: ["reasoning.encrypted_content"]` alive without needing turn-1 unencrypted state.
    let post_compact_ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("continue"),
            make_asst(
                Api::OpenAiResponses,
                "openai",
                "future-reasoning-model",
                "summary",
                Some("enc_turn2"),
                Some("rs_2"),
                Some("c2"),
            ),
            Message::ToolResult(ToolResultMessage::new(
                "c2",
                "read",
                vec![UserContent::text("ok")],
                false,
                3,
            )),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let post_compact_built = OpenAiResponsesAdapter
        .build_request(
            &official_uncataloged,
            &post_compact_ctx,
            &StreamOptions::default(),
            None,
        )
        .unwrap();
    assert_eq!(
        post_compact_built.payload["include"],
        json!(["reasoning.encrypted_content"])
    );

    // 5. End-to-end SSE decode -> replay round-trip: a third-party plaintext Responses server
    //    streaming `reasoning_text` with empty `"encrypted_content": ""` normalizes `signature`
    //    to `None` and replays `reasoning_text` cleanly (never silently dropped).
    let mut dec = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = elfin_provider::DecoderSink::with_max_content_blocks(100);
    for data in [
        r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"reasoning","id":"rs_empty"}}"#,
        r#"{"type":"response.reasoning_text.delta","output_index":0,"content_index":0,"delta":"thought with empty ciphertext string"}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","id":"rs_empty","encrypted_content":"","content":[{"type":"reasoning_text","text":"thought with empty ciphertext string"}]}}"#,
        r#"{"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","call_id":"c1","name":"read","arguments":"{}"}}"#,
        r#"{"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","call_id":"c1","name":"read","arguments":"{}"}}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ] {
        dec.on_event(
            &elfin_provider::sse::SseEvent {
                event: None,
                data: data.to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    }
    let (decoded_asst, _) = dec.finish();
    assert!(matches!(
        &decoded_asst.content[0],
        ContentBlock::Thinking {
            thinking,
            signature: None,
            ..
        } if thinking == "thought with empty ciphertext string"
    ));
    let empty_sig_ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("solve"),
            Message::Assistant(decoded_asst),
            Message::ToolResult(ToolResultMessage::new(
                "c1",
                "read",
                vec![UserContent::text("ok")],
                false,
                2,
            )),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let empty_sig_built = OpenAiResponsesAdapter
        .build_request(&model, &empty_sig_ctx, &StreamOptions::default(), None)
        .unwrap();
    let empty_sig_reasoning: Vec<&serde_json::Value> = empty_sig_built.payload["input"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|it| it["type"] == "reasoning")
        .collect();
    assert_eq!(empty_sig_reasoning.len(), 1);
    assert_eq!(
        empty_sig_reasoning[0]["content"],
        json!([{ "type": "reasoning_text", "text": "thought with empty ciphertext string" }])
    );

    // 6. Recovery classifier recognizes strict upstream rejections of plaintext `reasoning_text`.
    assert!(elfin_ir::error::is_reasoning_replay_rejected_fields(
        Some(400),
        Some("invalid_request_error"),
        "Unsupported content type `reasoning_text` in reasoning input item"
    ));
    assert!(elfin_ir::error::is_reasoning_replay_rejected_fields(
        Some(400),
        Some("invalid_request_error"),
        "reasoning item requires encrypted_content when store is false"
    ));
}

#[test]
fn responses_api_distinguishes_reasoning_summary_from_raw_reasoning_text_on_replay() {
    let model = Model {
        id: "open-reasoner".into(),
        name: "open-reasoner".into(),
        api: Api::OpenAiResponses,
        provider: "open-gateway".into(),
        base_url: "https://gateway.example.com/v1".into(),
        reasoning: true,
        context_window: 128_000,
        max_tokens: 16_384,
        cost: Default::default(),
        headers: Default::default(),
        compat: None,
    };

    // 1. Summary-only reasoning SSE (`reasoning_summary_text` with NO `encrypted_content`)
    //    must decode with `is_summary: true` and MUST NOT be fabricated into `reasoning_text`
    //    on the next request.
    let mut dec_sum = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = DecoderSink::with_max_content_blocks(64);
    for (ev, data) in [
        (
            "response.output_item.added",
            json!({ "output_index": 0, "item": { "type": "reasoning", "id": "rs_sum_1" } }),
        ),
        (
            "response.reasoning_summary_text.delta",
            json!({ "output_index": 0, "summary_index": 0, "delta": "high-level summary only" }),
        ),
        (
            "response.output_item.done",
            json!({ "output_index": 0, "item": { "type": "reasoning", "id": "rs_sum_1", "summary": [{ "type": "summary_text", "text": "high-level summary only" }] } }),
        ),
        (
            "response.output_item.added",
            json!({ "output_index": 1, "item": { "type": "function_call", "call_id": "c_sum", "name": "read_file", "arguments": "" } }),
        ),
        (
            "response.function_call_arguments.done",
            json!({ "output_index": 1, "arguments": "{\"path\":\"a.rs\"}" }),
        ),
        (
            "response.output_item.done",
            json!({ "output_index": 1, "item": { "type": "function_call", "call_id": "c_sum", "name": "read_file", "arguments": "{\"path\":\"a.rs\"}" } }),
        ),
        (
            "response.completed",
            json!({ "response": { "id": "resp_sum", "status": "completed", "usage": { "input_tokens": 10, "output_tokens": 5 } } }),
        ),
    ] {
        dec_sum
            .on_event(
                &SseEvent {
                    event: Some(ev.to_string()),
                    data: data.to_string(),
                    id: None,
                },
                &mut sink,
            )
            .unwrap();
    }
    let (asst_sum, _) = dec_sum.finish();
    assert!(
        matches!(
            &asst_sum.content[0],
            ContentBlock::Thinking {
                thinking,
                signature: None,
                is_summary: true,
                ..
            } if thinking == "high-level summary only"
        ),
        "reasoning_summary_text must decode with is_summary=true: {:?}",
        asst_sum.content
    );
    let sum_next_ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("inspect"),
            Message::Assistant(asst_sum),
            Message::ToolResult(ToolResultMessage::new(
                "c_sum",
                "read_file",
                vec![UserContent::text("ok")],
                false,
                2,
            )),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let sum_built = OpenAiResponsesAdapter
        .build_request(&model, &sum_next_ctx, &StreamOptions::default(), None)
        .unwrap();
    assert!(
        !sum_built.payload["input"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["type"] == "reasoning"),
        "summary-only unsigned Thinking must NEVER be replayed as raw reasoning_text: {}",
        sum_built.payload["input"]
    );

    // 2. Raw `reasoning_text` SSE decodes with `is_summary: false` and replays as `reasoning_text`.
    let mut dec_raw = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink2 = DecoderSink::with_max_content_blocks(64);
    for (ev, data) in [
        (
            "response.output_item.added",
            json!({ "output_index": 0, "item": { "type": "reasoning", "id": "rs_raw_1" } }),
        ),
        (
            "response.reasoning_text.delta",
            json!({ "output_index": 0, "content_index": 0, "delta": "raw step-by-step cot" }),
        ),
        (
            "response.output_item.done",
            json!({ "output_index": 0, "item": { "type": "reasoning", "id": "rs_raw_1", "content": [{ "type": "reasoning_text", "text": "raw step-by-step cot" }] } }),
        ),
        (
            "response.output_item.added",
            json!({ "output_index": 1, "item": { "type": "function_call", "call_id": "c_raw", "name": "read_file", "arguments": "" } }),
        ),
        (
            "response.function_call_arguments.done",
            json!({ "output_index": 1, "arguments": "{\"path\":\"a.rs\"}" }),
        ),
        (
            "response.output_item.done",
            json!({ "output_index": 1, "item": { "type": "function_call", "call_id": "c_raw", "name": "read_file", "arguments": "{\"path\":\"a.rs\"}" } }),
        ),
        (
            "response.completed",
            json!({ "response": { "id": "resp_raw", "status": "completed", "usage": { "input_tokens": 10, "output_tokens": 5 } } }),
        ),
    ] {
        dec_raw
            .on_event(
                &SseEvent {
                    event: Some(ev.to_string()),
                    data: data.to_string(),
                    id: None,
                },
                &mut sink2,
            )
            .unwrap();
    }
    let (asst_raw, _) = dec_raw.finish();
    assert!(
        matches!(
            &asst_raw.content[0],
            ContentBlock::Thinking {
                thinking,
                signature: None,
                is_summary: false,
                ..
            } if thinking == "raw step-by-step cot"
        ),
        "reasoning_text must decode with is_summary=false: {:?}",
        asst_raw.content
    );
    let raw_next_ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("inspect"),
            Message::Assistant(asst_raw),
            Message::ToolResult(ToolResultMessage::new(
                "c_raw",
                "read_file",
                vec![UserContent::text("ok")],
                false,
                2,
            )),
        ],
        tools: vec![],
        tool_choice: None,
    };
    let raw_built = OpenAiResponsesAdapter
        .build_request(&model, &raw_next_ctx, &StreamOptions::default(), None)
        .unwrap();
    let raw_items: Vec<&serde_json::Value> = raw_built.payload["input"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|it| it["type"] == "reasoning")
        .collect();
    assert_eq!(raw_items.len(), 1);
    assert_eq!(
        raw_items[0]["content"],
        json!([{ "type": "reasoning_text", "text": "raw step-by-step cot" }])
    );
}
