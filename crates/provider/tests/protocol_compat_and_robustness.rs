use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::{App, CancelToken};
use cordis_agent_provider::{
    parse_retry_after, transform_messages, AnthropicAdapter, Api, ApiAdapter, AssistantMessage,
    AssistantMessageEvent, CacheRetention, ContentBlock, Context, DecoderSink, HttpRequest,
    HttpResponse, HttpTransport, ImageContent, Message, Model, OpenAiCompletionsAdapter,
    OpenAiResponsesAdapter, ProviderError, ProviderErrorExt, ProviderErrorKind, ProviderPlugin,
    ProviderPluginConfig, ProviderService, ReasoningEffort, ReqwestTransport, RetryConfig,
    SecretString, StopReason, StreamOptions, TapeEntry, TapeRecorder, TapeReplayTransport,
    TimeoutConfig, ToolResultMessage, Usage, UserContent, PROVIDER_SERVICE_KEY,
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
                    },
                    // Missing ciphertext -> MUST be skipped
                    ContentBlock::Thinking {
                        thinking: "orphan summary without ciphertext".into(),
                        signature: None,
                        item_id: Some("rs_no_enc".into()),
                    },
                    // Empty ciphertext -> MUST be skipped
                    ContentBlock::Thinking {
                        thinking: "empty ciphertext summary".into(),
                        signature: Some(String::new()),
                        item_id: Some("rs_empty_enc".into()),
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
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "fc_1".into(),
                tool_name: "calc".into(),
                content: vec![UserContent::text("2")],
                is_error: false,
                timestamp: 2,
            }),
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
    assert_eq!(input[1]["id"], "rs_valid");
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
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "toolu_1".into(),
                tool_name: "noop".into(),
                content: vec![UserContent::text("")],
                is_error: false,
                timestamp: 2,
            }),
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
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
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
        async fn send(&self, request: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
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
            body: Vec::new(),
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
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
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
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "fc_1".to_string(),
                tool_name: "screenshot".to_string(),
                content: vec![
                    UserContent::text("captured"),
                    UserContent::Image(ImageContent {
                        data: "AAAA".to_string(),
                        mime_type: "image/png".to_string(),
                        is_url: false,
                    }),
                ],
                is_error: false,
                timestamp: 2,
            }),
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
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            *self.0.lock().unwrap() = cordis::core::current_correlation_id().map(|s| s.to_string());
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
    assert_eq!(built40.payload["thinking"]["budget_tokens"], 4095);

    // 5. Retry-After HTTP-date parsing (RFC 9110 IMF-fixdate).
    let now = UNIX_EPOCH + Duration::from_secs(1_795_420_800); // 2026-11-23 08:00:00 GMT
    let ra = parse_retry_after("Mon, 23 Nov 2026 08:01:00 GMT", now).unwrap();
    assert_eq!(ra, Duration::from_secs(60));

    // 6. TapeRecorder faithfully records and replays send_error + redacts Set-Cookie.
    struct FailingTransport;
    #[async_trait]
    impl HttpTransport for FailingTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            Err(ProviderError::new(ProviderErrorKind::Network, "dns failed"))
        }
    }
    let rec = Arc::new(TapeRecorder::new(Arc::new(FailingTransport)));
    let _ = rec
        .send(HttpRequest {
            url: "http://x.local".to_string(),
            headers: BTreeMap::from([("authorization".to_string(), "Bearer sk-1".to_string())]),
            body: vec![],
        })
        .await;
    let entries = rec.entries();
    assert!(entries[0].send_error.is_some());
    let replay = TapeReplayTransport::new(entries);
    let err = replay
        .send(HttpRequest {
            url: "http://x.local".to_string(),
            headers: BTreeMap::new(),
            body: vec![],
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

/// Backpressure terminal delivery, zero-leak empty retry, encrypted-only ThinkingStart, Claude adaptive thinking, and stream correlation_id.
#[tokio::test]
async fn backpressure_terminal_delivery_empty_retry_encrypted_thinking_and_stream_cid() {
    // 1. Backpressure cancel delivers terminal Error even after 120ms delay before resuming drain.
    struct FloodStream(usize);
    impl futures_util::Stream for FloodStream {
        type Item = cordis_agent_provider::Result<Bytes>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            if self.0 >= 500 {
                return std::task::Poll::Ready(None);
            }
            self.0 += 1;
            let chunk = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"}}]}\n\n";
            std::task::Poll::Ready(Some(Ok(Bytes::from_static(chunk.as_bytes()))))
        }
    }
    struct FloodTransport;
    #[async_trait]
    impl HttpTransport for FloodTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(FloodStream(0)),
            })
        }
    }
    let svc = ProviderService::with_transport(Arc::new(FloodTransport));
    let cancel = CancelToken::new();
    let mut stream = svc
        .stream(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("flood")],
                ..Default::default()
            },
            StreamOptions {
                cancel: Some(cancel.clone()),
                ..Default::default()
            },
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    cancel.cancel();
    // Wait longer than any short timeout before resuming consumption.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut saw_cancel_error = false;
    while let Some(ev) = stream.next().await {
        if let AssistantMessageEvent::Error {
            error: ProviderErrorKind::Cancelled,
            ..
        } = ev
        {
            saw_cancel_error = true;
        }
    }
    assert!(
        saw_cancel_error,
        "terminal Error event must be delivered after backpressure drains"
    );

    // 2. Anthropic empty text block retry must NOT leak a second Start or empty TextStart/TextEnd.
    let empty_anthropic = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":0}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    );
    let ok_anthropic = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m2\",\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"recovered\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    );
    let make_tape = |s: &str| {
        let mut h = BTreeMap::new();
        h.insert("content-type".to_string(), "text/event-stream".to_string());
        TapeEntry {
            url: "http://mock.local/v1/messages".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 200,
            response_headers: h,
            chunks: vec![s.as_bytes().to_vec()],
            send_error: None,
            stream_error: None,
        }
    };
    let svc_ant = ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![
        make_tape(empty_anthropic),
        make_tape(ok_anthropic),
    ])));
    let mut s_ant = svc_ant
        .stream(
            Model::anthropic_messages("claude-sonnet-4", "http://mock.local"),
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
        .unwrap();
    let mut start_count = 0usize;
    let mut text_start_count = 0usize;
    while let Some(ev) = s_ant.next().await {
        match ev {
            AssistantMessageEvent::Start { .. } => start_count += 1,
            AssistantMessageEvent::TextStart { .. } => text_start_count += 1,
            _ => {}
        }
    }
    let msg_ant = s_ant.result().await.unwrap();
    assert_eq!(msg_ant.text(), "recovered");
    assert_eq!(start_count, 1, "retry must not leak duplicate Start events");
    assert_eq!(text_start_count, 1);

    // 3. Encrypted-only Responses reasoning block emits ThinkingStart before ThinkingEnd.
    let enc_only_resp = concat!(
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_enc\"}}\n\n",
        "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_enc\",\"encrypted_content\":\"SECRET_ENC\"}}\n\n",
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
    );
    let svc_enc =
        ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![make_tape(
            enc_only_resp,
        )])));
    let mut s_enc = svc_enc
        .stream(
            Model::openai_responses("o3", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("think")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();
    let mut events_enc = Vec::new();
    while let Some(ev) = s_enc.next().await {
        events_enc.push(ev);
    }
    let _ = s_enc.result().await.unwrap();
    let start_pos = events_enc
        .iter()
        .position(|e| matches!(e, AssistantMessageEvent::ThinkingStart { content_index: 0 }));
    let end_pos = events_enc.iter().position(|e| {
        matches!(
            e,
            AssistantMessageEvent::ThinkingEnd {
                content_index: 0,
                signature: Some(s),
                ..
            } if s == "SECRET_ENC"
        )
    });
    assert!(
        start_pos.is_some() && end_pos.is_some() && start_pos.unwrap() < end_pos.unwrap(),
        "ThinkingStart must precede ThinkingEnd for encrypted-only reasoning: {events_enc:?}"
    );

    // 4. Claude 5.5 adaptive thinking, effort mapping (Minimal->low, XHigh->max), and adaptive forced tool_choice.
    for id in ["claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-4-6"] {
        let m = Model::anthropic_messages(id, "https://api.anthropic.com");
        let built_min = AnthropicAdapter
            .build_request(
                &m,
                &Context {
                    tool_choice: Some(cordis_agent_provider::ToolChoice::Required),
                    ..Default::default()
                },
                &StreamOptions {
                    reasoning_effort: Some(ReasoningEffort::Minimal),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(built_min.payload["thinking"]["type"], "adaptive");
        assert_eq!(built_min.payload["output_config"]["effort"], "low");
        assert_eq!(built_min.payload["tool_choice"]["type"], "any");

        let built_xhigh = AnthropicAdapter
            .build_request(
                &m,
                &Context::default(),
                &StreamOptions {
                    reasoning_effort: Some(ReasoningEffort::XHigh),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let expected_xhigh = if id == "claude-opus-4-6" {
            "high"
        } else {
            "xhigh"
        };
        assert_eq!(
            built_xhigh.payload["output_config"]["effort"],
            expected_xhigh
        );
    }

    // 5. Env-var fallback restricted to official HTTPS hosts only.
    use cordis_agent_provider::config::official_env_var_for_base_url;
    assert_eq!(
        official_env_var_for_base_url("https://api.openai.com/v1"),
        Some("OPENAI_API_KEY")
    );
    assert_eq!(
        official_env_var_for_base_url("https://api.anthropic.com"),
        Some("ANTHROPIC_API_KEY")
    );
    assert_eq!(
        official_env_var_for_base_url("https://my-gateway.internal/v1"),
        None
    );
    assert_eq!(
        official_env_var_for_base_url("http://api.openai.com/v1"),
        None
    );

    // 6. JSON call_iface_stream inherits correlation_id from host Cordis scope (`with_correlation`);
    //    `caller_meta` (`ctx.intercept`) is ignored.
    let seen_stream_cid: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    struct StreamCidTransport(Arc<Mutex<Option<String>>>);
    #[async_trait]
    impl HttpTransport for StreamCidTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            *self.0.lock().unwrap() = cordis::core::current_correlation_id().map(|s| s.to_string());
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
        Arc::new(ProviderPlugin::with_transport(Arc::new(StreamCidTransport(
            Arc::clone(&seen_stream_cid),
        )))),
        json!({
            "providers": { "p": { "api": "openai-completions", "base_url": "http://mock.local/v1" } },
            "models": { "m": { "id": "gpt-4o", "provider": "p" } }
        }),
    )
    .await
    .unwrap();
    // Direct Ctx::with_correlation("follow-up-review") -> call_iface_stream (root cause fixed in rust-cordis-core 0.1.4!).
    let mut direct_stream = app
        .root
        .with_correlation("follow-up-review")
        .call_iface_stream(
            PROVIDER_SERVICE_KEY,
            1,
            "stream",
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}] }
            }),
        )
        .unwrap();
    while direct_stream.next().await.unwrap().is_some() {}
    assert_eq!(
        seen_stream_cid.lock().unwrap().as_deref(),
        Some("follow-up-review")
    );

    // `caller_meta` (`ctx.intercept`) is NOT a correlation channel and must be ignored.
    *seen_stream_cid.lock().unwrap() = None;
    let intercepted = app.root.intercept(
        PROVIDER_SERVICE_KEY,
        json!({ "correlation_id": "follow-up-stream-cid" }),
    );
    let mut async_stream = intercepted
        .call_iface_stream(
            PROVIDER_SERVICE_KEY,
            1,
            "stream",
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}] }
            }),
        )
        .unwrap();
    while async_stream.next().await.unwrap().is_some() {}
    assert_eq!(seen_stream_cid.lock().unwrap().as_deref(), None);
    app.close().await;
}

/// Truncated tool EOF, strict raw-ID ToolResult matching, Responses item boundaries, Tape error fields, and Claude 4.7+/5+ xhigh effort.
#[tokio::test]
async fn truncated_tool_eof_responses_item_boundaries_tape_metadata_and_claude_xhigh() {
    // 1. Anthropic tool_use start + partial args -> abrupt EOF -> NO ToolCallEnd, Error(Protocol) with partial!
    let trunc_tool = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"delete_db\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"confirm\\\":\"}}\n\n"
    );
    let make_tape = |s: &str| {
        let mut h = BTreeMap::new();
        h.insert("content-type".to_string(), "text/event-stream".to_string());
        TapeEntry {
            url: "http://mock.local/v1/messages".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 200,
            response_headers: h,
            chunks: vec![s.as_bytes().to_vec()],
            send_error: None,
            stream_error: None,
        }
    };
    let svc_t =
        ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![make_tape(
            trunc_tool,
        )])));
    let mut s_t = svc_t
        .stream(
            Model::anthropic_messages("claude-sonnet-4", "http://mock.local"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();
    let mut saw_tool_end = false;
    let mut err_partial = None;
    while let Some(ev) = s_t.next().await {
        match ev {
            AssistantMessageEvent::ToolCallEnd { .. } => saw_tool_end = true,
            AssistantMessageEvent::Error { partial, .. } => err_partial = Some(partial),
            _ => {}
        }
    }
    assert!(
        !saw_tool_end,
        "truncated EOF must NOT emit ToolCallEnd for incomplete tool call"
    );
    let partial = err_partial.expect("must emit Error with partial");
    assert!(matches!(
        &partial.content[0],
        ContentBlock::ToolCall { raw_arguments, .. } if raw_arguments == "{\"confirm\":"
    ));

    // 2. Discarded call `a_b`'s ToolResult must NOT bind to retained call `a.b` (which normalizes to `a_b`).
    let gpt = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    let history = vec![
        Message::user_text("go"),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: "a.b".to_string(),
                name: "real_tool".to_string(),
                arguments: json!({}),
                raw_arguments: "{}".to_string(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::AnthropicMessages,
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
        // Result from an unrelated/discarded call whose raw ID happens to be `a_b`!
        Message::tool_result_text("a_b", "wrong_tool", "WRONG_RESULT", false),
        Message::user_text("next"),
    ];
    let transformed = transform_messages(&history, &gpt);
    // Retained `a.b` must get a synthetic orphan error result, NOT "WRONG_RESULT"!
    assert_eq!(transformed.len(), 4);
    if let Message::ToolResult(tr) = &transformed[2] {
        assert!(tr.is_error, "unmatched `a_b` result must not satisfy `a.b`");
        assert_eq!(tr.tool_call_id, "a_b");
    } else {
        panic!("expected synthetic orphan ToolResult");
    }

    // 3. Responses preserves two distinct assistant message items with same phase and their original IDs.
    let resp_model = Model::openai_responses("gpt-4.1", "https://api.openai.com/v1");
    let ctx_resp = Context {
        messages: vec![Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Text {
                    text: "first".to_string(),
                    phase: Some("commentary".to_string()),
                    item_id: Some("msg_001".to_string()),
                    is_refusal: false,
                },
                ContentBlock::Text {
                    text: "second".to_string(),
                    phase: Some("commentary".to_string()),
                    item_id: Some("msg_002".to_string()),
                    is_refusal: false,
                },
            ],
            api: Api::OpenAiResponses,
            provider: "openai".to_string(),
            model: "gpt-4.1".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })],
        ..Default::default()
    };
    let built_resp = OpenAiResponsesAdapter
        .build_request(&resp_model, &ctx_resp, &StreamOptions::default(), None)
        .unwrap();
    let input_arr = built_resp.payload["input"].as_array().unwrap();
    assert_eq!(
        input_arr.len(),
        2,
        "two distinct message items must not merge"
    );
    assert_eq!(input_arr[0]["id"], "msg_001");
    assert_eq!(input_arr[1]["id"], "msg_002");

    // 4 & 5. TapeRecorder preserves retry_after_ms/status/provider_code AND stream Error event exposes them.
    struct RateLimit60sTransport;
    #[async_trait]
    impl HttpTransport for RateLimit60sTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            Err(
                ProviderError::new(ProviderErrorKind::RateLimited, "slow down")
                    .with_status(429)
                    .with_retry_after(Some(Duration::from_secs(60)))
                    .with_provider_code(Some("rate_limit_exceeded".to_string())),
            )
        }
    }
    let rec = Arc::new(TapeRecorder::new(Arc::new(RateLimit60sTransport)));
    let svc_rl = ProviderService::with_transport(rec.clone());
    let mut s_rl = svc_rl
        .stream(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 2,
                    max_backoff: Duration::from_secs(10),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let mut seen_ra = None;
    let mut seen_status = None;
    let mut seen_code = None;
    while let Some(ev) = s_rl.next().await {
        if let AssistantMessageEvent::Error {
            status,
            provider_code,
            retry_after_ms,
            ..
        } = ev
        {
            seen_status = status;
            seen_code = provider_code;
            seen_ra = retry_after_ms;
        }
    }
    assert_eq!(seen_status, Some(429));
    assert_eq!(seen_code.as_deref(), Some("rate_limit_exceeded"));
    assert_eq!(seen_ra, Some(60_000));
    // Replay must also try ONLY once (because 60s retry_after is preserved in RecordedError!).
    let replay_rl = Arc::new(TapeReplayTransport::new(rec.entries()));
    let svc_rl2 = ProviderService::with_transport(replay_rl.clone());
    let err_rl2 = svc_rl2
        .complete(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 2,
                    max_backoff: Duration::from_secs(10),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_rl2.kind, ProviderErrorKind::RateLimited);
    assert_eq!(err_rl2.retry_after, Some(Duration::from_secs(60)));
    assert_eq!(replay_rl.captured_requests().len(), 1);

    // 6. Out-of-range float Retry-After must not panic.
    assert_eq!(parse_retry_after("1e300", UNIX_EPOCH), None);
    assert_eq!(parse_retry_after("NaN", UNIX_EPOCH), None);
    assert_eq!(parse_retry_after("-5.0", UNIX_EPOCH), None);

    // 7. Total deadline expiring before idle timeout reports TimeoutPhase::Total (not Idle).
    struct SlowSecondChunkTransport;
    #[async_trait]
    impl HttpTransport for SlowSecondChunkTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let stream = futures_util::stream::unfold(0u8, |step| async move {
                match step {
                    0 => Some((
                        Ok(Bytes::from_static(
                            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}]}\n\n",
                        )),
                        1,
                    )),
                    _ => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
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
    let svc_tot = ProviderService::with_transport(Arc::new(SlowSecondChunkTransport));
    let err_tot = svc_tot
        .complete(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                timeouts: Some(TimeoutConfig {
                    first_chunk: Duration::from_secs(2),
                    idle: Duration::from_secs(2),
                    total: Duration::from_millis(80),
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_tot.kind,
        ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::Total
        }
    );

    // 8. Claude Fable & Mythos use adaptive thinking and preserve native `xhigh`.
    for id in ["claude-fable-5-2", "claude-mythos-5-1", "claude-opus-4-7"] {
        let m = Model::anthropic_messages(id, "https://api.anthropic.com");
        let built = AnthropicAdapter
            .build_request(
                &m,
                &Context::default(),
                &StreamOptions {
                    reasoning_effort: Some(ReasoningEffort::XHigh),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(built.payload["thinking"]["type"], "adaptive", "model={id}");
        assert_eq!(
            built.payload["output_config"]["effort"], "xhigh",
            "model={id}"
        );
    }

    // 9. Cancel-safe `next()` on terminal_rx does not drop terminal event when select! cancels once.
    let (prod, mut s_cs, _cancel) = cordis_agent_provider::AssistantMessageEventStream::channel(8);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        prod.finish_ok(AssistantMessage::empty_for(&Model::openai_completions(
            "gpt-4o",
            "http://mock.local/v1",
        )))
        .await;
    });
    // First select cancels `s_cs.next()` after 10ms.
    tokio::select! {
        _ = s_cs.next() => panic!("should not be ready yet"),
        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
    }
    // Second `next()` must still receive the `Done` terminal event!
    let ev = s_cs.next().await;
    assert!(matches!(ev, Some(AssistantMessageEvent::Done { .. })));
}

/// EOF valid frames without [DONE], skipping empty Assistant without flushing tool batch, Responses incomplete tools, absolute deadlines, and sub-ms Tape retry_after.
#[tokio::test]
async fn eof_valid_events_empty_assistant_batch_responses_incomplete_and_tape_nanos() {
    let mk_ctx = |text: &str| Context {
        messages: vec![Message::user_text(text)],
        ..Default::default()
    };

    // 1. Compatible Completions endpoint sends final text + finish_reason: "stop" at EOF
    //    without trailing blank line and without `[DONE]` -> live stream must still emit TextDelta.
    struct EofFrameTransport(Vec<u8>);
    #[async_trait]
    impl HttpTransport for EofFrameTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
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
    let eof_frame = format!(
        "data: {}",
        json!({
            "id": "cmpl_eof",
            "choices": [{
                "index": 0,
                "delta": { "content": "hello eof" },
                "finish_reason": "stop"
            }]
        })
    );
    let svc_eof =
        ProviderService::with_transport(Arc::new(EofFrameTransport(eof_frame.into_bytes())));
    let model_cc = Model::openai_completions("gpt-4o-mini", "http://mock.local/v1");
    let mut s_eof = svc_eof
        .stream(model_cc.clone(), mk_ctx("hi"), StreamOptions::default())
        .unwrap();
    let mut saw_text_delta = false;
    while let Some(ev) = s_eof.next().await {
        if let AssistantMessageEvent::TextDelta { delta, .. } = ev {
            if delta == "hello eof" {
                saw_text_delta = true;
            }
        }
    }
    let msg_eof = s_eof.result().await.expect("eof frame should succeed");
    assert!(
        saw_text_delta,
        "must emit TextDelta parsed at EOF without [DONE]"
    );
    assert_eq!(msg_eof.text(), "hello eof");

    // 2. Skipping an empty Assistant must NOT flush an active tool batch from an earlier valid turn.
    let target_anth = Model::anthropic_messages("claude-sonnet-4-6", "https://api.anthropic.com");
    let mut asst_with_tool = AssistantMessage::empty_for(&target_anth);
    asst_with_tool.content.push(ContentBlock::ToolCall {
        id: "call_keep".into(),
        name: "search".into(),
        arguments: json!({"q": "rust"}),
        raw_arguments: r#"{"q":"rust"}"#.into(),
        parse_error: None,
        incomplete: false,
    });
    let empty_asst = AssistantMessage::empty_for(&target_anth);
    let hist_empty = vec![
        Message::user_text("find rust"),
        Message::Assistant(asst_with_tool),
        Message::Assistant(empty_asst),
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "call_keep".into(),
            tool_name: "search".into(),
            content: vec![UserContent::text("real search output")],
            is_error: false,
            timestamp: 1,
        }),
    ];
    let out_empty = transform_messages(&hist_empty, &target_anth);
    let trs_empty: Vec<&ToolResultMessage> = out_empty
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(trs_empty.len(), 1);
    assert_eq!(trs_empty[0].tool_call_id, "call_keep");
    assert!(!trs_empty[0].is_error);

    // 3. Duplicate original tool IDs in the same batch: every target call gets a 1-to-1 result.
    let mut asst_dup = AssistantMessage::empty_for(&target_anth);
    asst_dup.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "tool_a".into(),
        arguments: json!({}),
        raw_arguments: "{}".into(),
        parse_error: None,
        incomplete: false,
    });
    asst_dup.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "tool_b".into(),
        arguments: json!({}),
        raw_arguments: "{}".into(),
        parse_error: None,
        incomplete: false,
    });
    let hist_dup_one = vec![
        Message::user_text("run two"),
        Message::Assistant(asst_dup.clone()),
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "tool_a".into(),
            content: vec![UserContent::text("first result")],
            is_error: false,
            timestamp: 1,
        }),
        Message::user_text("continue"),
    ];
    let out_dup_one = transform_messages(&hist_dup_one, &target_anth);
    let trs_dup_one: Vec<&ToolResultMessage> = out_dup_one
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(trs_dup_one.len(), 2, "both target calls must have results");
    assert_eq!(trs_dup_one[0].tool_call_id, "dup");
    assert!(!trs_dup_one[0].is_error);
    assert_eq!(trs_dup_one[1].tool_call_id, "dup_2");
    assert!(trs_dup_one[1].is_error);

    let hist_dup_two = vec![
        Message::user_text("run two"),
        Message::Assistant(asst_dup),
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "tool_a".into(),
            content: vec![UserContent::text("r1")],
            is_error: false,
            timestamp: 1,
        }),
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "tool_b".into(),
            content: vec![UserContent::text("r2")],
            is_error: false,
            timestamp: 2,
        }),
    ];
    let out_dup_two = transform_messages(&hist_dup_two, &target_anth);
    let trs_dup_two: Vec<&ToolResultMessage> = out_dup_two
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(trs_dup_two.len(), 2);
    assert_eq!(trs_dup_two[0].tool_call_id, "dup");
    assert!(!trs_dup_two[0].is_error);
    assert_eq!(trs_dup_two[1].tool_call_id, "dup_2");
    assert!(!trs_dup_two[1].is_error);

    // 4. OpenAI Responses `response.incomplete` must NOT emit `ToolCallEnd` for an incomplete tool call,
    //    while preserving `ToolCallEnd` for any earlier completed tool call.
    let resp_inc_sse = concat!(
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc_0\",\"call_id\":\"call_ok\",\"name\":\"done_tool\"}}\n\n",
        "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{\\\"x\\\":1}\"}\n\n",
        "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc_0\",\"call_id\":\"call_ok\",\"name\":\"done_tool\",\"status\":\"completed\",\"arguments\":\"{\\\"x\\\":1}\"}}\n\n",
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_cut\",\"name\":\"cut_tool\"}}\n\n",
        "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{\\\"partial\\\":\"}\n\n",
        "event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"id\":\"resp_inc\",\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n",
    );
    let svc_inc = ProviderService::with_transport(Arc::new(EofFrameTransport(
        resp_inc_sse.as_bytes().to_vec(),
    )));
    let model_resp = Model::openai_responses("gpt-5.4", "http://mock.local/v1");
    let mut s_inc = svc_inc
        .stream(model_resp, mk_ctx("hi"), StreamOptions::default())
        .unwrap();
    let mut tool_ends: Vec<String> = Vec::new();
    while let Some(ev) = s_inc.next().await {
        if let AssistantMessageEvent::ToolCallEnd { id, .. } = ev {
            tool_ends.push(id);
        }
    }
    let msg_inc = s_inc
        .result()
        .await
        .expect("incomplete response ends with Done(Length)");
    assert_eq!(msg_inc.stop_reason, StopReason::Length);
    assert_eq!(
        tool_ends,
        vec!["call_ok".to_string()],
        "only the completed tool call may emit ToolCallEnd; incomplete tool call must stay open"
    );

    // 5. Equal `first_chunk` and `total` deadlines deterministically report `TimeoutPhase::Total`
    //    and never trigger a `FirstChunk` retry.
    struct StallBodyTransport(AtomicUsize);
    #[async_trait]
    impl HttpTransport for StallBodyTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let body = futures_util::stream::unfold((), |_| async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                None::<(cordis_agent_provider::Result<Bytes>, ())>
            });
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(body),
            })
        }
    }
    for _ in 0..5 {
        let tr_eq = Arc::new(StallBodyTransport(AtomicUsize::new(0)));
        let svc_eq = ProviderService::with_transport(tr_eq.clone());
        let opts_eq = StreamOptions {
            timeouts: Some(TimeoutConfig {
                first_chunk: Duration::from_millis(40),
                idle: Duration::from_secs(5),
                total: Duration::from_millis(40),
            }),
            retry: Some(RetryConfig {
                max_retries: 2,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(5),
                retry_on_empty_response: false,
            }),
            ..Default::default()
        };
        let err = svc_eq
            .complete(model_cc.clone(), mk_ctx("hi"), opts_eq)
            .await
            .expect_err("must time out");
        assert_eq!(
            err.kind,
            ProviderErrorKind::Timeout {
                phase: cordis_agent_provider::TimeoutPhase::Total
            },
            "equal first_chunk & total deadlines must deterministically report Total"
        );
        assert_eq!(
            tr_eq.0.load(Ordering::SeqCst),
            1,
            "Total timeout must not retry as FirstChunk"
        );
    }

    // 6. Tape preserves sub-millisecond `retry_after` precision (1.5 ms vs 1 ms max_backoff)
    //    and stays backward-compatible with legacy `retry_after_ms`-only tapes.
    struct SubMsRateLimitTransport;
    #[async_trait]
    impl HttpTransport for SubMsRateLimitTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            Err(
                ProviderError::new(ProviderErrorKind::RateLimited, "slow down")
                    .with_status(429)
                    .with_retry_after(Some(Duration::from_micros(1500))),
            )
        }
    }
    let rec_prec = Arc::new(TapeRecorder::new(Arc::new(SubMsRateLimitTransport)));
    let svc_prec = ProviderService::with_transport(rec_prec.clone());
    let opts_prec = StreamOptions {
        retry: Some(RetryConfig {
            max_retries: 2,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(1),
            retry_on_empty_response: false,
        }),
        ..Default::default()
    };
    let live_err = svc_prec
        .complete(model_cc.clone(), mk_ctx("hi"), opts_prec.clone())
        .await
        .expect_err("1.5ms > 1ms max_backoff must not retry");
    assert_eq!(live_err.kind, ProviderErrorKind::RateLimited);

    let tape_json = serde_json::to_string(&rec_prec.entries()).expect("serialize tape");
    let restored_tape: Vec<TapeEntry> = serde_json::from_str(&tape_json).expect("deserialize tape");
    let replay_tr = Arc::new(TapeReplayTransport::new(restored_tape));
    let replay_svc = ProviderService::with_transport(replay_tr.clone());
    let replay_err = replay_svc
        .complete(model_cc, mk_ctx("hi"), opts_prec)
        .await
        .expect_err("replay must also skip retry for 1.5ms > 1ms");
    assert_eq!(replay_err.kind, ProviderErrorKind::RateLimited);
    assert_eq!(replay_err.retry_after, Some(Duration::from_micros(1500)));
    assert_eq!(replay_tr.captured_requests().len(), 1);

    // Legacy tape compatibility: only `retry_after_ms` present.
    let legacy_rec: cordis_agent_provider::RecordedError = serde_json::from_str(
        r#"{"kind":{"kind":"rate_limited"},"message":"old tape","status":429,"retry_after_ms":42}"#,
    )
    .expect("legacy RecordedError deserializes");
    let legacy_err = ProviderError::from(legacy_rec);
    assert_eq!(legacy_err.retry_after, Some(Duration::from_millis(42)));
}

/// P2: OpenAI Responses preserves distinct `content_index` parts (`output_text` + `refusal`) inside
/// a single output item and reassembles them into one `message` item on next-turn replay.
#[test]
fn responses_preserves_mixed_content_parts_and_reassembles_single_message_on_replay() {
    use cordis_agent_provider::sse::SseEvent;

    let adapter = OpenAiResponsesAdapter;
    let model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
    let mut dec = adapter.new_decoder(&model);
    let mut sink = DecoderSink::default();

    let events = [
        json!({ "type": "response.created", "response": { "id": "resp_mixed" } }),
        json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": { "type": "message", "id": "msg_mixed", "role": "assistant", "phase": "final_answer" }
        }),
        json!({
            "type": "response.content_part.added",
            "output_index": 0,
            "content_index": 0,
            "part": { "type": "output_text", "text": "" }
        }),
        json!({
            "type": "response.output_text.delta",
            "output_index": 0,
            "content_index": 0,
            "delta": "Safe prefix. "
        }),
        json!({
            "type": "response.content_part.done",
            "output_index": 0,
            "content_index": 0
        }),
        json!({
            "type": "response.content_part.added",
            "output_index": 0,
            "content_index": 1,
            "part": { "type": "refusal", "refusal": "" }
        }),
        json!({
            "type": "response.refusal.delta",
            "output_index": 0,
            "content_index": 1,
            "delta": "Cannot assist further."
        }),
        json!({
            "type": "response.content_part.done",
            "output_index": 0,
            "content_index": 1
        }),
        json!({
            "type": "response.output_item.done",
            "output_index": 0,
            "item": { "type": "message", "id": "msg_mixed", "phase": "final_answer" }
        }),
        json!({
            "type": "response.completed",
            "response": { "status": "completed" }
        }),
    ];
    for ev in events {
        dec.on_event(
            &SseEvent {
                event: None,
                data: ev.to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    }
    let (msg, done) = dec.finish();
    assert!(done);
    assert_eq!(msg.stop_reason, StopReason::Refusal);
    assert_eq!(msg.content.len(), 2, "must keep text and refusal separate");
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Text { text, is_refusal: false, item_id, phase }
            if text == "Safe prefix. "
                && item_id.as_deref() == Some("msg_mixed")
                && phase.as_deref() == Some("final_answer")
    ));
    assert!(matches!(
        &msg.content[1],
        ContentBlock::Text { text, is_refusal: true, item_id, phase }
            if text == "Cannot assist further."
                && item_id.as_deref() == Some("msg_mixed")
                && phase.as_deref() == Some("final_answer")
    ));

    // Next-turn replay must reassemble both parts into ONE `message` item with original `id`.
    let next_ctx = Context {
        messages: vec![
            Message::user_text("ask"),
            Message::Assistant(msg),
            Message::user_text("follow up"),
        ],
        ..Default::default()
    };
    let req = adapter
        .build_request(&model, &next_ctx, &StreamOptions::default(), None)
        .unwrap();
    let body = &req.payload;
    let assistant_items: Vec<&serde_json::Value> = body["input"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|it| it.get("role").and_then(|r| r.as_str()) == Some("assistant"))
        .collect();
    assert_eq!(
        assistant_items.len(),
        1,
        "parts from the same output item must reassemble into one message item: {assistant_items:?}"
    );
    assert_eq!(assistant_items[0]["id"], "msg_mixed");
    let content_parts = assistant_items[0]["content"].as_array().unwrap();
    assert_eq!(content_parts.len(), 2);
    assert_eq!(content_parts[0]["type"], "output_text");
    assert_eq!(content_parts[0]["text"], "Safe prefix. ");
    assert_eq!(content_parts[1]["type"], "refusal");
    assert_eq!(content_parts[1]["refusal"], "Cannot assist further.");
}

/// P2: Chat Completions classifies in-band SSE error objects (`invalid_api_key` -> `Auth`)
/// without retrying and preserves `provider.auth` on `ErrorPayload`.
#[tokio::test]
async fn chat_completions_sse_inband_auth_error_is_classified_and_not_retried() {
    struct CountingAuthErrTransport(Arc<AtomicUsize>);
    #[async_trait]
    impl HttpTransport for CountingAuthErrTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let sse = "data: {\"error\":{\"code\":\"invalid_api_key\",\"message\":\"Incorrect API key\"}}\n\n";
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(sse))])),
            })
        }
    }

    let attempts = Arc::new(AtomicUsize::new(0));
    let svc =
        ProviderService::with_transport(Arc::new(CountingAuthErrTransport(Arc::clone(&attempts))));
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
                    max_retries: 2,
                    initial_backoff: Duration::from_millis(1),
                    max_backoff: Duration::from_millis(5),
                    retry_on_empty_response: true,
                }),
                ..Default::default()
            },
        )
        .await
        .expect_err("in-band invalid_api_key must fail");

    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "in-band auth error must NEVER be retried"
    );
    assert_eq!(err.kind, ProviderErrorKind::Auth);
    assert_eq!(err.to_abi_error_payload().code, "provider.auth");
}

/// P2: All three protocol decoders saturate overflowing `u64` token counters without panicking,
/// and OpenAI decoders evaluate fallback sums lazily when `total_tokens` is explicitly supplied.
#[test]
fn all_three_decoders_handle_overflowing_token_usage_without_panic() {
    use cordis_agent_provider::sse::SseEvent;

    // 1. OpenAI Completions: explicit total_tokens (lazy fallback) + missing total_tokens (saturate)
    let cc_model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let mut cc_dec = OpenAiCompletionsAdapter.new_decoder(&cc_model);
    let mut sink = DecoderSink::default();
    cc_dec
        .on_event(
            &SseEvent {
                event: None,
                data: json!({
                    "choices": [],
                    "usage": {
                        "prompt_tokens": u64::MAX,
                        "completion_tokens": 100u64,
                        "total_tokens": 42u64
                    }
                })
                .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    assert_eq!(cc_dec.partial_message().usage.total_tokens, 42);
    cc_dec
        .on_event(
            &SseEvent {
                event: None,
                data: json!({
                    "choices": [],
                    "usage": {
                        "prompt_tokens": u64::MAX,
                        "completion_tokens": 100u64
                    }
                })
                .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    assert_eq!(cc_dec.partial_message().usage.total_tokens, u64::MAX);

    // 2. OpenAI Responses: explicit total_tokens + missing total_tokens
    let resp_model = Model::openai_responses("gpt-5.4", "http://mock.local/v1");
    let mut resp_dec = OpenAiResponsesAdapter.new_decoder(&resp_model);
    resp_dec
        .on_event(
            &SseEvent {
                event: None,
                data: json!({
                    "type": "response.completed",
                    "response": {
                        "status": "completed",
                        "usage": {
                            "input_tokens": u64::MAX,
                            "output_tokens": 100u64,
                            "total_tokens": 77u64
                        }
                    }
                })
                .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    assert_eq!(resp_dec.partial_message().usage.total_tokens, 77);
    let mut resp_dec2 = OpenAiResponsesAdapter.new_decoder(&resp_model);
    resp_dec2
        .on_event(
            &SseEvent {
                event: None,
                data: json!({
                    "type": "response.completed",
                    "response": {
                        "status": "completed",
                        "usage": {
                            "input_tokens": u64::MAX,
                            "output_tokens": 100u64
                        }
                    }
                })
                .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    assert_eq!(resp_dec2.partial_message().usage.total_tokens, u64::MAX);

    // 3. Anthropic Messages: saturating sum on message_delta
    let anth_model = Model::anthropic_messages("claude-sonnet-4-6", "http://mock.local");
    let mut anth_dec = AnthropicAdapter.new_decoder(&anth_model);
    anth_dec
        .on_event(
            &SseEvent {
                event: Some("message_delta".into()),
                data: json!({
                    "type": "message_delta",
                    "delta": { "stop_reason": "end_turn" },
                    "usage": {
                        "input_tokens": u64::MAX,
                        "output_tokens": 50u64,
                        "cache_read_input_tokens": 10u64,
                        "cache_creation_input_tokens": 10u64
                    }
                })
                .to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    assert_eq!(anth_dec.partial_message().usage.total_tokens, u64::MAX);
}

/// P2: An empty `response.content_part.added` (`part.type == "refusal"`) placeholder followed by
/// `response.incomplete` (`max_output_tokens`) with zero refusal text must NOT set
/// `StopReason::Refusal` or bypass empty-response detection/retry.
#[tokio::test]
async fn responses_empty_refusal_placeholder_followed_by_incomplete_is_empty_not_refusal() {
    use cordis_agent_provider::{
        EmptyResponseReason, HttpRequest, HttpResponse, HttpTransport, ProviderErrorKind,
        ProviderService, RetryConfig, StreamOptions,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct EmptyRefusalOnceTransport(AtomicUsize);
    #[async_trait::async_trait]
    impl HttpTransport for EmptyRefusalOnceTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let attempt = self.0.fetch_add(1, Ordering::SeqCst);
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_string(), "text/event-stream".to_string());
            let sse = if attempt == 0 {
                concat!(
                    "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\"}}\n\n",
                    "data: {\"type\":\"response.content_part.added\",\"output_index\":0,\"content_index\":0,\"part\":{\"type\":\"refusal\",\"refusal\":\"\"}}\n\n",
                    "data: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n",
                )
            } else {
                concat!(
                    "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"msg_2\",\"type\":\"message\",\"role\":\"assistant\"}}\n\n",
                    "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"recovered\"}\n\n",
                    "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"msg_2\",\"type\":\"message\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n",
                )
            };
            Ok(HttpResponse {
                status: 200,
                headers,
                body: Box::pin(futures_util::stream::iter(vec![Ok(
                    bytes::Bytes::from_static(sse.as_bytes()),
                )])),
            })
        }
    }

    let model = Model::openai_responses("gpt-4.1", "http://mock.local/v1");

    // 1. Without retry: must fail as EmptyResponse::NoContent (NOT Ok(StopReason::Refusal)).
    let svc_no_retry =
        ProviderService::with_transport(Arc::new(EmptyRefusalOnceTransport(AtomicUsize::new(0))));
    let err = svc_no_retry
        .complete(
            model.clone(),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 0,
                    retry_on_empty_response: false,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect_err(
            "empty refusal placeholder + incomplete(max_output_tokens) must be empty error",
        );
    assert_eq!(
        err.kind,
        ProviderErrorKind::EmptyResponse {
            reason: EmptyResponseReason::NoContent
        }
    );

    // 2. With retry_on_empty_response=true: retries and succeeds on attempt 2.
    let svc_retry =
        ProviderService::with_transport(Arc::new(EmptyRefusalOnceTransport(AtomicUsize::new(0))));
    let msg = svc_retry
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 1,
                    initial_backoff: std::time::Duration::from_millis(1),
                    max_backoff: std::time::Duration::from_millis(5),
                    retry_on_empty_response: true,
                }),
                ..Default::default()
            },
        )
        .await
        .expect("empty refusal placeholder must trigger empty-response retry");
    assert_eq!(msg.text(), "recovered");
    assert_eq!(msg.stop_reason, StopReason::Stop);
}

/// P2: When a compatible Responses endpoint omits `content_index`, consecutive `response.refusal.delta`
/// events following non-empty `output_text` in the same output item must coalesce into ONE split
/// refusal slot rather than creating a new block per delta.
#[test]
fn responses_omitted_content_index_coalesces_consecutive_refusal_deltas_into_one_slot() {
    let model = Model::openai_responses("gpt-4.1", "http://mock.local/v1");
    let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = DecoderSink::default();

    let events = [
        json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": { "id": "msg_mix", "type": "message", "role": "assistant" }
        }),
        // Omit `content_index` on every delta (compatible endpoint behavior).
        json!({
            "type": "response.output_text.delta",
            "output_index": 0,
            "delta": "Safe prefix. "
        }),
        json!({
            "type": "response.output_text.delta",
            "output_index": 0,
            "delta": "More safe text."
        }),
        json!({
            "type": "response.refusal.delta",
            "output_index": 0,
            "delta": "Cannot "
        }),
        json!({
            "type": "response.refusal.delta",
            "output_index": 0,
            "delta": "answer "
        }),
        json!({
            "type": "response.refusal.delta",
            "output_index": 0,
            "delta": "the rest."
        }),
        json!({
            "type": "response.output_item.done",
            "output_index": 0,
            "item": { "id": "msg_mix", "type": "message" }
        }),
        json!({
            "type": "response.completed",
            "response": { "status": "completed" }
        }),
    ];

    for payload in events {
        decoder
            .on_event(
                &cordis_agent_provider::sse::SseEvent {
                    event: None,
                    data: payload.to_string(),
                    id: None,
                },
                &mut sink,
            )
            .unwrap();
    }

    let (msg, saw_terminal) = decoder.finish();
    assert!(saw_terminal);
    assert_eq!(msg.stop_reason, StopReason::Refusal);
    assert_eq!(
        msg.content.len(),
        2,
        "consecutive omitted-content_index refusal deltas must share ONE split slot, got: {:?}",
        msg.content
    );
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Text {
            text,
            is_refusal: false,
            item_id: Some(id),
            ..
        } if text == "Safe prefix. More safe text." && id == "msg_mix"
    ));
    assert!(matches!(
        &msg.content[1],
        ContentBlock::Text {
            text,
            is_refusal: true,
            item_id: Some(id),
            ..
        } if text == "Cannot answer the rest." && id == "msg_mix"
    ));

    // Verify next-turn replay reassembles ONE message with ONE output_text part and ONE refusal part.
    let ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("question"),
            Message::Assistant(msg),
            Message::user_text("follow-up"),
        ],
        tools: vec![],
        ..Default::default()
    };
    let req = OpenAiResponsesAdapter
        .build_request(&model, &ctx, &StreamOptions::default(), None)
        .unwrap();
    let input = req.payload["input"].as_array().unwrap();
    let assistant_msg = input
        .iter()
        .find(|item| item["type"] == "message" && item["role"] == "assistant")
        .expect("assistant message must be replayed");
    let parts = assistant_msg["content"].as_array().unwrap();
    assert_eq!(
        parts.len(),
        2,
        "replay must contain exactly 2 parts: {parts:?}"
    );
    assert_eq!(parts[0]["type"], "output_text");
    assert_eq!(parts[0]["text"], "Safe prefix. More safe text.");
    assert_eq!(parts[1]["type"], "refusal");
    assert_eq!(parts[1]["refusal"], "Cannot answer the rest.");
}

/// P2: On an omitted-`content_index` stream, once a fallback refusal slot closes via
/// `response.content_part.done`, a subsequent independent refusal part must allocate a fresh slot
/// (never emit `TextDelta` after `TextEnd`, never miss a `TextEnd`, and never merge two separate
/// refusal blocks into one).
#[test]
fn responses_omitted_content_index_does_not_reuse_closed_fallback_refusal_slot() {
    use std::collections::BTreeSet;

    let assert_stream_invariants = |events: &[AssistantMessageEvent]| {
        let mut started: BTreeSet<usize> = BTreeSet::new();
        let mut closed: BTreeSet<usize> = BTreeSet::new();
        for ev in events {
            match ev {
                AssistantMessageEvent::TextStart { content_index } => {
                    assert!(
                        !closed.contains(content_index),
                        "TextStart emitted on already-closed slot {content_index}: {events:?}"
                    );
                    assert!(
                        started.insert(*content_index),
                        "duplicate TextStart on slot {content_index}: {events:?}"
                    );
                }
                AssistantMessageEvent::TextDelta { content_index, .. } => {
                    assert!(
                        started.contains(content_index),
                        "TextDelta before TextStart on slot {content_index}: {events:?}"
                    );
                    assert!(
                        !closed.contains(content_index),
                        "TextDelta emitted AFTER TextEnd on slot {content_index}: {events:?}"
                    );
                }
                AssistantMessageEvent::TextEnd { content_index, .. } => {
                    assert!(
                        started.contains(content_index),
                        "TextEnd without TextStart on slot {content_index}: {events:?}"
                    );
                    assert!(
                        closed.insert(*content_index),
                        "duplicate TextEnd on slot {content_index}: {events:?}"
                    );
                }
                _ => {}
            }
        }
        assert_eq!(
            started, closed,
            "every started text slot must have a matching TextEnd: {events:?}"
        );
    };

    let model = Model::openai_responses("gpt-4.1", "http://mock.local/v1");

    // Case 1: output_text + two independent refusal parts with `content_part.added` and
    // `content_part.done`, all omitting `content_index`.
    {
        let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let events = [
            json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": { "id": "msg_two_refusals", "type": "message", "role": "assistant" }
            }),
            json!({
                "type": "response.content_part.added",
                "output_index": 0,
                "part": { "type": "output_text", "text": "" }
            }),
            json!({
                "type": "response.output_text.delta",
                "output_index": 0,
                "delta": "Safe intro."
            }),
            json!({
                "type": "response.content_part.done",
                "output_index": 0,
                "part": { "type": "output_text", "text": "Safe intro." }
            }),
            // First refusal part (omitted content_index).
            json!({
                "type": "response.content_part.added",
                "output_index": 0,
                "part": { "type": "refusal", "refusal": "" }
            }),
            json!({
                "type": "response.refusal.delta",
                "output_index": 0,
                "delta": "First "
            }),
            json!({
                "type": "response.refusal.delta",
                "output_index": 0,
                "delta": "refusal."
            }),
            json!({
                "type": "response.refusal.done",
                "output_index": 0,
                "refusal": "First refusal."
            }),
            json!({
                "type": "response.content_part.done",
                "output_index": 0,
                "part": { "type": "refusal", "refusal": "First refusal." }
            }),
            // Second independent refusal part (omitted content_index).
            json!({
                "type": "response.content_part.added",
                "output_index": 0,
                "part": { "type": "refusal", "refusal": "" }
            }),
            json!({
                "type": "response.refusal.delta",
                "output_index": 0,
                "delta": "Second "
            }),
            json!({
                "type": "response.refusal.delta",
                "output_index": 0,
                "delta": "refusal."
            }),
            json!({
                "type": "response.refusal.done",
                "output_index": 0,
                "refusal": "Second refusal."
            }),
            json!({
                "type": "response.content_part.done",
                "output_index": 0,
                "part": { "type": "refusal", "refusal": "Second refusal." }
            }),
            json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": { "id": "msg_two_refusals", "type": "message" }
            }),
            json!({
                "type": "response.completed",
                "response": { "status": "completed" }
            }),
        ];
        for payload in events {
            decoder
                .on_event(
                    &cordis_agent_provider::sse::SseEvent {
                        event: None,
                        data: payload.to_string(),
                        id: None,
                    },
                    &mut sink,
                )
                .unwrap();
        }
        assert_stream_invariants(&sink.events);

        let (msg, saw_terminal) = decoder.finish();
        assert!(saw_terminal);
        assert_eq!(msg.stop_reason, StopReason::Refusal);
        assert_eq!(
            msg.content.len(),
            3,
            "two independent refusal parts must not merge into one block: {:?}",
            msg.content
        );
        assert!(matches!(
            &msg.content[0],
            ContentBlock::Text { text, is_refusal: false, item_id: Some(id), .. }
                if text == "Safe intro." && id == "msg_two_refusals"
        ));
        assert!(matches!(
            &msg.content[1],
            ContentBlock::Text { text, is_refusal: true, item_id: Some(id), .. }
                if text == "First refusal." && id == "msg_two_refusals"
        ));
        assert!(matches!(
            &msg.content[2],
            ContentBlock::Text { text, is_refusal: true, item_id: Some(id), .. }
                if text == "Second refusal." && id == "msg_two_refusals"
        ));

        // Next-turn replay must reassemble all 3 parts under one assistant message item.
        let ctx = Context {
            system_prompt: None,
            messages: vec![
                Message::user_text("q"),
                Message::Assistant(msg),
                Message::user_text("next"),
            ],
            tools: vec![],
            ..Default::default()
        };
        let req = OpenAiResponsesAdapter
            .build_request(&model, &ctx, &StreamOptions::default(), None)
            .unwrap();
        let input = req.payload["input"].as_array().unwrap();
        let assistant_msg = input
            .iter()
            .find(|item| item["type"] == "message" && item["role"] == "assistant")
            .expect("assistant message must be replayed");
        let parts = assistant_msg["content"].as_array().unwrap();
        assert_eq!(parts.len(), 3, "expected 3 replayed parts: {parts:?}");
        assert_eq!(parts[0]["type"], "output_text");
        assert_eq!(parts[0]["text"], "Safe intro.");
        assert_eq!(parts[1]["type"], "refusal");
        assert_eq!(parts[1]["refusal"], "First refusal.");
        assert_eq!(parts[2]["type"], "refusal");
        assert_eq!(parts[2]["refusal"], "Second refusal.");
    }

    // Case 2: two consecutive omitted-`content_index` refusal parts WITHOUT preceding output_text
    // (and without `content_part.added` on the second refusal).
    {
        let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
        let mut sink = DecoderSink::default();
        let events = [
            json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": { "id": "msg_only_refusals", "type": "message", "role": "assistant" }
            }),
            json!({
                "type": "response.refusal.delta",
                "output_index": 0,
                "delta": "R1"
            }),
            json!({
                "type": "response.content_part.done",
                "output_index": 0,
                "part": { "type": "refusal", "refusal": "R1" }
            }),
            json!({
                "type": "response.refusal.delta",
                "output_index": 0,
                "delta": "R2"
            }),
            json!({
                "type": "response.content_part.done",
                "output_index": 0,
                "part": { "type": "refusal", "refusal": "R2" }
            }),
            json!({
                "type": "response.completed",
                "response": { "status": "completed" }
            }),
        ];
        for payload in events {
            decoder
                .on_event(
                    &cordis_agent_provider::sse::SseEvent {
                        event: None,
                        data: payload.to_string(),
                        id: None,
                    },
                    &mut sink,
                )
                .unwrap();
        }
        assert_stream_invariants(&sink.events);
        let (msg, saw_terminal) = decoder.finish();
        assert!(saw_terminal);
        assert_eq!(msg.content.len(), 2, "{:?}", msg.content);
        assert!(matches!(
            &msg.content[0],
            ContentBlock::Text { text, is_refusal: true, .. } if text == "R1"
        ));
        assert!(matches!(
            &msg.content[1],
            ContentBlock::Text { text, is_refusal: true, .. } if text == "R2"
        ));
    }
}

#[tokio::test]
async fn r4_p0_executor_caps_pending_events_and_total_message_bytes() {
    // 1. Non-substantive event flood (empty text blocks without substantive deltas) must fail
    //    closed with Protocol rather than growing `pending_events` unboundedly before `Start`.
    let mut flood_sse = String::new();
    flood_sse.push_str(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m_flood\",\"usage\":{\"input_tokens\":1,\"output_tokens\":0}}}\n\n",
    );
    for i in 0..200usize {
        flood_sse.push_str(&format!(
            "event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":{i},\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n"
        ));
        flood_sse.push_str(&format!(
            "event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":{i}}}\n\n"
        ));
    }
    // Append a real text block at the end so without the pre-start pending cap this stream would
    // succeed with Ok("ok") instead of failing closed with Protocol mid-stream.
    flood_sse.push_str(
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":200,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
    );
    flood_sse.push_str(
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":200,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
    );
    flood_sse.push_str(
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":200}\n\n",
    );
    flood_sse.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");

    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let tape_pending = TapeEntry {
        url: "http://mock.local/v1/messages".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers.clone(),
        chunks: vec![flood_sse.into_bytes()],
        send_error: None,
        stream_error: None,
    };
    let svc =
        ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![tape_pending])));
    let err = svc
        .complete(
            Model::anthropic_messages("claude-sonnet-4", "http://mock.local"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect_err("non-substantive pending_events flood must fail closed with Protocol");
    assert_eq!(err.kind, ProviderErrorKind::Protocol);

    // 2. Repeated 1 MiB text deltas exceeding 32 MiB total accumulated message cap must fail
    //    closed with Protocol even though each single SSE line/event is well under 4 MiB.
    let one_mib_text = "a".repeat(1024 * 1024);
    let chunk_frame = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{one_mib_text}\"}}}}]}}\n\n"
    )
    .into_bytes();
    let mut chunks = Vec::with_capacity(41);
    for _ in 0..40 {
        chunks.push(chunk_frame.clone());
    }
    chunks.push(b"data: [DONE]\n\n".to_vec());
    let tape_total = TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers,
        chunks,
        send_error: None,
        stream_error: None,
    };
    let svc2 =
        ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![tape_total])));
    let err2 = svc2
        .complete(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect_err("accumulated response exceeding total message byte cap must fail closed");
    assert_eq!(err2.kind, ProviderErrorKind::Protocol);
}

#[tokio::test]
async fn r5_p1_responses_message_meta_and_tape_recorder_cannot_bypass_memory_caps() {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());

    // 1. Over 1024 `response.output_item.added` (`type="message"`) entries must hit `max_content_blocks`
    //    even with zero text deltas.
    let mut meta_count_sse = String::new();
    for i in 0..1200usize {
        meta_count_sse.push_str(&format!(
            "event: response.output_item.added\ndata: {{\"type\":\"response.output_item.added\",\"output_index\":{i},\"item\":{{\"type\":\"message\",\"id\":\"msg_{i}\",\"phase\":\"commentary\"}}}}\n\n"
        ));
    }
    meta_count_sse.push_str(
        "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"ok\"}\n\n",
    );
    meta_count_sse.push_str(
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n",
    );
    let tape_count = TapeEntry {
        url: "http://mock.local/v1/responses".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers.clone(),
        chunks: vec![meta_count_sse.into_bytes()],
        send_error: None,
        stream_error: None,
    };
    let svc1 =
        ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![tape_count])));
    let err1 = svc1
        .complete(
            Model::openai_responses("gpt-5.4", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect_err("message_meta entry count flood must fail closed with Protocol");
    assert_eq!(err1.kind, ProviderErrorKind::Protocol);

    // 2. Large `item.id` strings across `message_meta` entries exceeding 32 MiB must hit
    //    `max_total_message_bytes` even with zero text deltas.
    let big_id = "m".repeat(1024 * 1024);
    let mut meta_bytes_chunks = Vec::with_capacity(42);
    for i in 0..40usize {
        meta_bytes_chunks.push(
            format!(
                "event: response.output_item.added\ndata: {{\"type\":\"response.output_item.added\",\"output_index\":{i},\"item\":{{\"type\":\"message\",\"id\":\"{big_id}\"}}}}\n\n"
            )
            .into_bytes(),
        );
    }
    meta_bytes_chunks.push(
        b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"ok\"}\n\n"
            .to_vec(),
    );
    meta_bytes_chunks.push(
        b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
            .to_vec(),
    );
    let tape_bytes = TapeEntry {
        url: "http://mock.local/v1/responses".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers.clone(),
        chunks: meta_bytes_chunks,
        send_error: None,
        stream_error: None,
    };
    let svc2 =
        ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![tape_bytes])));
    let err2 = svc2
        .complete(
            Model::openai_responses("gpt-5.4", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect_err("message_meta byte flood must fail closed with Protocol");
    assert_eq!(err2.kind, ProviderErrorKind::Protocol);

    // 3. TapeRecorder must enforce a bounded byte cap on recorded streams (e.g. SSE heartbeat flood).
    struct HeartbeatFloodTransport {
        chunk: Bytes,
        count: usize,
    }
    #[async_trait]
    impl HttpTransport for HeartbeatFloodTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let chunk = self.chunk.clone();
            let total = self.count;
            let stream = futures_util::stream::unfold(0usize, move |i| {
                let chunk = chunk.clone();
                async move {
                    if i < total {
                        Some((Ok(chunk), i + 1))
                    } else {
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
    let mut hb = Vec::with_capacity(1024 * 1024);
    while hb.len() < 1024 * 1024 {
        hb.extend_from_slice(b": keep-alive\n");
    }
    let recorder = Arc::new(TapeRecorder::new(Arc::new(HeartbeatFloodTransport {
        chunk: Bytes::from(hb),
        count: 70, // 70 MiB > 64 MiB default tape cap
    })));
    let svc3 = ProviderService::with_transport(recorder.clone());
    let err3 = svc3
        .complete(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect_err("TapeRecorder must fail closed with Protocol when recording exceeds byte cap");
    assert_eq!(err3.kind, ProviderErrorKind::Protocol);
    let recorded_bytes: usize = recorder.entries()[0].chunks.iter().map(Vec::len).sum();
    assert!(
        recorded_bytes <= 64 * 1024 * 1024,
        "TapeRecorder must stop recording at cap, observed {recorded_bytes} bytes"
    );
}
