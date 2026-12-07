use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::{App, CancelToken};
use elfin_provider::{
    parse_retry_after, transform_messages, AnthropicAdapter, Api, ApiAdapter, AssistantMessage,
    AssistantMessageEvent, ContentBlock, Context, DecoderSink, HttpRequest, HttpResponse,
    HttpTransport, Message, Model, OpenAiResponsesAdapter, ProviderError, ProviderErrorKind,
    ProviderPlugin, ProviderService, ReasoningEffort, RetryConfig, StopReason, StreamOptions,
    TapeEntry, TapeRecorder, TapeReplayTransport, TimeoutConfig, ToolResultMessage, Usage,
    UserContent, PROVIDER_SERVICE_KEY,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

/// Backpressure terminal delivery, zero-leak empty retry, encrypted-only ThinkingStart, Claude adaptive thinking, and stream correlation_id.
#[tokio::test]
async fn backpressure_terminal_delivery_empty_retry_encrypted_thinking_and_stream_cid() {
    // 1. Backpressure cancel delivers terminal Error even after 120ms delay before resuming drain.
    struct FloodStream(usize);
    impl futures_util::Stream for FloodStream {
        type Item = elfin_provider::Result<Bytes>;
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
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
                    tool_choice: Some(elfin_provider::ToolChoice::Required),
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
    use elfin_provider::config::official_env_var_for_base_url;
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
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
    assert!(input_arr[0].get("id").is_none() && input_arr[1].get("id").is_none());

    // 4 & 5. TapeRecorder preserves retry_after_ms/status/provider_code AND stream Error event exposes them.
    struct RateLimit60sTransport;
    #[async_trait]
    impl HttpTransport for RateLimit60sTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
            phase: elfin_provider::TimeoutPhase::Total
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
    let (prod, mut s_cs, _cancel) = elfin_provider::AssistantMessageEventStream::channel(8);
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
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let body = futures_util::stream::unfold((), |_| async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                None::<(elfin_provider::Result<Bytes>, ())>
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
                phase: elfin_provider::TimeoutPhase::Total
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
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
    let legacy_rec: elfin_provider::RecordedError = serde_json::from_str(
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
    use elfin_provider::sse::SseEvent;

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
    assert!(assistant_items[0].get("id").is_none());
    assert_eq!(assistant_items[0]["status"], "completed");
    let content_parts = assistant_items[0]["content"].as_array().unwrap();
    assert_eq!(content_parts.len(), 2);
    assert_eq!(content_parts[0]["type"], "output_text");
    assert_eq!(content_parts[0]["text"], "Safe prefix. ");
    assert_eq!(content_parts[1]["type"], "refusal");
    assert_eq!(content_parts[1]["refusal"], "Cannot assist further.");
}
