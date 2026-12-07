use async_trait::async_trait;
use bytes::Bytes;
use elfin_provider::{
    AnthropicAdapter, ApiAdapter, AssistantMessageEvent, ContentBlock, Context, DecoderSink,
    HttpRequest, HttpResponse, HttpTransport, Message, Model, OpenAiCompletionsAdapter,
    OpenAiResponsesAdapter, ProviderErrorExt, ProviderErrorKind, ProviderService, RetryConfig,
    StopReason, StreamOptions, TapeEntry, TapeRecorder, TapeReplayTransport,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// P2: Chat Completions classifies in-band SSE error objects (`invalid_api_key` -> `Auth`)
/// without retrying and preserves `provider.auth` on `ErrorPayload`.
#[tokio::test]
async fn chat_completions_sse_inband_auth_error_is_classified_and_not_retried() {
    struct CountingAuthErrTransport(Arc<AtomicUsize>);
    #[async_trait]
    impl HttpTransport for CountingAuthErrTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
    use elfin_provider::sse::SseEvent;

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
    use elfin_provider::{
        EmptyResponseReason, HttpRequest, HttpResponse, HttpTransport, ProviderErrorKind,
        ProviderService, RetryConfig, StreamOptions,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct EmptyRefusalOnceTransport(AtomicUsize);
    #[async_trait::async_trait]
    impl HttpTransport for EmptyRefusalOnceTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
                &elfin_provider::sse::SseEvent {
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
                    &elfin_provider::sse::SseEvent {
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
                    &elfin_provider::sse::SseEvent {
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
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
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
