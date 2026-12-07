use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::App;
use elfin_ir::redact_url;
use elfin_provider::sse::SseEvent;
use elfin_provider::{
    AnthropicAdapter, ApiAdapter, AssistantMessageEvent, AssistantMessageEventStream, ContentBlock,
    Context, DecoderSink, HttpRequest, HttpResponse, HttpTransport, Model,
    OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ProviderError, ProviderErrorKind,
    ProviderPlugin, RetryConfig, StreamLimits, StreamOptions,
};
use futures_util::stream;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn p1_redact_url_handles_protocol_relative_userinfo() {
    assert_eq!(
        redact_url("//user:secret@example.com/v1"),
        "//[REDACTED]@example.com/v1"
    );
    assert_eq!(
        redact_url("//example.com/models@latest"),
        "//example.com/models@latest"
    );
}

#[test]
fn p1_provider_error_separates_code_and_type_and_bounds_message() {
    let body = json!({
        "error": {
            "code": 429,
            "type": "rate_limit_error",
            "message": "m".repeat(2500),
        }
    })
    .to_string();
    let err = ProviderError::from_http_status(200, &body, None);
    assert_eq!(err.kind, ProviderErrorKind::RateLimited);
    assert!(err.message.len() <= 1100);
}

#[tokio::test]
async fn p1_event_stream_producer_drop_delivers_protocol_error() {
    let (prod, mut stream, _cancel) = AssistantMessageEventStream::channel(4);
    drop(prod);
    let ev = stream.next().await.expect("terminal error event");
    assert!(matches!(
        ev,
        AssistantMessageEvent::Error {
            error: ProviderErrorKind::Protocol,
            ..
        }
    ));
    let err = stream.result().await.expect_err("protocol error");
    assert_eq!(err.kind, ProviderErrorKind::Protocol);
}

#[test]
fn p1_http_response_is_sse_checks_exact_media_type() {
    let sse = HttpResponse {
        status: 200,
        headers: BTreeMap::from([(
            "content-type".into(),
            "text/event-stream; charset=utf-8".into(),
        )]),
        body: Box::pin(stream::empty()),
    };
    assert!(sse.is_sse());

    let fake_sse = HttpResponse {
        status: 200,
        headers: BTreeMap::from([(
            "content-type".into(),
            "text/plain; note=text/event-stream".into(),
        )]),
        body: Box::pin(stream::empty()),
    };
    assert!(!fake_sse.is_sse());
}

struct StaticJsonTransport {
    body: String,
}

#[async_trait]
impl HttpTransport for StaticJsonTransport {
    async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let bytes = Bytes::from(self.body.clone());
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: Box::pin(stream::once(async move { Ok(bytes) })),
        })
    }
}

#[tokio::test]
async fn p1_non_sse_error_false_and_request_bad_request_validation() {
    let transport = Arc::new(StaticJsonTransport {
        body: json!({ "error": false, "ok": true }).to_string(),
    });
    let app = App::new();
    let plugin = Arc::new(ProviderPlugin::with_transport(transport));
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn cordis::core::Plugin>,
        json!({}),
    )
    .await
    .expect("mount provider");
    let svc = plugin.service().expect("resolve provider");
    let model = Model::openai_completions("gpt-test", "https://api.example.com/v1");
    let ctx = Context {
        messages: vec![elfin_provider::Message::user_text("hi")],
        system_prompt: None,
        tools: Vec::new(),
        tool_choice: None,
    };

    let mut stream = svc
        .stream(model.clone(), ctx.clone(), StreamOptions::default())
        .expect("stream handle");
    let err = stream
        .result()
        .await
        .expect_err("non-sse error=false must fail");
    assert_eq!(err.kind, ProviderErrorKind::Protocol);

    let bad_retry = svc.stream(
        model.clone(),
        ctx.clone(),
        StreamOptions {
            retry: Some(RetryConfig {
                max_retries: 1,
                initial_backoff: Duration::from_secs(5),
                max_backoff: Duration::from_secs(1),
                retry_on_empty_response: false,
            }),
            ..StreamOptions::default()
        },
    );
    assert!(matches!(
        bad_retry,
        Err(ProviderError {
            kind: ProviderErrorKind::BadRequest,
            ..
        })
    ));

    let bad_limits = svc.stream(
        model,
        ctx,
        StreamOptions {
            limits: Some(StreamLimits {
                max_content_blocks: 0,
                ..StreamLimits::default()
            }),
            ..StreamOptions::default()
        },
    );
    assert!(matches!(
        bad_limits,
        Err(ProviderError {
            kind: ProviderErrorKind::BadRequest,
            ..
        })
    ));
}

#[test]
fn p1_openai_completions_null_reasoning_block_limit_and_index_collision() {
    let model = Model::openai_completions("gpt-test", "https://api.example.com/v1");
    let adapter = OpenAiCompletionsAdapter;
    let mut dec = adapter.new_decoder(&model);
    let mut sink = DecoderSink::with_max_content_blocks(16);

    let ev1 = SseEvent {
        id: None,
        event: None,
        data: json!({
            "choices": [{
                "delta": {
                    "reasoning_content": null,
                    "reasoning": "step one",
                    "tool_calls": [
                        { "index": 0, "id": "call_a", "function": { "name": "f1", "arguments": "{}" } },
                        { "index": 0, "id": "call_b", "function": { "name": "f2", "arguments": "{}" } }
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        })
        .to_string(),
    };
    dec.on_event(&ev1, &mut sink).expect("decode");
    dec.on_eof(&mut sink).expect("eof");
    let (msg, _) = dec.finish();
    assert!(
        matches!(&msg.content[0], ContentBlock::Thinking { thinking, .. } if thinking == "step one")
    );
    let tool_ids: Vec<&str> = msg
        .content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::ToolCall { id, .. } => Some(id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(tool_ids, vec!["call_a", "call_b"]);

    // Enforce max_content_blocks on Thinking/Text.
    let mut dec2 = adapter.new_decoder(&model);
    let mut tight_sink = DecoderSink::with_max_content_blocks(1);
    let ev2 = SseEvent {
        id: None,
        event: None,
        data: json!({
            "choices": [{ "delta": { "reasoning": "r", "content": "t" } }]
        })
        .to_string(),
    };
    let err = dec2
        .on_event(&ev2, &mut tight_sink)
        .expect_err("must enforce block limit");
    assert_eq!(err.kind, ProviderErrorKind::Protocol);
}

#[test]
fn p1_anthropic_block_limit_and_closed_slot_immutability() {
    let model = Model::anthropic_messages("claude-test", "https://api.anthropic.com");
    let adapter = AnthropicAdapter;
    let mut dec = adapter.new_decoder(&model);
    let mut sink = DecoderSink::with_max_content_blocks(4);

    for (ev_name, payload) in [
        (
            "content_block_start",
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ),
        (
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "hello"}}),
        ),
        (
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ),
        (
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": " LATE"}}),
        ),
        ("message_stop", json!({"type": "message_stop"})),
    ] {
        dec.on_event(
            &SseEvent {
                id: None,
                event: Some(ev_name.into()),
                data: payload.to_string(),
            },
            &mut sink,
        )
        .expect("decode");
    }
    let (msg, _) = dec.finish();
    assert_eq!(msg.text(), "hello");

    let mut dec2 = adapter.new_decoder(&model);
    let mut tight = DecoderSink::with_max_content_blocks(1);
    dec2.on_event(
        &SseEvent {
            id: None,
            event: Some("content_block_start".into()),
            data: json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": "a"}}).to_string(),
        },
        &mut tight,
    )
    .expect("first block");
    let err = dec2
        .on_event(
            &SseEvent {
                id: None,
                event: Some("content_block_start".into()),
                data: json!({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": "b"}}).to_string(),
            },
            &mut tight,
        )
        .expect_err("second block exceeds limit");
    assert_eq!(err.kind, ProviderErrorKind::Protocol);
}

#[test]
fn p1_openai_responses_closed_slot_summary_index_empty_id_and_failed_usage() {
    let model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
    let adapter = OpenAiResponsesAdapter;
    let mut dec = adapter.new_decoder(&model);
    let mut sink = DecoderSink::with_max_content_blocks(8);

    for payload in [
        json!({"type": "response.output_item.added", "output_index": 0, "item": {"type": "reasoning", "id": ""}}),
        json!({"type": "response.reasoning_summary_text.delta", "output_index": 0, "summary_index": 0, "delta": "part1"}),
        json!({"type": "response.reasoning_summary_text.delta", "output_index": 0, "summary_index": 1, "delta": "part2"}),
        json!({"type": "response.output_item.done", "output_index": 0, "item": {"type": "reasoning", "id": ""}}),
        json!({"type": "response.reasoning_summary_text.delta", "output_index": 0, "summary_index": 1, "delta": " LATE"}),
        json!({"type": "response.output_item.added", "output_index": 1, "item": {"type": "message", "id": ""}}),
        json!({"type": "response.output_text.delta", "output_index": 1, "content_index": 0, "delta": "ok"}),
        json!({"type": "response.output_item.done", "output_index": 1, "item": {"type": "message", "id": ""}}),
        json!({"type": "response.output_text.delta", "output_index": 1, "content_index": 0, "delta": " LATE"}),
        json!({"type": "response.completed", "response": {"usage": {"input_tokens": 5, "output_tokens": 3}}}),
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
        ContentBlock::Thinking { thinking, item_id, .. } if thinking == "part1\n\npart2" && item_id.is_none()
    ));
    assert!(matches!(
        &msg.content[1],
        ContentBlock::Text { text, item_id, .. } if text == "ok" && item_id.is_none()
    ));

    // response.failed with response.error: null + usage preservation
    let mut dec_fail = adapter.new_decoder(&model);
    let mut sink_fail = DecoderSink::with_max_content_blocks(8);
    let fail_err = dec_fail
        .on_event(
            &SseEvent {
                id: None,
                event: None,
                data: json!({
                    "type": "response.failed",
                    "response": {
                        "error": null,
                        "usage": { "input_tokens": 10, "output_tokens": 5 }
                    },
                    "error": { "code": "rate_limit_exceeded", "message": "slow down" }
                })
                .to_string(),
            },
            &mut sink_fail,
        )
        .expect_err("response.failed must return error");
    assert_eq!(fail_err.kind, ProviderErrorKind::RateLimited);
    let (failed_msg, _) = dec_fail.finish();
    assert_eq!(failed_msg.usage.input, 10);
    assert_eq!(failed_msg.usage.output, 5);
}
