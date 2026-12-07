use cordis::core::{App, CancelToken};
use elfin_provider::{
    Api, AssistantMessage, AssistantMessageEvent, ContentBlock, Context, EmptyResponseReason,
    HttpTransport, Message, Model, ProviderErrorKind, ProviderPlugin, ProviderService,
    ReqwestTransport, RetryConfig, SecretString, StopReason, StreamOptions, TapeEntry,
    TapeRecorder, TapeReplayTransport, TimeoutConfig, TimeoutPhase, PROVIDER_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct MockHttpReply {
    status: u16,
    content_type: &'static str,
    extra_headers: Vec<(&'static str, &'static str)>,
    /// Sequence of `(delay, bytes)` chunks written to the TCP socket.
    chunks: Vec<(Duration, Vec<u8>)>,
}

async fn start_mock_server(replies: Vec<MockHttpReply>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
    let captured_bodies = Arc::new(Mutex::new(Vec::<String>::new()));

    let q_clone = Arc::clone(&queue);
    let cap_clone = Arc::clone(&captured_bodies);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let reply = {
                let mut guard = q_clone.lock().unwrap();
                guard.pop_front()
            };
            let Some(reply) = reply else {
                break;
            };
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                // Read HTTP request headers + body (simple Content-Length parser).
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let n = socket.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let header_str = String::from_utf8_lossy(&buf[..header_end]);
                let content_len: usize = header_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let n = socket.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..]).into_owned();
                cap.lock().unwrap().push(body);

                let reason = match reply.status {
                    200 => "OK",
                    429 => "Too Many Requests",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let mut resp_head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n",
                    reply.status, reason, reply.content_type
                );
                for (k, v) in &reply.extra_headers {
                    resp_head.push_str(&format!("{k}: {v}\r\n"));
                }
                resp_head.push_str("\r\n");
                let _ = socket.write_all(resp_head.as_bytes()).await;

                for (delay, chunk) in reply.chunks {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if chunk.is_empty() {
                        continue;
                    }
                    let frame = format!("{:x}\r\n", chunk.len());
                    if socket.write_all(frame.as_bytes()).await.is_err() {
                        return;
                    }
                    if socket.write_all(&chunk).await.is_err() {
                        return;
                    }
                    if socket.write_all(b"\r\n").await.is_err() {
                        return;
                    }
                    let _ = socket.flush().await;
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
                let _ = socket.flush().await;
            });
        }
    });

    (format!("http://{addr}"), captured_bodies)
}

fn sse_reply(lines: &str) -> MockHttpReply {
    MockHttpReply {
        status: 200,
        content_type: "text/event-stream",
        extra_headers: vec![],
        chunks: vec![(Duration::ZERO, lines.as_bytes().to_vec())],
    }
}

#[tokio::test]
async fn openai_completions_stream_over_real_http_with_hooks() {
    let sse = concat!(
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"think...\"}}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello \"}}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"world\"}}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_time\",\"arguments\":\"{\\\"tz\\\":\"}}]}}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"UTC\\\"}\"}}]}}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":25,\"total_tokens\":125,\"prompt_tokens_details\":{\"cached_tokens\":40}}}\n\n",
        "data: [DONE]\n\n"
    );

    let (base_url, captured) = start_mock_server(vec![sse_reply(sse)]).await;
    let svc = ProviderService::with_transport(Arc::new(ReqwestTransport::new().unwrap()));
    let model = Model::openai_completions("gpt-4o", format!("{base_url}/v1"));

    let mut opts = StreamOptions {
        api_key: Some(SecretString::new("sk-test")),
        on_payload: Some(Arc::new(|_m, body| {
            body.as_object_mut()
                .unwrap()
                .insert("custom_hook_flag".to_string(), json!(true));
        })),
        ..Default::default()
    };
    opts.extra_body
        .insert("service_tier".to_string(), json!("flex"));

    let mut stream = svc
        .stream(
            model,
            Context {
                messages: vec![Message::user_text("what time is it")],
                ..Default::default()
            },
            opts,
        )
        .unwrap();

    let mut saw_partial_tool = false;
    while let Some(ev) = stream.next().await {
        if let AssistantMessageEvent::ToolCallDelta {
            partial_arguments: Some(_),
            ..
        } = ev
        {
            saw_partial_tool = true;
        }
    }
    let msg = stream.result().await.unwrap();
    assert!(saw_partial_tool);
    assert_eq!(msg.stop_reason, StopReason::ToolUse);
    assert_eq!(msg.usage.input, 60);
    assert_eq!(msg.usage.cache_read, 40);
    assert_eq!(msg.usage.output, 25);
    assert_eq!(msg.content.len(), 3);
    assert!(
        matches!(&msg.content[0], ContentBlock::Thinking { thinking, .. } if thinking == "think...")
    );
    assert!(matches!(&msg.content[1], ContentBlock::Text { text, .. } if text == "Hello world"));
    assert!(matches!(
        &msg.content[2],
        ContentBlock::ToolCall { id, name, arguments, parse_error: None, .. }
            if id == "call_1" && name == "get_time" && arguments == &json!({"tz": "UTC"})
    ));

    let req_json: Value = serde_json::from_str(&captured.lock().unwrap()[0]).unwrap();
    assert_eq!(req_json["custom_hook_flag"], true);
    assert_eq!(req_json["service_tier"], "flex");
}

#[tokio::test]
async fn openai_responses_stream_captures_encrypted_content_and_tools() {
    let sse = concat!(
        "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\"}}\n\n",
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_99\"}}\n\n",
        "event: response.reasoning_summary_text.delta\ndata: {\"type\":\"response.reasoning_summary_text.delta\",\"output_index\":0,\"delta\":\"plan\"}\n\n",
        "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_99\",\"encrypted_content\":\"ENC_BLOB\"}}\n\n",
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"call_id\":\"fc_1\",\"name\":\"calc\"}}\n\n",
        "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{\\\"x\\\":7}\"}\n\n",
        "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"call_id\":\"fc_1\",\"name\":\"calc\",\"arguments\":\"{\\\"x\\\":7}\"}}\n\n",
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":50,\"output_tokens\":10,\"total_tokens\":60,\"input_tokens_details\":{\"cached_tokens\":20}}}}\n\n"
    );

    let (base_url, _) = start_mock_server(vec![sse_reply(sse)]).await;
    let svc = ProviderService::with_transport(Arc::new(ReqwestTransport::new().unwrap()));
    let model = Model::openai_responses("o3", format!("{base_url}/v1"));

    let msg = svc
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("calc")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();

    assert_eq!(msg.response_id.as_deref(), Some("resp_1"));
    assert_eq!(msg.stop_reason, StopReason::ToolUse);
    assert_eq!(msg.usage.input, 30);
    assert_eq!(msg.usage.cache_read, 20);
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Thinking { thinking, signature: Some(s), item_id: Some(id) }
            if thinking == "plan" && s == "ENC_BLOB" && id == "rs_99"
    ));
    assert!(matches!(
        &msg.content[1],
        ContentBlock::ToolCall { id, name, arguments, .. }
            if id == "fc_1" && name == "calc" && arguments == &json!({"x": 7})
    ));
}

#[tokio::test]
async fn anthropic_stream_preserves_signature_and_malformed_tool_raw_args() {
    let sse = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":80,\"cache_read_input_tokens\":50,\"cache_creation_input_tokens\":10,\"output_tokens\":1}}}\n\n",
        "event: ping\ndata: {\"type\":\"ping\"}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hmm\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_123\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_bad\",\"name\":\"write_file\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"trunc\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":42}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    );

    let (base_url, _) = start_mock_server(vec![sse_reply(sse)]).await;
    let svc = ProviderService::with_transport(Arc::new(ReqwestTransport::new().unwrap()));
    let model = Model::anthropic_messages("claude-sonnet-4", base_url);

    let msg = svc
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("write")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();

    assert_eq!(msg.stop_reason, StopReason::Length);
    assert_eq!(msg.usage.input, 80);
    assert_eq!(msg.usage.cache_read, 50);
    assert_eq!(msg.usage.cache_write, 10);
    assert_eq!(msg.usage.output, 42);
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Thinking { thinking, signature: Some(s), .. } if thinking == "hmm" && s == "sig_123"
    ));
    assert!(matches!(
        &msg.content[1],
        ContentBlock::ToolCall { id, arguments, raw_arguments, parse_error: Some(_), .. }
            if id == "toolu_bad" && arguments.is_null() && raw_arguments == "{\"path\":\"trunc"
    ));
}

#[tokio::test]
async fn retry_before_first_chunk_and_never_retry_after_partial_output() {
    // 1. 429 with Retry-After: 0 -> succeeds on 2nd attempt
    let ok_sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"recovered\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    let (base_url, _) = start_mock_server(vec![
        MockHttpReply {
            status: 429,
            content_type: "application/json",
            extra_headers: vec![("Retry-After", "0")],
            chunks: vec![(
                Duration::ZERO,
                br#"{"error":{"message":"rate limited","type":"rate_limit_error"}}"#.to_vec(),
            )],
        },
        sse_reply(ok_sse),
    ])
    .await;

    let svc = ProviderService::with_transport(Arc::new(ReqwestTransport::new().unwrap()));
    let model = Model::openai_completions("gpt-4o", format!("{base_url}/v1"));
    let msg = svc
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 2,
                    initial_backoff: Duration::from_millis(5),
                    max_backoff: Duration::from_millis(20),
                    retry_on_empty_response: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(msg.text(), "recovered");

    // 2. Mid-stream error AFTER content emitted -> must NOT retry, must preserve partial text
    let mid_err_sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial text\"}}]}\n\n",
        "data: {\"error\":{\"message\":\"upstream died mid-stream\"}}\n\n"
    );
    let (base_url2, cap2) =
        start_mock_server(vec![sse_reply(mid_err_sse), sse_reply(ok_sse)]).await;
    let model2 = Model::openai_completions("gpt-4o", format!("{base_url2}/v1"));
    let mut stream = svc
        .stream(
            model2,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();

    let mut error_partial = None;
    while let Some(ev) = stream.next().await {
        if let AssistantMessageEvent::Error { partial, .. } = ev {
            error_partial = Some(partial);
        }
    }
    assert!(stream.result().await.is_err());
    assert_eq!(
        cap2.lock().unwrap().len(),
        1,
        "must not retry after emitting content"
    );
    assert_eq!(error_partial.unwrap().text(), "partial text");
}

#[tokio::test]
async fn empty_response_precision_handling() {
    let ok_sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";

    // Case 1: Premature EOF (0 bytes) -> retried automatically when retry_on_empty_response = true
    let (base_url, cap) = start_mock_server(vec![sse_reply(""), sse_reply(ok_sse)]).await;
    let svc = ProviderService::with_transport(Arc::new(ReqwestTransport::new().unwrap()));
    let model = Model::openai_completions("gpt-4o", format!("{base_url}/v1"));
    let msg = svc
        .complete(
            model,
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
    assert_eq!(msg.text(), "ok");
    assert_eq!(cap.lock().unwrap().len(), 2);

    // Case 2: Valid `[DONE]` with zero content -> EmptyResponse(NoContent) when retries disabled
    let no_content_sse = "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    let (base_url2, _) = start_mock_server(vec![sse_reply(no_content_sse)]).await;
    let model2 = Model::openai_completions("gpt-4o", format!("{base_url2}/v1"));
    let err = svc
        .complete(
            model2,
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
        .unwrap_err();
    assert_eq!(
        err.kind,
        ProviderErrorKind::EmptyResponse {
            reason: EmptyResponseReason::NoContent
        }
    );

    // Case 3: Thinking-only response (e.g. max_tokens exhausted in thinking) -> NOT empty error; returns Done!
    let thinking_only_sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"deep thought\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (base_url3, _) = start_mock_server(vec![sse_reply(thinking_only_sse)]).await;
    let model3 = Model::openai_completions("deepseek-reasoner", format!("{base_url3}/v1"));
    let msg3 = svc
        .complete(
            model3,
            Context {
                messages: vec![Message::user_text("hard problem")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(msg3.stop_reason, StopReason::Length);
    assert!(
        matches!(&msg3.content[0], ContentBlock::Thinking { thinking, .. } if thinking == "deep thought")
    );
}

#[tokio::test]
async fn cancel_token_and_idle_timeout_with_heartbeat_reset() {
    // 1. Heartbeat comment resets idle timeout (two 60ms gaps with 90ms idle timeout -> succeeds!)
    let (base_url, _) = start_mock_server(vec![MockHttpReply {
        status: 200,
        content_type: "text/event-stream",
        extra_headers: vec![],
        chunks: vec![
            (Duration::from_millis(40), b": keep-alive\n\n".to_vec()),
            (Duration::from_millis(55), b": keep-alive\n\n".to_vec()),
            (
                Duration::from_millis(55),
                b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"alive\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
                    .to_vec(),
            ),
        ],
    }])
    .await;
    let svc = ProviderService::with_transport(Arc::new(ReqwestTransport::new().unwrap()));
    let model = Model::openai_completions("gpt-4o", format!("{base_url}/v1"));
    let msg = svc
        .complete(
            model.clone(),
            Context {
                messages: vec![Message::user_text("ping")],
                ..Default::default()
            },
            StreamOptions {
                timeouts: Some(TimeoutConfig {
                    first_chunk: Duration::from_secs(2),
                    idle: Duration::from_millis(120),
                    total: Duration::from_secs(5),
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(msg.text(), "alive");

    // 2. CancelToken aborts slow stream promptly
    let (base_url2, _) = start_mock_server(vec![MockHttpReply {
        status: 200,
        content_type: "text/event-stream",
        extra_headers: vec![],
        chunks: vec![(
            Duration::from_secs(5),
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"late\"}}]}\n\n".to_vec(),
        )],
    }])
    .await;
    let token = CancelToken::new();
    let t_clone = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        t_clone.cancel();
    });
    let err = svc
        .complete(
            Model::openai_completions("gpt-4o", format!("{base_url2}/v1")),
            Context {
                messages: vec![Message::user_text("cancel me")],
                ..Default::default()
            },
            StreamOptions {
                cancel: Some(token),
                retry: Some(RetryConfig {
                    max_retries: 0,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Cancelled);

    // 3. Idle timeout fires when no chunk arrives
    let (base_url3, _) = start_mock_server(vec![MockHttpReply {
        status: 200,
        content_type: "text/event-stream",
        extra_headers: vec![],
        chunks: vec![
            (
                Duration::ZERO,
                b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"first\"}}]}\n\n"
                    .to_vec(),
            ),
            (Duration::from_secs(2), b"data: [DONE]\n\n".to_vec()),
        ],
    }])
    .await;
    let err3 = svc
        .complete(
            Model::openai_completions("gpt-4o", format!("{base_url3}/v1")),
            Context {
                messages: vec![Message::user_text("stall")],
                ..Default::default()
            },
            StreamOptions {
                timeouts: Some(TimeoutConfig {
                    first_chunk: Duration::from_secs(2),
                    idle: Duration::from_millis(80),
                    total: Duration::from_secs(5),
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        err3.kind,
        ProviderErrorKind::Timeout {
            phase: TimeoutPhase::Idle
        }
    );
}

#[tokio::test]
async fn cordis_plugin_dual_face_and_tape_record_replay() {
    let sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello from cordis\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    let (base_url, _) =
        start_mock_server(vec![sse_reply(sse), sse_reply(sse), sse_reply(sse)]).await;

    let recorder = Arc::new(TapeRecorder::new(Arc::new(
        ReqwestTransport::new().unwrap(),
    )));
    let app = App::new();
    let cfg = json!({
        "default_model": "fast",
        "providers": {
            "local": {
                "api": "openai-completions",
                "base_url": format!("{base_url}/v1"),
                "api_key": "sk-secret-value"
            }
        },
        "models": {
            "fast": {
                "id": "gpt-4o-mini",
                "provider": "local"
            }
        }
    });

    let provider_plugin = Arc::new(ProviderPlugin::with_transport(recorder.clone()));
    app.plugin(
        Arc::clone(&provider_plugin) as Arc<dyn cordis::core::Plugin>,
        cfg,
    )
    .await
    .unwrap();

    // 1. T1 host control-plane handle
    let svc = provider_plugin.service().unwrap();
    let msg = svc
        .complete(
            "fast",
            Context {
                messages: vec![Message::user_text("t1")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(msg.text(), "hello from cordis");

    // 2. JSON `call_iface` face (with correlation_id!)
    let session_ctx = app.root.with_correlation("sess-99");
    let wire_val = session_ctx
        .call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            json!({
                "context": {
                    "messages": [{"role": "user", "content": [{"type": "text", "text": "t2"}]}]
                }
            }),
        )
        .await
        .unwrap();
    let wire_msg: AssistantMessage = serde_json::from_value(wire_val).unwrap();
    assert_eq!(wire_msg.text(), "hello from cordis");

    // 3. Streaming `call_stream` face
    let mut async_stream = session_ctx
        .call_iface_stream(
            PROVIDER_SERVICE_KEY,
            1,
            "stream",
            json!({
                "model": "fast",
                "context": {
                    "messages": [{"role": "user", "content": [{"type": "text", "text": "stream"}]}]
                }
            }),
        )
        .unwrap();
    let mut saw_done = false;
    while let Some(chunk) = async_stream.next().await.unwrap() {
        let ev: AssistantMessageEvent = serde_json::from_value(chunk).unwrap();
        if let AssistantMessageEvent::Done { message, .. } = ev {
            assert_eq!(message.text(), "hello from cordis");
            saw_done = true;
        }
    }
    assert!(saw_done);

    // 4. Verify TapeRecorder redacted authorization header & replays offline with zero network!
    let entries: Vec<TapeEntry> = recorder.entries();
    assert_eq!(entries.len(), 3);
    assert_eq!(
        entries[0]
            .request_headers
            .get("authorization")
            .map(String::as_str),
        Some("[REDACTED]")
    );

    let replay_transport: Arc<dyn HttpTransport> = Arc::new(TapeReplayTransport::new(entries));
    let replay_app = App::new();
    let replay_plugin = Arc::new(ProviderPlugin::with_transport(replay_transport));
    replay_app
        .plugin(
            Arc::clone(&replay_plugin) as Arc<dyn cordis::core::Plugin>,
            json!({
                "providers": {
                    "local": {
                        "api": "openai-completions",
                        "base_url": "http://offline.invalid/v1"
                    }
                },
                "models": {
                    "fast": { "id": "gpt-4o-mini", "provider": "local" }
                }
            }),
        )
        .await
        .unwrap();
    let replay_svc = replay_plugin.service().unwrap();
    let replayed = replay_svc
        .complete(
            "fast",
            Context {
                messages: vec![Message::user_text("offline")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(replayed.text(), "hello from cordis");
    assert_eq!(replayed.api, Api::OpenAiCompletions);

    let _ = BTreeMap::<String, String>::new();
    app.close().await;
    replay_app.close().await;
}
