use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::App;
use cordis_agent_provider::{
    parse_retry_after, AnthropicAdapter, ApiAdapter, Context, HttpRequest, HttpResponse,
    HttpTransport, Message, Model, OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ProviderError,
    ProviderErrorKind, ProviderPlugin, ProviderService, RetryConfig, StopReason, StreamOptions,
    TapeRecorder, TapeReplayTransport, TimeoutConfig, PROVIDER_SERVICE_KEY,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

/// URL redaction, synchronous timeout validation, safe RFC 9110 dates, HTTP 200 error envelopes, aborted Tape entries, Anthropic strict tools, and Responses refusal replay.
#[tokio::test]
async fn url_redaction_timeout_validation_http_date_http200_and_refusal_replay() {
    // 1. URL credentials (query params & userinfo) are redacted in `list_models`, `HttpRequest::Debug`,
    //    and `TapeRecorder` / `TapeReplayTransport`.
    let req_dbg = format!(
        "{:?}",
        HttpRequest {
            url: "https://user:secret_pass@api.example.com/v1?api_key=SECRET_QTOKEN#frag".into(),
            headers: BTreeMap::new(),
            body: vec![],
        }
    );
    assert!(!req_dbg.contains("secret_pass"));
    assert!(!req_dbg.contains("SECRET_QTOKEN"));
    assert!(!req_dbg.contains("frag"));
    assert!(req_dbg.contains("[REDACTED]"));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![]),
        ))),
        json!({
            "providers": {
                "custom": {
                    "api": "openai-completions",
                    "base_url": "https://user:pw@proxy.local/v1?token=SYNTH_TOKEN_123"
                }
            },
            "models": {
                "m1": { "id": "gpt-4o", "provider": "custom" }
            }
        }),
    )
    .await
    .unwrap();
    let models_json = app
        .root
        .call_iface(PROVIDER_SERVICE_KEY, 1, "list_models", json!({}))
        .await
        .unwrap();
    let models_str = serde_json::to_string(&models_json).unwrap();
    assert!(!models_str.contains("SYNTH_TOKEN_123"));
    assert!(!models_str.contains("user:pw"));
    assert!(models_str.contains("proxy.local/v1?[REDACTED]"));

    // 2. Out-of-range timeouts return a structured `BadRequest` error synchronously instead of
    //    panicking inside the background task (tested on both JSON `complete` and `stream`).
    let bad_timeout_args = json!({
        "model": "m1",
        "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}] },
        "options": {
            "timeouts": {
                "total": { "secs": u64::MAX, "nanos": 0 },
                "first_chunk": { "secs": 1, "nanos": 0 },
                "idle": { "secs": 1, "nanos": 0 }
            }
        }
    });
    let bad_timeout_err = app
        .root
        .call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            bad_timeout_args.clone(),
        )
        .await
        .unwrap_err();
    let bad_payload = bad_timeout_err
        .downcast_ref::<cordis::abi::ErrorPayload>()
        .expect("complete timeout validation failure must carry ErrorPayload");
    assert_eq!(bad_payload.code, "provider.bad_request");
    assert_eq!(bad_payload.detail["kind"]["kind"], "bad_request");
    assert!(
        bad_timeout_err.to_string().contains("timeout"),
        "ErrorPayload.error must be plain text: {bad_timeout_err}"
    );

    let bad_stream_err = app
        .root
        .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "stream", bad_timeout_args)
        .err()
        .expect("stream with out-of-range timeout must fail synchronously");
    let bad_stream_payload = bad_stream_err
        .downcast_ref::<cordis::abi::ErrorPayload>()
        .expect("stream timeout validation failure must carry ErrorPayload");
    assert_eq!(bad_stream_payload.code, "provider.bad_request");
    assert_eq!(bad_stream_payload.detail["kind"]["kind"], "bad_request");
    assert!(
        bad_stream_err.to_string().contains("timeout"),
        "ErrorPayload.error must be plain text: {bad_stream_err}"
    );
    app.close().await;

    // 3. Out-of-range RFC 9110 Retry-After HTTP dates must never panic.
    assert_eq!(
        parse_retry_after("Sun, 06 Nov 999999999999999 08:49:37 GMT", UNIX_EPOCH),
        None
    );
    assert_eq!(
        parse_retry_after("Sun, 31 Feb 2026 08:49:37 GMT", UNIX_EPOCH),
        None
    );
    assert_eq!(
        parse_retry_after("Bad, 06 Nov 2026 08:49:37 GMT", UNIX_EPOCH),
        None
    );
    assert!(parse_retry_after("Sun, 06 Nov 2099 08:49:37 GMT", UNIX_EPOCH).is_some());

    // 4. HTTP 200 JSON error envelope indicating 429 rate limit + Retry-After header
    //    preserves `RateLimited` kind and `retry_after` duration.
    struct Http200RateLimitTransport;
    #[async_trait]
    impl HttpTransport for Http200RateLimitTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "application/json".to_string());
            h.insert("retry-after".to_string(), "30".to_string());
            let body =
                br#"{"error":{"code":429,"type":"rate_limit_exceeded","message":"Too many requests"}}"#
                    .to_vec();
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(body))])),
            })
        }
    }
    let svc_200 = ProviderService::with_transport(Arc::new(Http200RateLimitTransport));
    let model_cc = Model::openai_completions("gpt-4o", "http://mock.local/v1?api_key=SECRET_TAPE");
    let err_200 = svc_200
        .complete(
            model_cc.clone(),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 1,
                    max_backoff: Duration::from_secs(5),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_200.kind, ProviderErrorKind::RateLimited);
    assert_eq!(err_200.status, Some(429));
    assert_eq!(err_200.retry_after, Some(Duration::from_secs(30)));

    // 5. Aborted/timed-out request before response headers arrive records an explicit error
    //    in TapeRecorder (and redacts URL) instead of leaving `status: 0, send_error: None`.
    struct HangingSendTransport;
    #[async_trait]
    impl HttpTransport for HangingSendTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            tokio::time::sleep(Duration::from_secs(5)).await;
            unreachable!()
        }
    }
    let rec_hang = Arc::new(TapeRecorder::new(Arc::new(HangingSendTransport)));
    let svc_hang = ProviderService::with_transport(rec_hang.clone());
    let hang_err = svc_hang
        .complete(
            model_cc.clone(),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                timeouts: Some(TimeoutConfig {
                    total: Duration::from_millis(30),
                    first_chunk: Duration::from_millis(30),
                    idle: Duration::from_secs(5),
                }),
                retry: Some(RetryConfig {
                    max_retries: 0,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        hang_err.kind,
        ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::Total
        }
    );
    let recorded_entries = rec_hang.entries();
    assert_eq!(recorded_entries.len(), 1);
    assert!(!recorded_entries[0].url.contains("SECRET_TAPE"));
    assert!(
        recorded_entries[0].send_error.is_some(),
        "aborted send must record send_error instead of status: 0"
    );
    let replay_hang =
        ProviderService::with_transport(Arc::new(TapeReplayTransport::new(recorded_entries)));
    let replay_hang_err = replay_hang
        .complete(
            model_cc,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap_err();
    assert_ne!(
        replay_hang_err.kind,
        ProviderErrorKind::Upstream { status: Some(0) }
    );
    assert_eq!(
        replay_hang_err.kind,
        ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::Total
        }
    );

    // 6. Explicit `ToolDefinition.strict = Some(true)` is forwarded on Anthropic tool definitions.
    let anth_model = Model::anthropic_messages("claude-sonnet-4-6", "https://api.anthropic.com");
    let ctx_strict = Context {
        messages: vec![Message::user_text("use tool")],
        tools: vec![cordis_agent_provider::ToolDefinition {
            name: "strict_fn".into(),
            description: "desc".into(),
            parameters: json!({"type": "object", "properties": {}, "additionalProperties": false}),
            strict: Some(true),
        }],
        ..Default::default()
    };
    let anth_built = AnthropicAdapter
        .build_request(&anth_model, &ctx_strict, &StreamOptions::default(), None)
        .unwrap();
    assert_eq!(anth_built.payload["tools"][0]["strict"], json!(true));

    // 7. OpenAI Responses refusal preserves `"type": "refusal"` during stateless replay.
    struct RefusalRespTransport;
    #[async_trait]
    impl HttpTransport for RefusalRespTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let sse = concat!(
                "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"message\",\"id\":\"msg_ref_1\",\"role\":\"assistant\"}}\n\n",
                "event: response.refusal.delta\ndata: {\"type\":\"response.refusal.delta\",\"output_index\":0,\"delta\":\"I cannot help with that.\"}\n\n",
                "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"id\":\"msg_ref_1\",\"status\":\"completed\",\"content\":[{\"type\":\"refusal\",\"refusal\":\"I cannot help with that.\"}]}}\n\n",
                "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ref_1\",\"status\":\"completed\"}}\n\n",
            );
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                    sse.as_bytes(),
                ))])),
            })
        }
    }
    let resp_model = Model::openai_responses("gpt-5.4", "http://mock.local/v1");
    let svc_ref = ProviderService::with_transport(Arc::new(RefusalRespTransport));
    let ref_msg = svc_ref
        .complete(
            resp_model.clone(),
            Context {
                messages: vec![Message::user_text("bad request")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(ref_msg.stop_reason, StopReason::Refusal);
    let replay_ctx = Context {
        messages: vec![
            Message::user_text("bad request"),
            Message::Assistant(ref_msg),
            Message::user_text("ok, something else"),
        ],
        ..Default::default()
    };
    let resp_built = OpenAiResponsesAdapter
        .build_request(&resp_model, &replay_ctx, &StreamOptions::default(), None)
        .unwrap();
    let input = resp_built.payload["input"].as_array().unwrap();
    let asst_item = input
        .iter()
        .find(|it| it["role"] == "assistant")
        .expect("assistant refusal item present");
    assert_eq!(asst_item["id"], "msg_ref_1");
    assert_eq!(asst_item["content"][0]["type"], "refusal");
    assert_eq!(
        asst_item["content"][0]["refusal"],
        "I cannot help with that."
    );
}

/// BuiltRequest/Reqwest URL redaction, FirstChunk timeout retry replay in Tape, and non-shadowing HTTP 200 error field extraction.
#[tokio::test]
async fn built_request_reqwest_url_redaction_tape_retry_and_error_candidates() {
    // 1a. `BuiltRequest::Debug` redacts URL userinfo and query token.
    let m_secret = Model::openai_completions(
        "gpt-4o",
        "https://user:pw_secret@api.example.com/v1?api_key=SYNTH_BUILT_TOKEN",
    );
    let built = OpenAiCompletionsAdapter
        .build_request(
            &m_secret,
            &Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            &StreamOptions::default(),
            None,
        )
        .unwrap();
    let built_dbg = format!("{built:?}");
    assert!(!built_dbg.contains("pw_secret"));
    assert!(!built_dbg.contains("SYNTH_BUILT_TOKEN"));
    assert!(built_dbg.contains("[REDACTED]"));

    // 1b. `ReqwestTransport` connection failure on loopback redacts URL token from error message.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);
    let reqwest_tr = cordis_agent_provider::ReqwestTransport::new().unwrap();
    let net_err = reqwest_tr
        .send(HttpRequest {
            url: format!(
                "http://127.0.0.1:{closed_port}/v1/chat/completions?api_key=SYNTH_NET_TOKEN"
            ),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        })
        .await
        .err()
        .expect("closed loopback port must fail");
    assert_eq!(net_err.kind, ProviderErrorKind::Network);
    assert!(
        !net_err.message.contains("SYNTH_NET_TOKEN"),
        "network error leaked URL token: {}",
        net_err.message
    );
    assert!(net_err.message.contains("[REDACTED]"));

    // 2. First attempt times out on `FirstChunk` waiting for headers, second attempt succeeds.
    //    `TapeRecorder` must record `Timeout(FirstChunk)` for attempt 1 so `TapeReplayTransport`
    //    faithfully retries and consumes attempt 2.
    struct TimeoutThenOkTransport(AtomicUsize);
    #[async_trait]
    impl HttpTransport for TimeoutThenOkTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let attempt = self.0.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                unreachable!()
            }
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let sse = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"recovered\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_vec();
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(sse))])),
            })
        }
    }
    let rec = Arc::new(TapeRecorder::new(Arc::new(TimeoutThenOkTransport(
        AtomicUsize::new(0),
    ))));
    let svc_rec = ProviderService::with_transport(rec.clone());
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let retry_opts = StreamOptions {
        timeouts: Some(TimeoutConfig {
            first_chunk: Duration::from_millis(30),
            idle: Duration::from_secs(5),
            total: Duration::from_secs(5),
        }),
        retry: Some(RetryConfig {
            max_retries: 2,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
            retry_on_empty_response: false,
        }),
        ..Default::default()
    };
    let live_msg = svc_rec
        .complete(
            model.clone(),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            retry_opts.clone(),
        )
        .await
        .expect("second attempt should succeed");
    assert_eq!(live_msg.text(), "recovered");
    let entries = rec.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[0].send_error.as_ref().map(|e| e.kind.clone()),
        Some(ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::FirstChunk
        })
    );
    assert_eq!(entries[1].status, 200);

    let replay_tr = Arc::new(TapeReplayTransport::new(entries));
    let svc_replay = ProviderService::with_transport(replay_tr.clone());
    let replay_msg = svc_replay
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            retry_opts,
        )
        .await
        .expect("replay must retry on FirstChunk timeout and consume attempt 2");
    assert_eq!(replay_msg.text(), "recovered");
    assert_eq!(replay_tr.captured_requests().len(), 2);

    // 3. HTTP 200 error envelope candidate fields: non-numeric `status: "error"` must not shadow
    //    `code: 429`, and `code: null` must not shadow `type: "rate_limit_error"`.
    let e1 = ProviderError::from_http_status(
        200,
        r#"{"error":{"status":"error","code":429,"message":"too many"}}"#,
        Some(Duration::from_secs(10)),
    );
    assert_eq!(e1.kind, ProviderErrorKind::RateLimited);
    assert_eq!(e1.status, Some(429));
    assert_eq!(e1.retry_after, Some(Duration::from_secs(10)));

    let e2 = ProviderError::from_http_status(
        200,
        r#"{"error":{"code":null,"type":"rate_limit_error","message":"slow down"}}"#,
        Some(Duration::from_secs(5)),
    );
    assert_eq!(e2.kind, ProviderErrorKind::RateLimited);
    assert_eq!(e2.provider_code.as_deref(), Some("rate_limit_error"));
    assert_eq!(e2.retry_after, Some(Duration::from_secs(5)));
}

/// Concurrent requests on a shared TapeRecorder isolate their per-request abort reasons without cross-talk.
#[tokio::test]
async fn concurrent_tape_abort_isolation() {
    struct HangingTransport;
    #[async_trait]
    impl HttpTransport for HangingTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            tokio::time::sleep(Duration::from_secs(5)).await;
            unreachable!()
        }
    }

    let recorder = Arc::new(TapeRecorder::new(Arc::new(HangingTransport)));
    let svc = Arc::new(ProviderService::with_transport(recorder.clone()));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");

    // Launch two concurrent requests on the SAME TapeRecorder:
    // - Request A times out on `FirstChunk` (35ms < total 5s)
    // - Request B times out on `Total` (35ms == first_chunk 35ms)
    let svc_a = svc.clone();
    let model_a = model.clone();
    let fut_a = tokio::spawn(async move {
        svc_a
            .complete(
                model_a,
                Context {
                    messages: vec![Message::user_text("REQ_A_FIRST_CHUNK")],
                    ..Default::default()
                },
                StreamOptions {
                    timeouts: Some(TimeoutConfig {
                        first_chunk: Duration::from_millis(35),
                        idle: Duration::from_secs(5),
                        total: Duration::from_secs(5),
                    }),
                    retry: Some(RetryConfig {
                        max_retries: 0,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
    });

    let svc_b = svc.clone();
    let fut_b = tokio::spawn(async move {
        svc_b
            .complete(
                model,
                Context {
                    messages: vec![Message::user_text("REQ_B_TOTAL")],
                    ..Default::default()
                },
                StreamOptions {
                    timeouts: Some(TimeoutConfig {
                        first_chunk: Duration::from_millis(35),
                        idle: Duration::from_secs(5),
                        total: Duration::from_millis(35),
                    }),
                    retry: Some(RetryConfig {
                        max_retries: 0,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
    });

    let (err_a, err_b) = tokio::join!(fut_a, fut_b);
    let err_a = err_a.unwrap();
    let err_b = err_b.unwrap();
    assert_eq!(
        err_a.kind,
        ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::FirstChunk
        }
    );
    assert_eq!(
        err_b.kind,
        ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::Total
        }
    );

    // Inspect recorded tape entries by request body to confirm zero cross-attribution!
    let entries = recorder.entries();
    assert_eq!(entries.len(), 2);
    let entry_a = entries
        .iter()
        .find(|e| e.request_body.contains("REQ_A_FIRST_CHUNK"))
        .expect("entry A present");
    let entry_b = entries
        .iter()
        .find(|e| e.request_body.contains("REQ_B_TOTAL"))
        .expect("entry B present");

    assert_eq!(
        entry_a.send_error.as_ref().map(|e| e.kind.clone()),
        Some(ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::FirstChunk
        }),
        "Request A must record its own FirstChunk timeout"
    );
    assert_eq!(
        entry_b.send_error.as_ref().map(|e| e.kind.clone()),
        Some(ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::Total
        }),
        "Request B must record its own Total timeout"
    );
}

/// P2: Post-header body timeout (`Timeout::FirstChunk` after HTTP 200 headers) must be recorded
/// as `TapeEntry.stream_error` so Tape replay reproduces the exact error kind and retry branch
/// even when `retry_on_empty_response` is `false`.
#[tokio::test]
async fn tape_records_post_header_timeout_and_replay_preserves_error_and_retry_branch() {
    struct StallOnceAfterHeaders(AtomicUsize);
    #[async_trait]
    impl HttpTransport for StallOnceAfterHeaders {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let attempt = self.0.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            if attempt == 0 {
                // Return 200 SSE headers immediately, then stall before any body chunk arrives.
                let stalled = futures_util::stream::pending();
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(stalled),
                })
            } else {
                let sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"recovered\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                Ok(HttpResponse {
                    status: 200,
                    headers: h,
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(sse))])),
                })
            }
        }
    }

    let recorder = Arc::new(TapeRecorder::new(Arc::new(StallOnceAfterHeaders(
        AtomicUsize::new(0),
    ))));
    let svc = ProviderService::with_transport(recorder.clone());
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let opts = StreamOptions {
        timeouts: Some(TimeoutConfig {
            first_chunk: Duration::from_millis(50),
            idle: Duration::from_secs(5),
            total: Duration::from_secs(5),
        }),
        retry: Some(RetryConfig {
            max_retries: 1,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
            retry_on_empty_response: false,
        }),
        ..Default::default()
    };

    let live_msg = svc
        .complete(
            model.clone(),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            opts.clone(),
        )
        .await
        .expect("live run must retry FirstChunk timeout even with retry_on_empty_response=false");
    assert_eq!(live_msg.text(), "recovered");

    let entries = recorder.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].status, 200);
    assert_eq!(
        entries[0].stream_error.as_ref().map(|e| e.kind.clone()),
        Some(ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::FirstChunk
        }),
        "post-header timeout must be persisted as TapeEntry.stream_error"
    );

    // 1. Replaying just entry 0 with max_retries=0 must yield Timeout::FirstChunk (NOT PrematureEof).
    let single_replay = ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![
        entries[0].clone(),
    ])));
    let replay_err = single_replay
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
        .expect_err("entry 0 replay must fail with recorded timeout");
    assert_eq!(
        replay_err.kind,
        ProviderErrorKind::Timeout {
            phase: cordis_agent_provider::TimeoutPhase::FirstChunk
        }
    );

    // 2. Replaying both entries with retry_on_empty_response=false must follow the exact same
    //    retry branch as the live execution and recover!
    let full_replay = ProviderService::with_transport(Arc::new(TapeReplayTransport::new(entries)));
    let replay_msg = full_replay
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            opts,
        )
        .await
        .expect("replay must retry recorded FirstChunk timeout identically");
    assert_eq!(replay_msg.text(), "recovered");
}

/// P2: When a non-2xx HTTP response (e.g. 500) is cancelled after headers while reading the error
/// body, Tape replay must preserve `ProviderErrorKind::Cancelled` instead of swallowing it and
/// reclassifying the entry as retryable `Upstream { status: Some(500) }`.
#[tokio::test]
async fn tape_replay_preserves_cancelled_on_non_2xx_error_body() {
    use cordis::core::CancelToken;
    use tokio::sync::Notify;

    struct Stalled500Transport {
        headers_sent: Arc<Notify>,
    }
    #[async_trait]
    impl HttpTransport for Stalled500Transport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "application/json".to_string());
            self.headers_sent.notify_one();
            let stalled = futures_util::stream::pending::<cordis_agent_provider::Result<Bytes>>();
            Ok(HttpResponse {
                status: 500,
                headers: h,
                body: Box::pin(stalled),
            })
        }
    }

    let headers_sent = Arc::new(Notify::new());
    let recorder = Arc::new(TapeRecorder::new(Arc::new(Stalled500Transport {
        headers_sent: Arc::clone(&headers_sent),
    })));
    let svc = ProviderService::with_transport(Arc::clone(&recorder) as Arc<dyn HttpTransport>);
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");

    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    let headers_sent_bg = Arc::clone(&headers_sent);
    tokio::spawn(async move {
        headers_sent_bg.notified().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel_bg.cancel();
    });

    let live_err = svc
        .complete(
            model.clone(),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                cancel: Some(cancel),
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
        .expect_err("live run cancelled during HTTP 500 error body must fail with Cancelled");
    assert_eq!(live_err.kind, ProviderErrorKind::Cancelled);

    let entries = recorder.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].status, 500);
    assert_eq!(
        entries[0].stream_error.as_ref().map(|e| e.kind.clone()),
        Some(ProviderErrorKind::Cancelled),
        "Tape must record Cancelled on post-header non-2xx abort"
    );

    // Replay with retries enabled: if Cancelled were misclassified as HTTP 500, the executor would
    // retry and exhaust the single-entry tape (failing with Protocol/Upstream instead of Cancelled).
    let replay_svc = ProviderService::with_transport(Arc::new(TapeReplayTransport::new(entries)));
    let replay_err = replay_svc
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
        .expect_err("replay must preserve Cancelled on non-2xx abort");
    assert_eq!(
        replay_err.kind,
        ProviderErrorKind::Cancelled,
        "Tape replay must preserve Cancelled on HTTP 500 error body instead of reclassifying as Upstream(500)"
    );
}
