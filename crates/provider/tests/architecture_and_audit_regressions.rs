use async_trait::async_trait;
use bytes::Bytes;
use cordis::core::{
    scope_correlation, App, CallContext, CallOptions, CancelToken, ErrorPayload, Outcome,
    TraceRecord, TraceSink,
};
use cordis_agent_provider::config::official_env_var_for_base_url;
use cordis_agent_provider::executor::CancelGroup;
use cordis_agent_provider::sse::SseEvent;
use cordis_agent_provider::{
    AnthropicAdapter, Api, ApiAdapter, AssistantMessage, AssistantMessageEvent, ContentBlock,
    Context, DecoderSink, HttpRequest, HttpResponse, HttpTransport, MaxTokensField, Message, Model,
    ModelCost, ModelEntryConfig, OpenAiCompat, OpenAiCompletionsAdapter, OpenAiResponsesAdapter,
    ProviderEntryConfig, ProviderError, ProviderErrorKind, ProviderPlugin, ProviderPluginConfig,
    ProviderService, ReasoningEffort, RetryConfig, SecretString, StopReason, StreamLimits,
    StreamOptions, TapeRecorder, ThinkingFormat, ToolChoice, ToolDefinition, Usage,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn sse_ok(chunks: Vec<&'static str>) -> HttpResponse {
    let mut h = BTreeMap::new();
    h.insert("content-type".to_string(), "text/event-stream".to_string());
    let items: Vec<cordis_agent_provider::Result<Bytes>> = chunks
        .into_iter()
        .map(|s| Ok(Bytes::from_static(s.as_bytes())))
        .collect();
    HttpResponse {
        status: 200,
        headers: h,
        body: Box::pin(futures_util::stream::iter(items)),
    }
}

struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);
impl TraceSink for TraceCollector {
    fn record(&self, rec: TraceRecord) {
        self.0.lock().unwrap().push(rec);
    }
}

// ============================================================================
// 1. rust-cordis D1–D6 + A5 + A7 Integration Regressions
// ============================================================================

#[tokio::test]
async fn d2_d3_d4_cordis_stream_window_precheck_and_t1_tracing() {
    struct MultiDeltaTransport {
        calls: Arc<AtomicUsize>,
        delta_count: usize,
    }
    #[async_trait]
    impl HttpTransport for MultiDeltaTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let mut items: Vec<cordis_agent_provider::Result<Bytes>> = Vec::new();
            for i in 0..self.delta_count {
                let frame = format!(
                    "data: {{\"id\":\"c1\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"t{i}\"}}}}]}}\n\n"
                );
                items.push(Ok(Bytes::from(frame)));
            }
            items.push(Ok(Bytes::from_static(
                b"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            )));
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(items)),
            })
        }
    }

    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));

    let calls = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(MultiDeltaTransport {
        calls: Arc::clone(&calls),
        delta_count: 16,
    });
    let cfg = json!({
        "providers": {
            "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
        },
        "models": {
            "m": { "id": "gpt-4o", "provider": "oai" }
        },
        "default_model": "m"
    });
    app.plugin(Arc::new(ProviderPlugin::with_transport(transport)), cfg)
        .await
        .unwrap();

    // D4: T1 `call_iface("provider@1", 1, "complete", ...)` emits TraceRecord with correlation_id.
    let val = scope_correlation("cid-t1-complete", async {
        app.root
            .call_iface(
                "provider@1",
                1,
                "complete",
                json!({
                    "model": "m",
                    "context": { "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hi" }] }] }
                }),
            )
            .await
    })
    .await
    .unwrap();
    assert_eq!(
        val["content"][0]["text"],
        "t0t1t2t3t4t5t6t7t8t9t10t11t12t13t14t15"
    );

    // D2 + D4: `call_iface_stream` streams 16+ events with window=64 and emits TraceRecord.
    let mut st = scope_correlation("cid-t1-stream", async {
        app.root.call_iface_stream(
            "provider@1",
            1,
            "stream",
            json!({
                "model": "m",
                "context": { "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hi" }] }] }
            }),
        )
    })
    .await
    .unwrap();
    let mut count = 0usize;
    while let Some(ev) = st.next().await.unwrap() {
        count += 1;
        if ev["type"] == "done" {
            break;
        }
    }
    assert!(count >= 16);
    assert!(st.next().await.unwrap().is_none());

    // Give the background stream task a brief tick to record its final trace.
    tokio::time::sleep(Duration::from_millis(20)).await;
    {
        let recorded = traces.lock().unwrap();
        let complete_rec = recorded
            .iter()
            .find(|r| r.name.as_ref() == "provider@1.complete")
            .expect("T1 call_iface must emit TraceRecord for provider@1.complete");
        assert_eq!(
            complete_rec.correlation_id.as_deref(),
            Some("cid-t1-complete")
        );
        assert_eq!(complete_rec.callee_plugin.as_ref(), "cordis-agent-provider");
        assert_eq!(complete_rec.outcome, Outcome::Ok);

        let stream_rec = recorded
            .iter()
            .find(|r| r.name.as_ref() == "provider@1.stream")
            .expect("T1 call_iface_stream must emit TraceRecord for provider@1.stream");
        assert_eq!(stream_rec.correlation_id.as_deref(), Some("cid-t1-stream"));
        assert_eq!(stream_rec.callee_plugin.as_ref(), "cordis-agent-provider");
        assert_eq!(stream_rec.outcome, Outcome::Ok);
    }

    // D3: Disposed caller fiber must be rejected by `is_async_stream` pre-check BEFORE
    // `ProviderService::call_stream` starts an upstream HTTP request (0 extra transport calls).
    let calls_before = calls.load(Ordering::SeqCst);
    let child_ctx_slot: Arc<Mutex<Option<cordis::core::Ctx>>> = Arc::new(Mutex::new(None));
    let slot_in = Arc::clone(&child_ctx_slot);
    let child_fiber = app.root.plugin(
        cordis::core::plugin_fn(
            "caller-child",
            cordis::core::Inject::default(),
            move |ctx, _| {
                *slot_in.lock().unwrap() = Some(ctx);
                Box::pin(async { Ok(()) })
            },
        ),
        cordis::core::Config::Null,
    );
    child_fiber.settle().await;
    let disposed_ctx = child_ctx_slot.lock().unwrap().take().unwrap();
    child_fiber.dispose().await;

    let err = disposed_ctx
        .call_iface_stream(
            "provider@1",
            1,
            "stream",
            json!({
                "model": "m",
                "context": { "messages": [{ "role": "user", "content": [{ "type": "text", "text": "should not execute" }] }] }
            }),
        )
        .err()
        .expect("disposed caller fiber must fail closed");
    assert!(!err.to_string().is_empty());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before,
        "disposed caller fiber must not invoke upstream HttpTransport"
    );

    app.close().await;
}

#[tokio::test]
async fn a7_standalone_service_close_and_drop_cancel_inflight_tasks() {
    struct HangingProbeTransport {
        dropped: Arc<AtomicBool>,
        started: Arc<tokio::sync::Notify>,
    }
    #[async_trait]
    impl HttpTransport for HangingProbeTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            struct DropMark(Arc<AtomicBool>);
            impl Drop for DropMark {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _mark = DropMark(Arc::clone(&self.dropped));
            self.started.notify_one();
            std::future::pending::<()>().await;
            unreachable!()
        }
    }

    // Case 1: explicit `ProviderService::close().await` cancels & awaits in-flight task.
    let dropped_close = Arc::new(AtomicBool::new(false));
    let started_close = Arc::new(tokio::sync::Notify::new());
    let svc = ProviderService::with_transport(Arc::new(HangingProbeTransport {
        dropped: Arc::clone(&dropped_close),
        started: Arc::clone(&started_close),
    }));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let mut stream = svc
        .stream(
            model.clone(),
            Context {
                messages: vec![Message::user_text("hang")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();
    started_close.notified().await;
    svc.close().await;
    assert!(
        dropped_close.load(Ordering::SeqCst),
        "close() must cancel and await in-flight transport task"
    );
    let err = stream.result().await.unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Cancelled);
    // Subsequent calls fail closed immediately.
    let post_err = svc
        .stream(
            model.clone(),
            Context {
                messages: vec![Message::user_text("after close")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .err()
        .expect("closed standalone service must reject new calls");
    assert_eq!(post_err.kind, ProviderErrorKind::Cancelled);

    // Case 2: synchronous `drop(svc)` cancels in-flight task via RootKeepalive::drop -> cancel_on_drop.
    let dropped_sync = Arc::new(AtomicBool::new(false));
    let started_sync = Arc::new(tokio::sync::Notify::new());
    let svc2 = ProviderService::with_transport(Arc::new(HangingProbeTransport {
        dropped: Arc::clone(&dropped_sync),
        started: Arc::clone(&started_sync),
    }));
    let mut stream2 = svc2
        .stream(
            model,
            Context {
                messages: vec![Message::user_text("hang2")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();
    started_sync.notified().await;
    drop(svc2);
    let err2 = tokio::time::timeout(Duration::from_secs(2), stream2.result())
        .await
        .expect("dropping standalone ProviderService must cancel in-flight stream promptly")
        .unwrap_err();
    assert_eq!(err2.kind, ProviderErrorKind::Cancelled);
    assert!(dropped_sync.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a5_cancel_group_links_parents_cleanly() {
    let t1 = CancelToken::new();
    let t2 = CancelToken::new();
    let group = CancelGroup::new([t1.clone(), t2.clone()]);
    assert!(!group.is_cancelled());
    let waiter = group.clone();
    let h = tokio::spawn(async move {
        waiter.cancelled().await;
    });
    t2.cancel();
    tokio::time::timeout(Duration::from_secs(1), h)
        .await
        .expect("CancelGroup must wake when any parent cancels")
        .unwrap();
    assert!(group.is_cancelled());
    assert!(!t1.is_cancelled());

    // Pre-cancelled parent produces immediately cancelled CancelGroup.
    let pre = CancelToken::already_cancelled();
    let g2 = CancelGroup::new([CancelToken::new(), pre]);
    assert!(g2.is_cancelled());
}

// ============================================================================
// 2. A1 + S8: Wire Schema Strictness, Request Policy & Structured ErrorPayload
// ============================================================================

#[tokio::test]
async fn a1_s8_wire_schema_reserved_extra_body_headers_auth_precedence_and_unknown_method() {
    struct CaptureHeadersTransport(Arc<Mutex<Vec<BTreeMap<String, String>>>>);
    #[async_trait]
    impl HttpTransport for CaptureHeadersTransport {
        async fn send(&self, req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            self.0.lock().unwrap().push(req.headers);
            Ok(sse_ok(vec![
                "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n",
            ]))
        }
    }

    let seen_headers = Arc::new(Mutex::new(Vec::new()));
    let app = App::new();
    let cfg = json!({
        "providers": {
            "oai": {
                "api": "openai-completions",
                "base_url": "http://mock.local/v1",
                "headers": { "Authorization": "Bearer MODEL_DEFAULT_KEY" }
            }
        },
        "models": {
            "m": { "id": "gpt-4o", "provider": "oai" }
        },
        "default_model": "m"
    });
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            CaptureHeadersTransport(Arc::clone(&seen_headers)),
        ))),
        cfg,
    )
    .await
    .unwrap();

    // 1. Unknown top-level field on WireCallRequest -> BadRequest ErrorPayload.
    let err_req = app
        .root
        .call_iface(
            "provider@1",
            1,
            "complete",
            json!({
                "model": "m",
                "context": { "messages": [] },
                "unexpected_top_key": 123
            }),
        )
        .await
        .unwrap_err();
    let p_req = err_req
        .downcast_ref::<cordis::abi::ErrorPayload>()
        .expect("wire schema error must return ErrorPayload");
    assert_eq!(p_req.code, "provider.bad_request");

    // 2. Unknown field inside WireStreamOptions -> BadRequest ErrorPayload.
    let err_opt = app
        .root
        .call_iface(
            "provider@1",
            1,
            "complete",
            json!({
                "model": "m",
                "context": { "messages": [] },
                "options": { "temprature": 0.5 }
            }),
        )
        .await
        .unwrap_err();
    let p_opt = err_opt
        .downcast_ref::<cordis::abi::ErrorPayload>()
        .expect("unknown option key must return ErrorPayload");
    assert_eq!(p_opt.code, "provider.bad_request");

    // 3. `extra_body` cannot overwrite protocol-reserved keys (`model`, `stream`, `messages`, etc.).
    for reserved in [
        "model",
        "stream",
        "messages",
        "input",
        "instructions",
        "system",
        "tools",
        "tool_choice",
        "stream_options",
    ] {
        let err = app
            .root
            .call_iface(
                "provider@1",
                1,
                "complete",
                json!({
                    "model": "m",
                    "context": { "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hi" }] }] },
                    "options": { "extra_body": { reserved: "hijack" } }
                }),
            )
            .await
            .unwrap_err();
        let p = err
            .downcast_ref::<cordis::abi::ErrorPayload>()
            .expect("reserved extra_body error must carry ErrorPayload");
        assert_eq!(p.code, "provider.bad_request", "key={reserved}");
    }

    // 4. `options.headers` cannot overwrite reserved framing/routing headers.
    for hdr in [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Proxy-Authorization",
        "Content-Type",
        "Accept",
    ] {
        let err = app
            .root
            .call_iface(
                "provider@1",
                1,
                "complete",
                json!({
                    "model": "m",
                    "context": { "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hi" }] }] },
                    "options": { "headers": { hdr: "evil" } }
                }),
            )
            .await
            .unwrap_err();
        let p = err
            .downcast_ref::<cordis::abi::ErrorPayload>()
            .expect("reserved header error must carry ErrorPayload");
        assert_eq!(p.code, "provider.bad_request", "header={hdr}");
    }
    assert!(
        seen_headers.lock().unwrap().is_empty(),
        "rejected policy requests must never reach transport"
    );

    // 5. Auth precedence: explicit `options.api_key` overrides `model.headers["authorization"]`.
    let svc = ProviderService::of(&app.root).unwrap();
    svc.complete(
        "m",
        Context {
            messages: vec![Message::user_text("hi")],
            ..Default::default()
        },
        StreamOptions {
            api_key: Some(SecretString::new("sk-EXPLICIT-CALLER")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        seen_headers.lock().unwrap()[0]
            .get("authorization")
            .map(String::as_str),
        Some("Bearer sk-EXPLICIT-CALLER")
    );

    // 6. Unknown method on direct `ExternService::call` and `ExternService::call_stream`
    //    returns structured ADR 0004 `ErrorPayload` (S8).
    use cordis::core::ExternService;
    let err_m1 = svc
        .call(
            CallContext::detached(None),
            "does_not_exist".to_string(),
            json!({}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_m1
            .downcast_ref::<ErrorPayload>()
            .expect("unknown method call must carry ErrorPayload")
            .code,
        "provider.bad_request"
    );
    let (sink, mut stream_rx) = cordis::core::StreamSink::new(4);
    let err_m2 = svc
        .call_stream(
            CallContext::detached(None),
            "does_not_exist".to_string(),
            json!({}),
            sink,
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_m2
            .downcast_ref::<ErrorPayload>()
            .expect("unknown method stream must carry ErrorPayload")
            .code,
        "provider.bad_request"
    );
    let rx_err = stream_rx.next().await.unwrap_err();
    assert_eq!(
        rx_err
            .downcast_ref::<ErrorPayload>()
            .expect("stream sink must propagate structured ErrorPayload")
            .code,
        "provider.bad_request"
    );

    app.close().await;
}

// ============================================================================
// 3. A2 + A6 + S6: Unified Config Validation, Hot-Reload Refresh, Limits & Classification
// ============================================================================

#[tokio::test]
async fn a2_a6_s6_config_validation_hot_reload_limits_and_error_classification() {
    use cordis::core::Plugin;
    let plugin = ProviderPlugin::new();

    // Plugin::validate catches default_model mismatch, bad ${VAR} syntax, negative cost,
    // zero context_window/max_tokens, reserved headers, zero limits, and cross-endpoint binding.
    let err = plugin
        .validate(json!({
            "providers": {
                "p1": {
                    "api": "openai-completions",
                    "base_url": "https://corp.internal/v1",
                    "api_key": "sk-SECRET-${UNCLOSED",
                    "headers": { "Host": "evil.example", "X-Bad": "${}" }
                }
            },
            "models": {
                "m1": {
                    "provider": "p1",
                    "base_url": "https://other.example/v1",
                    "context_window": 0,
                    "max_tokens": 0,
                    "cost": { "input": -1.0, "output": 0.0, "cache_read": 0.0, "cache_write": 0.0 }
                }
            },
            "default_model": "missing",
            "default_limits": { "max_content_blocks": 0 }
        }))
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        !msg.contains("sk-SECRET"),
        "validation error leaked secret: {msg}"
    );
    assert!(msg.contains("default_model"), "{msg}");
    assert!(msg.contains("providers.p1.api_key"), "{msg}");
    assert!(msg.contains("providers.p1.headers.Host"), "{msg}");
    assert!(msg.contains("models.m1.context_window"), "{msg}");
    assert!(msg.contains("models.m1.max_tokens"), "{msg}");
    assert!(msg.contains("models.m1.cost.input"), "{msg}");
    assert!(msg.contains("models.m1.base_url"), "{msg}");
    assert!(msg.contains("default_limits"), "{msg}");

    // Hot-reload `apply_config`: updating provider's `compat` & `api` refreshes surviving aliases
    // without explicit model-level overrides while preserving explicit model overrides.
    struct DummyTransport;
    #[async_trait]
    impl HttpTransport for DummyTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            Ok(sse_ok(vec![
                "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"0123456789012345678901234567890123456789\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n",
            ]))
        }
    }
    let recorder = Arc::new(TapeRecorder::new(Arc::new(DummyTransport)).with_max_entries(1));
    let svc = ProviderService::with_transport(recorder.clone());

    let cfg1 = ProviderPluginConfig {
        providers: BTreeMap::from([(
            "p".to_string(),
            ProviderEntryConfig {
                api: Api::OpenAiCompletions,
                base_url: "http://mock.local/v1".to_string(),
                api_key: None,
                headers: BTreeMap::new(),
                compat: Some(OpenAiCompat {
                    supports_store: true,
                    ..Default::default()
                }),
            },
        )]),
        models: BTreeMap::from([
            (
                "inherited".to_string(),
                ModelEntryConfig {
                    id: Some("m-inh".to_string()),
                    name: None,
                    provider: "p".to_string(),
                    api: None,
                    base_url: None,
                    reasoning: None,
                    context_window: None,
                    max_tokens: None,
                    cost: ModelCost::default(),
                    headers: BTreeMap::new(),
                    compat: None,
                },
            ),
            (
                "pinned".to_string(),
                ModelEntryConfig {
                    id: Some("m-pin".to_string()),
                    name: None,
                    provider: "p".to_string(),
                    api: Some(Api::OpenAiCompletions),
                    base_url: None,
                    reasoning: None,
                    context_window: None,
                    max_tokens: None,
                    cost: ModelCost::default(),
                    headers: BTreeMap::new(),
                    compat: Some(OpenAiCompat {
                        supports_store: true,
                        ..Default::default()
                    }),
                },
            ),
        ]),
        ..Default::default()
    };
    svc.apply_config(&cfg1).unwrap();

    // Update provider `p` to change `api` and `compat` without repeating models.
    let cfg2 = ProviderPluginConfig {
        providers: BTreeMap::from([(
            "p".to_string(),
            ProviderEntryConfig {
                api: Api::OpenAiResponses,
                base_url: "http://mock.local/v1".to_string(),
                api_key: None,
                headers: BTreeMap::new(),
                compat: Some(OpenAiCompat {
                    supports_store: false,
                    ..Default::default()
                }),
            },
        )]),
        ..Default::default()
    };
    svc.apply_config(&cfg2).unwrap();

    let inh = svc.resolve_model(&"inherited".into()).unwrap();
    assert_eq!(inh.api, Api::OpenAiResponses);
    assert!(!inh.compat.unwrap().supports_store);

    let pin = svc.resolve_model(&"pinned".into()).unwrap();
    assert_eq!(pin.api, Api::OpenAiCompletions);
    assert!(pin.compat.unwrap().supports_store);

    // Configurable `StreamLimits` via `StreamOptions::limits` enforces tight byte cap.
    let err_lim = svc
        .complete(
            "pinned",
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                limits: Some(StreamLimits {
                    max_total_message_bytes: 16,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_lim.kind, ProviderErrorKind::Protocol);

    // Second request passes through TapeRecorder without growing entries past `max_entries = 1`.
    let ok_msg = svc
        .complete(
            "pinned",
            Context {
                messages: vec![Message::user_text("hi again")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(ok_msg.text().len(), 40);
    assert_eq!(
        recorder.entries().len(),
        1,
        "TapeRecorder with_max_entries(1) must cap retained entries"
    );

    // S6: official_env_var_for_base_url port & userinfo restrictions.
    assert_eq!(
        official_env_var_for_base_url("https://api.openai.com/v1"),
        Some("OPENAI_API_KEY")
    );
    assert_eq!(
        official_env_var_for_base_url("https://api.openai.com:443/v1"),
        Some("OPENAI_API_KEY")
    );
    assert_eq!(
        official_env_var_for_base_url("https://api.openai.com:8443/v1"),
        None
    );
    assert_eq!(
        official_env_var_for_base_url("https://user:pass@api.openai.com/v1"),
        None
    );

    // S6: schemeless userinfo redaction without breaking `@` in path.
    assert_eq!(
        cordis_agent_ir::redact_url("user:secret@proxy.local/v1"),
        "[REDACTED]@proxy.local/v1"
    );
    assert_eq!(
        cordis_agent_ir::redact_url("123:secret@proxy.local/v1"),
        "[REDACTED]@proxy.local/v1"
    );
    assert_eq!(
        cordis_agent_ir::redact_url("https://api.openai.com/v1/models@latest"),
        "https://api.openai.com/v1/models@latest"
    );

    // S6: HTTP 400/500 relay wrapping rate_limit / invalid_api_key codes.
    let e_rl = ProviderError::from_http_status(
        500,
        r#"{"error":{"code":"rate_limit_exceeded","message":"quota hit"}}"#,
        None,
    );
    assert_eq!(e_rl.kind, ProviderErrorKind::RateLimited);
    let e_auth = ProviderError::from_http_status(
        400,
        r#"{"error":{"code":"invalid_api_key","message":"bad key"}}"#,
        None,
    );
    assert_eq!(e_auth.kind, ProviderErrorKind::Auth);
}

// ============================================================================
// 4. S4: HTTP 200 Non-SSE Fail-Closed Without Retry
// ============================================================================

#[tokio::test]
async fn s4_http_200_non_sse_html_and_problem_json_fail_closed_without_retry() {
    struct StaticReplyTransport {
        content_type: &'static str,
        body: &'static str,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl HttpTransport for StaticReplyTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), self.content_type.to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                    self.body.as_bytes(),
                ))])),
            })
        }
    }

    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let ctx = Context {
        messages: vec![Message::user_text("hi")],
        ..Default::default()
    };
    let retry_opts = StreamOptions {
        retry: Some(RetryConfig {
            max_retries: 2,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
            retry_on_empty_response: true,
        }),
        ..Default::default()
    };

    // 1. HTTP 200 text/html WAF page -> immediate non-retryable Protocol (1 attempt, NOT 3!).
    let html_calls = Arc::new(AtomicUsize::new(0));
    let svc_html = ProviderService::with_transport(Arc::new(StaticReplyTransport {
        content_type: "text/html; charset=utf-8",
        body: "<html><body>Sign in required</body></html>",
        calls: Arc::clone(&html_calls),
    }));
    let err_html = svc_html
        .complete(model.clone(), ctx.clone(), retry_opts.clone())
        .await
        .unwrap_err();
    assert_eq!(err_html.kind, ProviderErrorKind::Protocol);
    assert!(
        err_html.message.contains("text/html"),
        "{}",
        err_html.message
    );
    assert_eq!(
        html_calls.load(Ordering::SeqCst),
        1,
        "HTTP 200 text/html must NOT fall into SSE EmptyResponse retry loop"
    );

    // 2. HTTP 200 application/problem+json with structured error object -> RateLimited.
    let prob_calls = Arc::new(AtomicUsize::new(0));
    let svc_prob = ProviderService::with_transport(Arc::new(StaticReplyTransport {
        content_type: "application/problem+json",
        body: r#"{"error":{"code":"rate_limit_exceeded","message":"slow down"}}"#,
        calls: Arc::clone(&prob_calls),
    }));
    let err_prob = svc_prob
        .complete(
            model,
            ctx,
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
    assert_eq!(err_prob.kind, ProviderErrorKind::RateLimited);
}

// ============================================================================
// 5. S1 + S2 + S3 + S5: Protocol Adapter Edge Cases & Consistency
// ============================================================================

#[test]
fn s1_s2_s3_s5_protocol_adapter_fixes() {
    // --- S1: OpenAiResponsesAdapter compat, temperature suppression, done/cancelled events ---
    let mut resp_model = Model::openai_responses("o3-mini", "https://api.openai.com/v1");
    resp_model.reasoning = true;
    resp_model.compat = Some(OpenAiCompat {
        supports_store: false,
        supports_reasoning_effort: false,
        supports_strict_tools: false,
        ..Default::default()
    });
    let resp_built = OpenAiResponsesAdapter
        .build_request(
            &resp_model,
            &Context {
                messages: vec![
                    Message::user_text("solve"),
                    // Malformed tool call with `parse_error: Some(...)` must NOT replay broken raw_arguments.
                    Message::Assistant(AssistantMessage {
                        content: vec![ContentBlock::ToolCall {
                            id: "call_bad".to_string(),
                            name: "calc".to_string(),
                            arguments: Value::Null,
                            raw_arguments: "{broken json".to_string(),
                            parse_error: Some("eof".to_string()),
                            incomplete: false,
                        }],
                        api: Api::OpenAiResponses,
                        provider: "openai".to_string(),
                        model: "o3-mini".to_string(),
                        usage: Usage::default(),
                        stop_reason: StopReason::ToolUse,
                        error_message: None,
                        response_id: None,
                        timestamp: 1,
                    }),
                    Message::tool_result_text("call_bad", "calc", "err", true),
                ],
                tools: vec![ToolDefinition {
                    name: "calc".to_string(),
                    description: "calculator".to_string(),
                    parameters: json!({"type": "object"}),
                    strict: Some(true),
                }],
                tool_choice: Some(ToolChoice::Auto),
                ..Default::default()
            },
            &StreamOptions {
                temperature: Some(0.8),
                reasoning_effort: Some(ReasoningEffort::High),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert!(resp_built.payload.get("store").is_none());
    assert!(resp_built.payload.get("temperature").is_none());
    assert!(resp_built.payload["reasoning"].get("effort").is_none());
    assert!(resp_built.payload["tools"][0].get("strict").is_none());
    assert_eq!(resp_built.payload["input"][1]["arguments"], "{}");

    // Responses decoder: done-only fallbacks (output_text.done, function_call_arguments.done,
    // reasoning output_item.done without added) + ignoring empty function_call_arguments.delta.
    let mut rdec = OpenAiResponsesAdapter.new_decoder(&resp_model);
    let mut rsink = DecoderSink::default();
    for ev_json in [
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","id":"rs_1","encrypted_content":"enc_1","summary":[{"type":"summary_text","text":"thought summary"}]}}"#,
        r#"{"type":"response.output_text.done","output_index":1,"content_index":0,"text":"final text"}"#,
        r#"{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","call_id":"call_1","name":"lookup","arguments":""}}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":2,"delta":""}"#,
        r#"{"type":"response.function_call_arguments.done","output_index":2,"arguments":"{\"k\":1}"}"#,
        r#"{"type":"response.output_item.done","output_index":2,"item":{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{\"k\":1}"}}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ] {
        rdec.on_event(
            &SseEvent {
                event: None,
                data: ev_json.to_string(),
                id: None,
            },
            &mut rsink,
        )
        .unwrap();
    }
    assert!(
        !rsink.events.iter().any(
            |e| matches!(e, AssistantMessageEvent::ToolCallDelta { delta, .. } if delta.is_empty())
        ),
        "empty function_call_arguments.delta must not emit empty ToolCallDelta"
    );
    let (rmsg, saw_term) = rdec.finish();
    assert!(saw_term);
    assert!(matches!(
        &rmsg.content[0],
        ContentBlock::Thinking { thinking, signature: Some(sig), .. }
            if thinking == "thought summary" && sig == "enc_1"
    ));
    assert!(matches!(&rmsg.content[1], ContentBlock::Text { text, .. } if text == "final text"));
    assert!(matches!(
        &rmsg.content[2],
        ContentBlock::ToolCall { arguments, parse_error: None, .. } if arguments == &json!({"k": 1})
    ));

    // Responses decoder: `response.cancelled` maps to ProviderErrorKind::Cancelled.
    let mut rdec_c = OpenAiResponsesAdapter.new_decoder(&resp_model);
    let mut rsink_c = DecoderSink::default();
    let cancel_err = rdec_c
        .on_event(
            &SseEvent {
                event: Some("response.cancelled".to_string()),
                data: r#"{"type":"response.cancelled","response":{"status":"cancelled"}}"#
                    .to_string(),
                id: None,
            },
            &mut rsink_c,
        )
        .unwrap_err();
    assert_eq!(cancel_err.kind, ProviderErrorKind::Cancelled);

    // --- S2: Anthropic Vertex AI `@` version parsing, message_start usage/cost, inline tool_use input ---
    let vertex_46 =
        Model::anthropic_messages("claude-sonnet-4-6@20260101", "https://api.anthropic.com");
    let built_v46 = AnthropicAdapter
        .build_request(
            &vertex_46,
            &Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            &StreamOptions {
                reasoning_effort: Some(ReasoningEffort::XHigh),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(built_v46.payload["thinking"]["type"], "adaptive");
    assert_eq!(built_v46.payload["output_config"]["effort"], "high");

    let mut vertex_47 =
        Model::anthropic_messages("claude-opus-4-7@20260101", "https://api.anthropic.com");
    vertex_47.cost = ModelCost {
        input: 15.0,
        output: 75.0,
        cache_read: 1.5,
        cache_write: 18.75,
    };
    let built_v47 = AnthropicAdapter
        .build_request(
            &vertex_47,
            &Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            &StreamOptions {
                reasoning_effort: Some(ReasoningEffort::XHigh),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(built_v47.payload["thinking"]["type"], "adaptive");
    assert_eq!(built_v47.payload["output_config"]["effort"], "xhigh");

    let mut adec = AnthropicAdapter.new_decoder(&vertex_47);
    let mut asink = DecoderSink::default();
    adec.on_event(
        &SseEvent {
            event: Some("message_start".to_string()),
            data: r#"{"type":"message_start","message":{"id":"msg_v1","usage":{"input_tokens":1000,"output_tokens":0}}}"#.to_string(),
            id: None,
        },
        &mut asink,
    )
    .unwrap();
    let partial_after_start = adec.partial_message();
    assert_eq!(partial_after_start.usage.total_tokens, 1000);
    assert!(
        partial_after_start.usage.cost.is_some(),
        "message_start must compute initial input cost for partial error accounting"
    );
    // Inline non-empty tool_use input captured even without input_json_delta.
    for ev in [
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_inline","name":"ping","input":{"host":"127.0.0.1"}}}"#,
        r#"{"type":"content_block_stop","index":0}"#,
        r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":5}}"#,
        r#"{"type":"message_stop"}"#,
    ] {
        adec.on_event(
            &SseEvent {
                event: None,
                data: ev.to_string(),
                id: None,
            },
            &mut asink,
        )
        .unwrap();
    }
    let (amsg, _) = adec.finish();
    assert!(matches!(
        &amsg.content[0],
        ContentBlock::ToolCall { id, arguments, parse_error: None, .. }
            if id == "toolu_inline" && arguments == &json!({"host": "127.0.0.1"})
    ));

    // --- S3: Shared tool_choice rule across all 3 adapters ---
    let empty_tools_auto = Context {
        messages: vec![Message::user_text("hi")],
        tools: vec![],
        tool_choice: Some(ToolChoice::Auto),
        ..Default::default()
    };
    let cc_model = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");
    for (adapter, model) in [
        (&OpenAiCompletionsAdapter as &dyn ApiAdapter, &cc_model),
        (&OpenAiResponsesAdapter as &dyn ApiAdapter, &resp_model),
        (&AnthropicAdapter as &dyn ApiAdapter, &vertex_46),
    ] {
        let built = adapter
            .build_request(model, &empty_tools_auto, &StreamOptions::default(), None)
            .unwrap();
        assert!(
            built.payload.get("tool_choice").is_none(),
            "adapter {:?} must omit tool_choice Auto when tools is empty",
            adapter.api()
        );
        let bad_ctx = Context {
            messages: vec![Message::user_text("hi")],
            tools: vec![ToolDefinition {
                name: "real_tool".to_string(),
                description: "d".to_string(),
                parameters: json!({"type": "object"}),
                strict: None,
            }],
            tool_choice: Some(ToolChoice::Tool {
                name: "typo_tool".to_string(),
            }),
            ..Default::default()
        };
        let err = adapter
            .build_request(model, &bad_ctx, &StreamOptions::default(), None)
            .unwrap_err();
        assert_eq!(err.kind, ProviderErrorKind::BadRequest);
    }

    // --- S5: OpenAiCompletions skips thinking-only assistant turn when thinking_format != ReasoningContent ---
    let mut cc_openai = Model::openai_completions("o3", "https://api.openai.com/v1");
    cc_openai.compat = Some(OpenAiCompat {
        thinking_format: ThinkingFormat::OpenAi,
        max_tokens_field: MaxTokensField::MaxCompletionTokens,
        ..Default::default()
    });
    let cc_built = OpenAiCompletionsAdapter
        .build_request(
            &cc_openai,
            &Context {
                messages: vec![
                    Message::user_text("q1"),
                    Message::Assistant(AssistantMessage {
                        content: vec![ContentBlock::Thinking {
                            thinking: "private reasoning".to_string(),
                            signature: None,
                            item_id: None,
                        }],
                        api: Api::OpenAiCompletions,
                        provider: "openai".to_string(),
                        model: "o3".to_string(),
                        usage: Usage::default(),
                        stop_reason: StopReason::Stop,
                        error_message: None,
                        response_id: None,
                        timestamp: 1,
                    }),
                    Message::user_text("q2"),
                ],
                ..Default::default()
            },
            &StreamOptions::default(),
            None,
        )
        .unwrap();
    let msgs = cc_built.payload["messages"].as_array().unwrap();
    assert_eq!(
        msgs.len(),
        2,
        "thinking-only assistant message with ThinkingFormat::OpenAi must not emit empty content: {msgs:?}"
    );
}

#[test]
fn s1_openai_responses_decoder_edge_cases() {
    let model = Model::openai_responses("o3-mini", "https://api.openai.com/v1");
    let mut dec = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = DecoderSink::default();

    let events = [
        // 1. `reasoning_summary_text.done` fallback with no preceding `.delta`.
        r#"{"type":"response.reasoning_summary_text.done","output_index":0,"text":"summary fallback"}"#.to_string(),
        // 2. `content_index == usize::MAX` split-slot safety: output_text followed by refusal on
        //    the exact same `usize::MAX` content_index must split without integer overflow or overwrite.
        format!(
            r#"{{"type":"response.output_text.delta","output_index":1,"content_index":{max},"delta":"normal part"}}"#,
            max = usize::MAX
        ),
        format!(
            r#"{{"type":"response.refusal.delta","output_index":1,"content_index":{max},"delta":"refused part"}}"#,
            max = usize::MAX
        ),
        // 3. `content_part.done(output_text)` text fallback with no prior delta or output_text.done.
        r#"{"type":"response.content_part.done","output_index":2,"content_index":0,"part":{"type":"output_text","text":"part-done fallback"}}"#.to_string(),
        // 4. `output_item.added(function_call)` carrying non-empty initial `arguments`, followed by
        //    an incremental delta and `output_item.done`.
        r#"{"type":"response.output_item.added","output_index":3,"item":{"type":"function_call","call_id":"call_init","name":"search","arguments":"{\"q\":"}}"#.to_string(),
        r#"{"type":"response.function_call_arguments.delta","output_index":3,"delta":"\"rust\"}"}"#.to_string(),
        r#"{"type":"response.output_item.done","output_index":3,"item":{"type":"function_call","call_id":"call_init","name":"search","arguments":"{\"q\":\"rust\"}"}}"#.to_string(),
        r#"{"type":"response.completed","response":{"status":"completed"}}"#.to_string(),
    ];

    for ev_json in events {
        dec.on_event(
            &SseEvent {
                event: None,
                data: ev_json,
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    }

    // Verify `output_item.added(function_call)` emitted an immediate ToolCallDelta for initial args.
    assert!(
        sink.events.iter().any(|e| matches!(
            e,
            AssistantMessageEvent::ToolCallDelta { delta, .. } if delta == r#"{"q":"#
        )),
        "initial arguments in output_item.added(function_call) must emit ToolCallDelta"
    );
    assert!(
        sink.events.iter().any(|e| matches!(
            e,
            AssistantMessageEvent::ThinkingDelta { delta, .. } if delta == "summary fallback"
        )),
        "reasoning_summary_text.done must emit ThinkingDelta fallback"
    );
    assert!(
        sink.events.iter().any(|e| matches!(
            e,
            AssistantMessageEvent::TextDelta { delta, .. } if delta == "part-done fallback"
        )),
        "content_part.done(output_text) must emit TextDelta fallback"
    );

    let (msg, saw_terminal) = dec.finish();
    assert!(saw_terminal);
    assert_eq!(msg.content.len(), 5, "blocks={:?}", msg.content);
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Thinking { thinking, .. } if thinking == "summary fallback"
    ));
    assert!(matches!(
        &msg.content[1],
        ContentBlock::Text { text, is_refusal: false, .. } if text == "normal part"
    ));
    assert!(matches!(
        &msg.content[2],
        ContentBlock::Text { text, is_refusal: true, .. } if text == "refused part"
    ));
    assert!(matches!(
        &msg.content[3],
        ContentBlock::Text { text, is_refusal: false, .. } if text == "part-done fallback"
    ));
    assert!(matches!(
        &msg.content[4],
        ContentBlock::ToolCall { id, name, arguments, parse_error: None, .. }
            if id == "call_init" && name == "search" && arguments == &json!({"q": "rust"})
    ));
}

#[tokio::test]
async fn new_base_trace_preserves_provider_error_codes_and_call_options_cancels_upstream_http() {
    use cordis::core::Plugin;
    use cordis_agent_provider::{TapeEntry, TapeReplayTransport};
    use std::any::TypeId;

    assert_eq!(
        TypeId::of::<ErrorPayload>(),
        TypeId::of::<cordis::abi::ErrorPayload>(),
        "cordis::core::ErrorPayload and cordis::abi::ErrorPayload must share identical TypeId"
    );
    assert_eq!(
        ProviderPlugin::new().version(),
        Some(env!("CARGO_PKG_VERSION"))
    );

    // 1. T1 TraceSink preserves exact `ErrorPayload.code` across both `call_iface` and `call_iface_stream`.
    let rate_limit_entry = TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 429,
        response_headers: BTreeMap::from([(
            "content-type".to_string(),
            "application/json".to_string(),
        )]),
        chunks: vec![br#"{"error":{"message":"slow down"}}"#.to_vec()],
        send_error: None,
        stream_error: None,
    };
    let replay = Arc::new(TapeReplayTransport::new(vec![
        rate_limit_entry.clone(),
        rate_limit_entry,
    ]));
    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        json!({
            "providers": {
                "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": {
                "m": { "id": "gpt-4o", "provider": "oai" }
            },
            "default_retry": { "max_retries": 0 }
        }),
    )
    .await
    .unwrap();

    let rl_req = json!({
        "model": "m",
        "context": { "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hi" }] }] }
    });
    let err_val = app
        .root
        .call_iface("provider@1", 1, "complete", rl_req.clone())
        .await
        .unwrap_err();
    assert_eq!(
        err_val.downcast_ref::<ErrorPayload>().unwrap().code,
        "provider.rate_limited"
    );

    let mut st_complete = app
        .root
        .call_iface_stream("provider@1", 1, "complete", rl_req)
        .unwrap();
    let err_stream = st_complete.next().await.unwrap_err();
    assert_eq!(
        err_stream.downcast_ref::<ErrorPayload>().unwrap().code,
        "provider.rate_limited"
    );

    let err_missing = app
        .root
        .call_iface_stream(
            "provider@1",
            1,
            "stream",
            json!({
                "model": "does-not-exist",
                "context": { "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hi" }] }] }
            }),
        )
        .err()
        .expect("missing model alias must fail synchronously on call_iface_stream");
    assert_eq!(
        err_missing.downcast_ref::<ErrorPayload>().unwrap().code,
        "provider.model_not_found"
    );

    for _ in 0..50 {
        if traces.lock().unwrap().len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let outcomes: Vec<(String, Outcome)> = traces
        .lock()
        .unwrap()
        .iter()
        .map(|r| (r.name.to_string(), r.outcome.clone()))
        .collect();
    assert!(
        outcomes.contains(&(
            "provider@1.complete".to_string(),
            Outcome::Err("provider.rate_limited".into())
        )),
        "expected provider.rate_limited in TraceSink, got {outcomes:?}"
    );
    assert!(
        outcomes.contains(&(
            "provider@1.stream".to_string(),
            Outcome::Err("provider.model_not_found".into())
        )),
        "expected provider.model_not_found in TraceSink, got {outcomes:?}"
    );
    app.close().await;

    // 2. Cooperative cancellation via `CallOptions::with_cancel` on both `call_iface_with`
    //    (`complete`) and `call_iface_stream_with` (`stream`) immediately aborts upstream HTTP.
    struct HangingHttpTransport {
        calls: Arc<AtomicUsize>,
        entered: Arc<tokio::sync::Notify>,
        dropped: Arc<AtomicBool>,
    }
    #[async_trait]
    impl HttpTransport for HangingHttpTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            struct DropMark(Arc<AtomicBool>);
            impl Drop for DropMark {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            let _mark = DropMark(Arc::clone(&self.dropped));
            self.entered.notify_one();
            std::future::pending::<()>().await;
            unreachable!()
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let app2 = App::new();
    app2.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            HangingHttpTransport {
                calls: Arc::clone(&calls),
                entered: Arc::clone(&entered),
                dropped: Arc::clone(&dropped),
            },
        ))),
        json!({
            "providers": {
                "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": {
                "m": { "id": "gpt-4o", "provider": "oai" }
            }
        }),
    )
    .await
    .unwrap();

    let req = json!({
        "model": "m",
        "context": { "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hang" }] }] }
    });

    // 2a. Pre-cancelled token short-circuits with `host_cancel` + `not_executed` (0 HTTP calls).
    let pre_err = app2
        .root
        .call_iface_with(
            "provider@1",
            1,
            "complete",
            req.clone(),
            CallOptions::new().with_cancel(CancelToken::already_cancelled()),
        )
        .await
        .unwrap_err();
    let pre_payload = pre_err.downcast_ref::<ErrorPayload>().unwrap();
    assert_eq!(pre_payload.code, "host_cancel");
    assert_eq!(pre_payload.certainty, "not_executed");
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2b. Mid-flight `call_iface_with("complete")` cancellation aborts upstream HTTP immediately.
    let tok_val = CancelToken::new();
    let root2 = app2.root.clone();
    let req_clone = req.clone();
    let tok_val_in = tok_val.clone();
    let val_task = tokio::spawn(async move {
        root2
            .call_iface_with(
                "provider@1",
                1,
                "complete",
                req_clone,
                CallOptions::new().with_cancel(tok_val_in),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    tok_val.cancel();
    let val_err = tokio::time::timeout(Duration::from_secs(1), val_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(
        val_err.downcast_ref::<ErrorPayload>().unwrap().code,
        "provider.cancelled"
    );
    assert!(
        dropped.load(Ordering::SeqCst),
        "upstream HTTP future must be dropped on CallOptions cancel"
    );

    // 2c. Mid-flight `call_iface_stream_with("stream")` cancellation aborts upstream HTTP BEFORE
    //     any SSE byte arrives and without even dropping `AsyncStream`.
    dropped.store(false, Ordering::SeqCst);
    let tok_stream = CancelToken::new();
    let mut st = app2
        .root
        .call_iface_stream_with(
            "provider@1",
            1,
            "stream",
            req,
            CallOptions::new().with_cancel(tok_stream.clone()),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    tok_stream.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), st.next())
        .await
        .unwrap()
        .unwrap_err();
    for _ in 0..50 {
        if dropped.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        dropped.load(Ordering::SeqCst),
        "upstream streaming HTTP future must abort on CallOptions cancel"
    );
    app2.close().await;
}
