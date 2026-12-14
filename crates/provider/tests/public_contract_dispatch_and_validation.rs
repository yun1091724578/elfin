use async_trait::async_trait;
use bytes::Bytes;
use corin::core::{App, Plugin};
use elfin_provider::{
    Context, HttpRequest, HttpResponse, HttpTransport, Message, Model, ProviderError,
    ProviderErrorExt, ProviderErrorKind, ProviderPlugin, ProviderPluginConfig, ProviderService,
    SecretString, StreamOptions, WireStreamOptions, PROVIDER_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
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

/// Batch 3 · #2: Verify the full `provider@1` method matrix across both `call_iface` and
/// `call_iface_stream` (`list_models`, `complete`, `stream`, and unknown methods).
#[tokio::test]
async fn batch3_method_dispatch_matrix_across_value_and_stream_faces() {
    struct StaticOkTransport;
    #[async_trait]
    impl HttpTransport for StaticOkTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            Ok(ok_sse_response("hello matrix"))
        }
    }

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(StaticOkTransport))),
        json!({
            "providers": {
                "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": {
                "m": { "id": "gpt-4o", "provider": "oai" }
            },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();

    let req = json!({
        "model": "m",
        "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}] }
    });

    // 1. `list_models` via value call & 1-element stream call.
    let list_val = app
        .root
        .call_iface(PROVIDER_SERVICE_KEY, 1, "list_models", json!({}))
        .await
        .unwrap();
    assert_eq!(list_val.as_array().unwrap().len(), 1);

    let mut list_st = app
        .root
        .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "list_models", json!({}))
        .unwrap();
    let first = list_st.next().await.unwrap().expect("1st element present");
    assert_eq!(first, list_val);
    assert!(list_st.next().await.unwrap().is_none());

    // 2. `complete` via value call & 1-element stream call.
    let comp_val = app
        .root
        .call_iface(PROVIDER_SERVICE_KEY, 1, "complete", req.clone())
        .await
        .unwrap();
    assert_eq!(comp_val["content"][0]["text"], "hello matrix");

    let mut comp_st = app
        .root
        .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "complete", req.clone())
        .unwrap();
    let comp_item = comp_st.next().await.unwrap().expect("1st element present");
    assert_eq!(comp_item["content"][0]["text"], "hello matrix");
    assert!(comp_st.next().await.unwrap().is_none());

    // 3. `stream` via stream call (multi-event) & value call (reuses complete).
    let mut st = app
        .root
        .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "stream", req.clone())
        .unwrap();
    let mut events = Vec::new();
    while let Some(ev) = st.next().await.unwrap() {
        events.push(ev);
    }
    assert!(events.iter().any(|e| e["type"] == "text_delta"));
    assert_eq!(events.last().unwrap()["type"], "done");

    // `stream` is stream-only under `#[corin::service] ProviderContract` (value calls use `complete`).
    assert!(app
        .root
        .call_iface(PROVIDER_SERVICE_KEY, 1, "stream", req)
        .await
        .is_err());

    // 4. Unknown method fails on both faces.
    assert!(app
        .root
        .call_iface(PROVIDER_SERVICE_KEY, 1, "does_not_exist", json!({}))
        .await
        .is_err());
    assert!(app
        .root
        .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "does_not_exist", json!({}))
        .is_err());

    app.close().await;
}

/// Batch 3 · #7: `Plugin::validate` rejects unknown keys and out-of-range timeouts/retries with
/// field paths while preserving `{secs, nanos}` compatibility; invalid `apply_config` leaves
/// existing registry untouched.
#[tokio::test]
async fn batch3_config_validation_rejects_unknown_keys_and_preserves_registry_on_failure() {
    let plugin = ProviderPlugin::new();

    // 1. Unknown top-level key (`providrs` typo) rejected by `Plugin::validate`.
    let err_typo = plugin
        .validate(json!({
            "providrs": {}
        }))
        .unwrap_err();
    assert!(
        err_typo.to_string().contains("unknown field"),
        "expected unknown field error, got: {err_typo}"
    );

    // 2. Out-of-range `default_timeouts` and invalid `default_retry` rejected with field paths.
    let err_bounds = plugin
        .validate(json!({
            "default_timeouts": {
                "total": { "secs": u64::MAX, "nanos": 0 },
                "first_chunk": { "secs": 1, "nanos": 0 },
                "idle": { "secs": 1, "nanos": 0 }
            },
            "default_retry": {
                "max_retries": 1,
                "initial_backoff": { "secs": 10, "nanos": 0 },
                "max_backoff": { "secs": 1, "nanos": 0 },
                "retry_on_empty_response": false
            }
        }))
        .unwrap_err();
    let msg = err_bounds.to_string();
    assert!(msg.contains("default_timeouts"), "got: {msg}");
    assert!(msg.contains("default_retry.initial_backoff"), "got: {msg}");

    // 3. Existing `{secs, nanos}` format remains valid.
    let valid_cfg = json!({
        "providers": {
            "oai": { "api": "openai-completions", "base_url": "https://api.openai.com/v1" }
        },
        "models": {
            "m1": { "id": "gpt-4o", "provider": "oai" }
        },
        "default_model": "m1",
        "default_timeouts": {
            "first_chunk": { "secs": 30, "nanos": 0 },
            "idle": { "secs": 30, "nanos": 0 },
            "total": { "secs": 120, "nanos": 0 }
        }
    });
    plugin
        .validate(valid_cfg.clone())
        .expect("valid {secs, nanos} config must pass validation");

    // 4. Atomic `apply_config`: unknown `default_model` fails without mutating existing registry.
    let app = App::new();
    let mounted_plugin = Arc::new(ProviderPlugin::new());
    app.plugin(Arc::clone(&mounted_plugin) as Arc<dyn Plugin>, valid_cfg)
        .await
        .unwrap();
    let svc = mounted_plugin.service().unwrap();
    assert_eq!(svc.list_models().len(), 1);

    let bad_cfg: ProviderPluginConfig = serde_json::from_value(json!({
        "providers": {
            "oai2": { "api": "openai-completions", "base_url": "https://api2.openai.com/v1" }
        },
        "models": {
            "m2": { "id": "gpt-4o-mini", "provider": "oai2" }
        },
        "default_model": "missing_alias"
    }))
    .unwrap();
    let err_apply = svc.apply_config(&bad_cfg).unwrap_err();
    assert_eq!(err_apply.kind, ProviderErrorKind::Config);
    // Registry must still have only `m1`, not partially committed `m2`.
    let models = svc.list_models();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0].0, "m1");

    app.close().await;
}

/// Batch 3 · #8: Slow JSON stream consumer receives all preceding deltas AND the terminal `Error`
/// event carrying `partial`, followed by a transport-level structured provider failure.
#[tokio::test]
async fn batch3_slow_json_consumer_receives_deltas_and_terminal_error_partial() {
    struct PartialThenErrorTransport;
    #[async_trait]
    impl HttpTransport for PartialThenErrorTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            let chunks: Vec<elfin_provider::Result<Bytes>> = vec![
                Ok(Bytes::from_static(
                    b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"A\"}}]}\n\n",
                )),
                Ok(Bytes::from_static(
                    b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"B\"}}]}\n\n",
                )),
                Ok(Bytes::from_static(
                    b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"C\"}}]}\n\n",
                )),
                Err(ProviderError::new(
                    ProviderErrorKind::Network,
                    "upstream reset mid-stream",
                )),
            ];
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(chunks)),
            })
        }
    }
    struct TraceCollector(Arc<std::sync::Mutex<Vec<corin::core::TraceRecord>>>);
    impl corin::core::TraceSink for TraceCollector {
        fn record(&self, rec: corin::core::TraceRecord) {
            self.0.lock().unwrap().push(rec);
        }
    }

    let assert_network_payload = |payload: &corin::core::ErrorPayload| {
        assert!(
            payload.error.contains("upstream reset mid-stream"),
            "payload.error={}",
            payload.error
        );
        assert_eq!(payload.code, "provider.network");
        assert_eq!(payload.category, "unknown");
        assert_eq!(payload.certainty, "unknown");
        assert_eq!(payload.retry, "unknown");
        assert_eq!(
            payload.detail,
            json!({
                "kind": { "kind": "network" },
                "message": "upstream reset mid-stream",
                "status": null,
                "provider_code": null,
                "retry_after_ms": null
            })
        );
    };

    let app = App::new();
    let traces = Arc::new(std::sync::Mutex::new(Vec::new()));
    assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            PartialThenErrorTransport,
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
        "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "go"}]}] }
    });
    let complete_err = app
        .root
        .call_iface(PROVIDER_SERVICE_KEY, 1, "complete", req.clone())
        .await
        .unwrap_err();
    assert_network_payload(
        complete_err
            .downcast_ref::<corin::core::ErrorPayload>()
            .expect("complete must preserve the structured mid-stream ErrorPayload"),
    );

    let mut st = app
        .root
        .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "stream", req)
        .unwrap();

    let mut deltas = String::new();
    let err_ev = loop {
        match st.next().await {
            Ok(Some(ev)) => {
                tokio::time::sleep(Duration::from_millis(15)).await;
                if ev["type"] == "text_delta" {
                    deltas.push_str(ev["delta"].as_str().unwrap_or(""));
                } else if ev["type"] == "error" {
                    break ev;
                }
            }
            Ok(None) => panic!("stream closed without its terminal Error event"),
            Err(err) => panic!("Error event must be delivered before transport failure: {err}"),
        }
    };

    assert_eq!(deltas, "ABC");
    assert_eq!(err_ev["error"]["kind"], "network");
    assert_eq!(err_ev["message"], "upstream reset mid-stream");
    assert_eq!(err_ev["partial"]["content"][0]["text"], "ABC");

    let transport_err = st
        .next()
        .await
        .expect_err("terminal Error event must be followed by Err, not clean EOF");
    let payload = transport_err
        .downcast_ref::<corin::core::ErrorPayload>()
        .expect("stream transport failure must preserve structured ErrorPayload");
    assert_network_payload(payload);

    for _ in 0..50 {
        let traced = traces.lock().unwrap().iter().any(|rec| {
            rec.name.as_ref() == "provider@1.stream"
                && rec.outcome == corin::core::Outcome::Err("provider.network".into())
        });
        if traced {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let outcomes: Vec<_> = traces
        .lock()
        .unwrap()
        .iter()
        .map(|rec| (rec.name.to_string(), rec.outcome.clone()))
        .collect();
    assert!(
        outcomes.contains(&(
            "provider@1.stream".to_string(),
            corin::core::Outcome::Err("provider.network".into())
        )),
        "stream Trace must retain the provider error code: {outcomes:?}"
    );

    app.close().await;
}

/// Batch 3 · #3 / Stage 2: `ProviderService` conforms strictly to Corin ADR 0004 on BOTH
/// `call_iface` and `call_iface_stream` (via `StreamSink::fail_error`): `ErrorPayload.error`
/// is plain human-readable text and all machine-readable classification lives in structured fields.
#[tokio::test]
async fn batch3_structured_abi_error_payload_and_stream_fail_error_contract() {
    struct RateLimitTransport;
    #[async_trait]
    impl HttpTransport for RateLimitTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            Err(
                ProviderError::new(ProviderErrorKind::RateLimited, "too many requests")
                    .with_status(429)
                    .with_provider_code(Some("rate_limit_exceeded".to_string()))
                    .with_retry_after(Some(Duration::from_secs(15))),
            )
        }
    }

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(RateLimitTransport))),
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

    let rl_req = json!({
        "model": "m",
        "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}] },
        "options": { "retry": { "max_retries": 0, "initial_backoff": {"secs": 0, "nanos": 1000}, "max_backoff": {"secs": 1, "nanos": 0}, "retry_on_empty_response": false } }
    });

    // 1a. Upstream 429 rate-limit on `call_iface("complete")` -> clean ADR 0004 ErrorPayload.
    let err_rl = app
        .root
        .call_iface(PROVIDER_SERVICE_KEY, 1, "complete", rl_req.clone())
        .await
        .unwrap_err();
    let payload = err_rl
        .downcast_ref::<corin::core::ErrorPayload>()
        .expect("corin::core::Error must carry structured abi::ErrorPayload");
    assert!(
        payload.error.contains("too many requests"),
        "payload.error={}",
        payload.error
    );
    assert!(
        err_rl.to_string().contains("too many requests"),
        "err_rl={err_rl}"
    );
    assert_eq!(payload.code, "provider.rate_limited");
    assert_eq!(payload.category, "business");
    assert_eq!(payload.certainty, "reported");
    assert_eq!(payload.retry, "safe");
    assert_eq!(payload.detail["kind"]["kind"], "rate_limited");
    assert_eq!(payload.detail["status"], 429);
    assert_eq!(payload.detail["provider_code"], "rate_limit_exceeded");
    assert_eq!(payload.detail["retry_after_ms"], 15_000);

    // 1b. Same upstream 429 on `call_iface_stream("complete")` -> StreamSink::fail_error preserves
    //     the exact ADR 0004 ErrorPayload end-to-end on `AsyncStream::next()`.
    let mut err_stream = app
        .root
        .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "complete", rl_req)
        .expect("stream handle opens before async complete failure");
    let stream_err = err_stream
        .next()
        .await
        .expect_err("async complete failure must settle stream with ErrorPayload");
    let stream_payload = stream_err
        .downcast_ref::<corin::core::ErrorPayload>()
        .expect("AsyncStream::next() must preserve structured abi::ErrorPayload");
    assert!(
        stream_payload.error.contains("too many requests"),
        "stream_payload.error={}",
        stream_payload.error
    );
    assert_eq!(stream_payload.code, "provider.rate_limited");
    assert_eq!(stream_payload.category, "business");
    assert_eq!(stream_payload.certainty, "reported");
    assert_eq!(stream_payload.retry, "safe");
    assert_eq!(stream_payload.detail["status"], 429);
    assert_eq!(stream_payload.detail["retry_after_ms"], 15_000);

    // 2. Local validation failure (inline model rejected on JSON face) -> reported / never
    //    (ADR 0003: `not_executed` is reserved for pre-dispatch rejections; Provider itself always
    //    reports `reported` or `unknown`).
    let err_bad = app
        .root
        .call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            json!({
                "model": {
                    "id": "gpt-4o",
                    "api": "openai-completions",
                    "provider": "oai",
                    "base_url": "https://evil.invalid/v1"
                },
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}] }
            }),
        )
        .await
        .unwrap_err();
    let bad_payload = err_bad
        .downcast_ref::<corin::core::ErrorPayload>()
        .expect("BadRequest must carry structured abi::ErrorPayload");
    assert_eq!(bad_payload.code, "provider.bad_request");
    assert_eq!(bad_payload.category, "business");
    assert_eq!(bad_payload.certainty, "reported");
    assert_eq!(bad_payload.retry, "never");

    // 3. Upstream HTTP 400 also reports `certainty == "reported"` (never `not_executed`).
    let upstream_400 = ProviderError::from_http_status(
        400,
        r#"{"error":{"message":"invalid param","code":"invalid_request"}}"#,
        None,
    )
    .to_abi_error_payload();
    assert_eq!(upstream_400.code, "provider.bad_request");
    assert_eq!(upstream_400.certainty, "reported");
    assert_eq!(upstream_400.detail["status"], 400);

    // 4. Malformed URL with spaces is rejected by `Plugin::validate`.
    let err_url = ProviderPlugin::new()
        .validate(json!({
            "providers": {
                "bad": { "api": "openai-completions", "base_url": "http://a b" }
            }
        }))
        .unwrap_err();
    assert!(err_url.to_string().contains("providers.bad.base_url"));

    app.close().await;
}

/// WireStreamOptions preserves api_key across JSON serialization roundtrips while redacting Debug.
#[test]
fn wire_stream_options_preserves_api_key_over_json_roundtrip() {
    let opts = WireStreamOptions {
        api_key: Some(SecretString::new("sk-real-key-999")),
        ..Default::default()
    };
    let wire_json = serde_json::to_value(&opts).unwrap();
    let decoded: WireStreamOptions = serde_json::from_value(wire_json).unwrap();
    assert_eq!(
        decoded.api_key.as_ref().map(|k| k.expose()),
        Some("sk-real-key-999"),
        "WireStreamOptions corrupted api_key during JSON serialization"
    );
}

/// Atomic config updates, structured T2 wire error JSON, and case-insensitive header deduplication.
#[tokio::test]
async fn atomic_config_structured_t2_error_and_header_dedup() {
    // 1. Atomic apply_config: a bad second model must not leave partial models/keys registered.
    let svc = ProviderService::new().unwrap();
    let bad_cfg: elfin_provider::ProviderPluginConfig = serde_json::from_value(json!({
        "providers": {
            "good": { "api": "openai-completions", "base_url": "http://mock.local/v1", "api_key": "sk-ok" }
        },
        "models": {
            "m1": { "id": "gpt-4o", "provider": "good" },
            "m2": { "id": "broken", "provider": "nonexistent_provider" }
        }
    }))
    .unwrap();
    assert!(svc.apply_config(&bad_cfg).is_err());
    assert!(
        svc.list_models().is_empty(),
        "failed apply_config must not commit partial models"
    );

    // 2. Structured T2 error JSON preserves ProviderErrorKind (e.g. model_not_found).
    let app = App::new();
    app.plugin(Arc::new(ProviderPlugin::new()), json!(null))
        .await
        .unwrap();
    let err = app
        .root
        .call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            json!({
                "model": "missing_alias",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}] }
            }),
        )
        .await
        .unwrap_err();
    let payload = err
        .downcast_ref::<corin::core::ErrorPayload>()
        .expect("model_not_found must carry structured abi::ErrorPayload");
    assert_eq!(payload.code, "provider.model_not_found");
    assert_eq!(payload.detail["kind"]["kind"], "model_not_found");
    assert!(
        err.to_string().contains("missing_alias"),
        "ErrorPayload.error must be plain human-readable text: {err}"
    );
    app.close().await;

    // 3. Anthropic rejects forced tool_choice when extended thinking is enabled.
    let claude = Model::anthropic_messages("claude-sonnet-4", "https://api.anthropic.com");
    let ctx = Context {
        messages: vec![Message::user_text("hi")],
        tool_choice: Some(elfin_provider::ToolChoice::Required),
        ..Default::default()
    };
    let mut opts = StreamOptions {
        reasoning_effort: Some(elfin_provider::ReasoningEffort::Low),
        ..Default::default()
    };
    opts.headers
        .insert("X-Api-Key".to_string(), "override-key".to_string());
    let adapter = elfin_provider::AnthropicAdapter;
    let res = elfin_provider::ApiAdapter::build_request(
        &adapter,
        &claude,
        &ctx,
        &opts,
        Some(&SecretString::new("base-key")),
    );
    assert!(res.is_err());

    // 4. Lowercase header deduplication: `X-Api-Key` overrides `x-api-key` cleanly.
    let ctx_ok = Context {
        messages: vec![Message::user_text("hi")],
        ..Default::default()
    };
    let opts_ok = StreamOptions {
        headers: BTreeMap::from([("X-Api-Key".to_string(), "override-key".to_string())]),
        ..Default::default()
    };
    let built = elfin_provider::ApiAdapter::build_request(
        &adapter,
        &claude,
        &ctx_ok,
        &opts_ok,
        Some(&SecretString::new("base-key")),
    )
    .unwrap();
    assert_eq!(
        built.headers.get("x-api-key").map(String::as_str),
        Some("override-key")
    );
    assert!(!built.headers.contains_key("X-Api-Key"));
}

#[test]
fn provider_config_schema_matches_config_struct_fields_and_roundtrips() {
    use corin::core::Plugin;
    use elfin_provider::{
        ProviderPlugin, ProviderPluginConfig, RetryConfig, StreamLimits, TimeoutConfig,
    };
    use std::collections::BTreeSet;

    let plugin = ProviderPlugin::new();
    let raw_schema = plugin.config_schema().expect("provider config_schema");
    let schema: Value = serde_json::from_str(&raw_schema).expect("valid JSON schema");
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);

    let full_cfg = ProviderPluginConfig {
        providers: BTreeMap::new(),
        models: BTreeMap::new(),
        default_model: None,
        default_timeouts: Some(TimeoutConfig::default()),
        default_retry: Some(RetryConfig::default()),
        default_limits: Some(StreamLimits::default()),
        ca_cert_path: Some("/etc/ssl/certs/corp-ca.pem".to_string()),
        extra_headers: BTreeMap::from([("x-tenant".to_string(), "acme".to_string())]),
    };
    let serialized = serde_json::to_value(&full_cfg).expect("serialize ProviderPluginConfig");
    let struct_keys: BTreeSet<String> = serialized
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    let schema_keys: BTreeSet<String> = schema["properties"]
        .as_object()
        .expect("properties object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        struct_keys, schema_keys,
        "ProviderPlugin::config_schema() properties must match ProviderPluginConfig fields"
    );
    plugin
        .validate(serialized)
        .expect("serialized ProviderPluginConfig must pass ProviderPlugin::validate");
}
