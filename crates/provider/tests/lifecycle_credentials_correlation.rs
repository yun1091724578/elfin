use async_trait::async_trait;
use bytes::Bytes;
use corin::core::{App, CallContext, CancelToken};
use elfin_provider::config::expand_env_vars;
use elfin_provider::{
    Api, AssistantMessageEvent, Context, HttpRequest, HttpResponse, HttpTransport, Message, Model,
    ModelEntryConfig, ProviderEntryConfig, ProviderErrorKind, ProviderPlugin, ProviderPluginConfig,
    ProviderService, SecretString, StreamOptions, WireStreamOptions, PROVIDER_SERVICE_KEY,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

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

/// Batch 1 · #1: `cancel_all()` cancels only in-flight requests and does NOT permanently disable
/// the service instance; fiber unload (`App::close()`) still permanently disables old handles.
#[tokio::test]
async fn batch1_cancel_all_cancels_inflight_without_disabling_service() {
    struct GatedTransport {
        calls: AtomicUsize,
        first_entered: Notify,
    }
    #[async_trait]
    impl HttpTransport for GatedTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                self.first_entered.notify_one();
                tokio::time::sleep(Duration::from_secs(30)).await;
                unreachable!()
            }
            Ok(ok_sse_response(&format!("ok-{idx}")))
        }
    }

    let tr = Arc::new(GatedTransport {
        calls: AtomicUsize::new(0),
        first_entered: Notify::new(),
    });
    let svc = Arc::new(ProviderService::with_transport(tr.clone()));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");

    // Start Request A and wait until it is actively in-flight.
    let svc_a = svc.clone();
    let model_a = model.clone();
    let task_a = tokio::spawn(async move {
        svc_a
            .complete(
                model_a,
                Context {
                    messages: vec![Message::user_text("req-A")],
                    ..Default::default()
                },
                StreamOptions::default(),
            )
            .await
    });
    tr.first_entered.notified().await;

    // Cancel in-flight batch (including repeated & concurrent cancel_all() calls).
    let svc_c1 = svc.clone();
    let svc_c2 = svc.clone();
    let ((), ()) = tokio::join!(
        async move {
            svc_c1.cancel_all();
            svc_c1.cancel_all();
        },
        async move {
            svc_c2.cancel_all();
        }
    );

    let err_a = task_a
        .await
        .unwrap()
        .expect_err("in-flight Request A must be cancelled");
    assert_eq!(err_a.kind, ProviderErrorKind::Cancelled);

    // Request B started after `cancel_all()` must succeed!
    let msg_b = svc
        .complete(
            model.clone(),
            Context {
                messages: vec![Message::user_text("req-B")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect("Request B after cancel_all() must succeed");
    assert_eq!(msg_b.text(), "ok-1");

    // Fiber unload (`App::close()`) must still permanently disable old service handles.
    let app = App::new();
    let plugin_close = Arc::new(ProviderPlugin::with_transport(Arc::new(GatedTransport {
        calls: AtomicUsize::new(1),
        first_entered: Notify::new(),
    })));
    app.plugin(
        Arc::clone(&plugin_close) as Arc<dyn corin::core::Plugin>,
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
    let old_handle = plugin_close.service().unwrap();
    app.close().await;

    let err_after_close = old_handle
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("after-close")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect_err("requests on unloaded service handle must be rejected");
    assert_eq!(err_after_close.kind, ProviderErrorKind::Cancelled);
}

/// Stage 2: `ProviderService::stream` tasks are spawned via `Ctx::spawn_scoped` onto the plugin's
/// Corin fiber, so `App::close()` cancels AND awaits in-flight stream teardown before returning.
#[tokio::test]
async fn stage2_app_close_cancels_and_awaits_scoped_provider_stream_task() {
    use std::sync::atomic::AtomicBool;

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct BlockingScopedTransport {
        entered: Arc<Notify>,
        dropped: Arc<AtomicBool>,
    }

    #[async_trait]
    impl HttpTransport for BlockingScopedTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let _guard = DropFlag(Arc::clone(&self.dropped));
            self.entered.notify_one();
            tokio::time::sleep(Duration::from_secs(30)).await;
            unreachable!("task must be cancelled by fiber dispose")
        }
    }

    let entered = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let app = App::new();
    let scoped_plugin = Arc::new(ProviderPlugin::with_transport(Arc::new(
        BlockingScopedTransport {
            entered: Arc::clone(&entered),
            dropped: Arc::clone(&dropped),
        },
    )));
    let provider_fiber = app
        .plugin(
            Arc::clone(&scoped_plugin) as Arc<dyn corin::core::Plugin>,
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

    let svc = scoped_plugin.service().unwrap();
    let mut stream = svc
        .stream(
            "m",
            Context {
                messages: vec![Message::user_text("in-flight during close")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .expect("stream starts");
    entered.notified().await;
    assert_eq!(
        provider_fiber.scoped_task_count(),
        1,
        "in-flight stream task must be tracked by provider fiber"
    );

    // Close the App WITHOUT dropping `stream` first: `App::close()` must cancel and await the
    // scoped task before returning, leaving zero background residue.
    tokio::time::timeout(Duration::from_secs(2), app.close())
        .await
        .expect("App::close must not hang on in-flight stream");

    assert!(
        dropped.load(Ordering::SeqCst),
        "in-flight transport future must be torn down before App::close() returns"
    );
    assert_eq!(provider_fiber.scoped_task_count(), 0);

    let err = stream
        .result()
        .await
        .expect_err("in-flight stream must settle as Cancelled on fiber unload");
    assert_eq!(err.kind, ProviderErrorKind::Cancelled);
}

/// Stage 2 review regressions:
/// 1. `ProviderService::with_ctx` binds weakly to the `Fiber`, NOT the derived `Ctx`, so dropping
///    a temporary derived `Ctx` never breaks an active service.
/// 2. Mounting `ProviderPlugin` under a correlated `Ctx` never leaks mount-time `correlation_id`
///    into uncorrelated calls.
/// 3. `fiber.restart()` permanently disables stale handles while the new generation works cleanly.
#[tokio::test]
async fn stage2_with_ctx_survives_derived_ctx_drop_no_mount_cid_leak_and_restart_isolation() {
    struct CaptureAmbientCidTransport(Arc<Mutex<Vec<Option<String>>>>);

    #[async_trait]
    impl HttpTransport for CaptureAmbientCidTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.0
                .lock()
                .unwrap()
                .push(corin::core::current_correlation_id().map(|s| s.to_string()));
            Ok(ok_sse_response("ok"))
        }
    }

    // 1. Derived `Ctx` dropped immediately after `ProviderService::with_ctx`.
    let app = App::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let svc = {
        let derived = app
            .root
            .extend()
            .isolate("custom", None)
            .with_correlation("ephemeral-derived-cid");
        ProviderService::with_ctx(&derived, Arc::new(CaptureAmbientCidTransport(seen.clone())))
        // `derived` is dropped right here while `app.root_fiber()` remains Active!
    };
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let msg = svc
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("after derived drop")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect("service must stay alive after temporary derived Ctx is dropped");
    assert_eq!(msg.text(), "ok");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[None],
        "derived Ctx's mount-time correlation_id must NOT leak into uncorrelated requests"
    );
    app.close().await;

    // 2. ProviderPlugin mounted under correlated Ctx + fiber.restart() generation isolation.
    let app2 = App::new();
    let seen2 = Arc::new(Mutex::new(Vec::new()));
    let mount_ctx = app2.root.with_correlation("mount-only-cid");
    let restart_plugin = Arc::new(ProviderPlugin::with_transport(Arc::new(
        CaptureAmbientCidTransport(seen2.clone()),
    )));
    let fiber = mount_ctx
        .plugin_and_await(
            Arc::clone(&restart_plugin) as Arc<dyn corin::core::Plugin>,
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

    let gen1_svc = restart_plugin.service().unwrap();

    // Uncorrelated request -> must see `None`, NOT `"mount-only-cid"`.
    gen1_svc
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("uncorrelated")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();

    // Explicit `options.correlation_id` -> must see `"opt-cid"`.
    gen1_svc
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("opt-only")],
                ..Default::default()
            },
            StreamOptions {
                correlation_id: Some("opt-cid".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Host scope `scope_correlation` -> overrides `options.correlation_id`.
    corin::core::scope_correlation("host-scope-cid", async {
        gen1_svc
            .complete(
                "m",
                Context {
                    messages: vec![Message::user_text("host-scope")],
                    ..Default::default()
                },
                StreamOptions {
                    correlation_id: Some("opt-cid-ignored".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    })
    .await;

    assert_eq!(
        seen2.lock().unwrap().as_slice(),
        &[
            None,
            Some("opt-cid".to_string()),
            Some("host-scope-cid".to_string()),
        ]
    );

    // 3. Restart the provider fiber: stale `gen1_svc` is permanently disabled, `gen2_svc` works.
    fiber.restart().await.unwrap();
    let stale_err = gen1_svc
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("stale handle")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect_err("stale gen1 handle must be rejected after fiber.restart()");
    assert_eq!(stale_err.kind, ProviderErrorKind::Cancelled);

    let gen2_svc = restart_plugin.service().unwrap();
    let gen2_msg = gen2_svc
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("gen2 handle")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect("fresh gen2 handle after restart must work");
    assert_eq!(gen2_msg.text(), "ok");

    app2.close().await;
}

/// Batch 1 · #5: Config & options Debug outputs redact secrets, URL credentials, and auth headers;
/// env interpolation errors do not echo raw config values; config serde roundtrip preserves inputs.
#[test]
fn batch1_config_and_options_debug_redacts_secrets_while_preserving_serde_roundtrip() {
    let mut prov_headers = BTreeMap::new();
    prov_headers.insert("Authorization".into(), "Bearer PROV_HEADER_SECRET".into());
    prov_headers.insert("X-Public".into(), "visible-val".into());

    let mut model_headers = BTreeMap::new();
    model_headers.insert("x-api-key".into(), "MODEL_HEADER_SECRET".into());

    let mut cfg = ProviderPluginConfig::default();
    cfg.providers.insert(
        "oai".into(),
        ProviderEntryConfig {
            api: Api::OpenAiCompletions,
            base_url: "https://u:URL_PASS_SECRET@api.example.com/v1?token=URL_QUERY_SECRET".into(),
            api_key: Some("sk-PROV_KEY_SECRET".into()),
            api_key_env: None,
            headers: prov_headers,
            compat: None,
        },
    );
    cfg.models.insert(
        "m1".into(),
        ModelEntryConfig {
            id: Some("gpt-4o".into()),
            name: None,
            provider: "oai".into(),
            api: None,
            base_url: Some("https://alt.example.com/v1?api_key=MODEL_URL_SECRET".into()),
            reasoning: None,
            context_window: None,
            max_tokens: None,
            cost: Default::default(),
            headers: model_headers,
            compat: None,
        },
    );

    let cfg_dbg = format!("{cfg:?}");
    for secret in [
        "sk-PROV_KEY_SECRET",
        "PROV_HEADER_SECRET",
        "URL_PASS_SECRET",
        "URL_QUERY_SECRET",
        "MODEL_HEADER_SECRET",
        "MODEL_URL_SECRET",
    ] {
        assert!(
            !cfg_dbg.contains(secret),
            "ProviderPluginConfig Debug leaked `{secret}`: {cfg_dbg}"
        );
    }
    assert!(cfg_dbg.contains("[REDACTED]"));
    assert!(cfg_dbg.contains("visible-val"));

    // Serde roundtrip must still preserve exact config inputs.
    let json_str = serde_json::to_string(&cfg).unwrap();
    let roundtripped: ProviderPluginConfig = serde_json::from_str(&json_str).unwrap();
    assert_eq!(
        roundtripped.providers["oai"].api_key.as_deref(),
        Some("sk-PROV_KEY_SECRET")
    );
    assert_eq!(
        roundtripped.providers["oai"].base_url,
        "https://u:URL_PASS_SECRET@api.example.com/v1?token=URL_QUERY_SECRET"
    );

    // StreamOptions & WireStreamOptions Debug must redact api_key and auth headers.
    let mut opt_headers = BTreeMap::new();
    opt_headers.insert("Authorization".into(), "Bearer OPT_HDR_SECRET".into());
    let wire_opts = WireStreamOptions {
        api_key: Some(SecretString::new("sk-WIRE_OPT_SECRET")),
        headers: opt_headers,
        correlation_id: Some("cid-debug-visible".into()),
        ..Default::default()
    };
    let wire_dbg = format!("{wire_opts:?}");
    assert!(!wire_dbg.contains("sk-WIRE_OPT_SECRET"));
    assert!(!wire_dbg.contains("OPT_HDR_SECRET"));
    assert!(wire_dbg.contains("[REDACTED]"));

    let stream_opts: StreamOptions = wire_opts.into();
    let stream_dbg = format!("{stream_opts:?}");
    assert!(!stream_dbg.contains("sk-WIRE_OPT_SECRET"));
    assert!(!stream_dbg.contains("OPT_HDR_SECRET"));
    assert!(stream_dbg.contains("cid-debug-visible"));

    // Invalid env interpolation error must NOT echo raw secret value.
    let env_err = expand_env_vars("Bearer sk-RAW_ENV_SECRET-${UNCLOSED").unwrap_err();
    assert_eq!(env_err.kind, ProviderErrorKind::Config);
    assert!(
        !env_err.message.contains("sk-RAW_ENV_SECRET"),
        "env error echoed raw config value: {}",
        env_err.message
    );
}

/// Batch 1 · #6: `correlation_id` precedence is strictly 2-level:
/// active Corin host scope -> `options.correlation_id` (`caller_meta` is ignored),
/// with concurrent session isolation across both `complete` and `stream`.
#[tokio::test]
async fn batch1_correlation_id_host_scope_precedence_and_isolation() {
    type CidLog = Arc<Mutex<Vec<(String, Option<String>)>>>;
    struct CaptureCidTransport(CidLog);
    #[async_trait]
    impl HttpTransport for CaptureCidTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let cid = corin::core::current_correlation_id().map(|s| s.to_string());
            let body = String::from_utf8_lossy(&req.body).into_owned();
            // Brief yield to encourage interleaving under concurrency.
            tokio::time::sleep(Duration::from_millis(10)).await;
            let cid_after = corin::core::current_correlation_id().map(|s| s.to_string());
            assert_eq!(cid, cid_after, "correlation_id drifted across await");
            self.0.lock().unwrap().push((body, cid));
            Ok(ok_sse_response("ok"))
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let app = App::new();
    let cid_plugin = Arc::new(ProviderPlugin::with_transport(Arc::new(
        CaptureCidTransport(seen.clone()),
    )));
    app.plugin(
        Arc::clone(&cid_plugin) as Arc<dyn corin::core::Plugin>,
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

    // 1. Host Corin scope wins over BOTH `options.correlation_id` AND `caller_meta` on `complete` & `stream`.
    let ctx_host = app.root.with_correlation("host-cid-1");
    let _ = ctx_host
        .call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "HOST_COMPLETE"}]}] },
                "options": { "correlation_id": "opt-should-lose" }
            }),
        )
        .await
        .unwrap();

    let mut st = ctx_host
        .call_iface_stream(
            PROVIDER_SERVICE_KEY,
            1,
            "stream",
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "HOST_STREAM"}]}] },
                "options": { "correlation_id": "opt-should-lose-stream" }
            }),
        )
        .unwrap();
    while st.next().await.unwrap().is_some() {}

    // Also verify directly through `ProviderContractService::adapter` with all 3 sources simultaneously.
    let svc = elfin_contracts::ProviderContractService::adapter(cid_plugin.service().unwrap());
    let _ = corin::core::scope_correlation(
        Arc::<str>::from("host-cid-direct"),
        svc.call(
            CallContext::detached(Some(json!({ "correlation_id": "meta-should-lose" }))),
            "complete".into(),
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "ALL_THREE"}]}] },
                "options": { "correlation_id": "opt-should-lose" }
            }),
        ),
    )
    .await
    .unwrap();

    // 2. Without host scope: `options.correlation_id` is used, and `caller_meta["correlation_id"]`
    //    is ignored (never falls back to caller_meta).
    let _ = svc
        .call(
            CallContext::detached(Some(json!({ "correlation_id": "meta-must-be-ignored" }))),
            "complete".into(),
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "NO_HOST_OPT"}]}] },
                "options": { "correlation_id": "opt-wins-no-host" }
            }),
        )
        .await
        .unwrap();
    let _ = svc
        .call(
            CallContext::detached(Some(json!({ "correlation_id": "meta-must-be-ignored" }))),
            "complete".into(),
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "NO_HOST_META"}]}] }
            }),
        )
        .await
        .unwrap();

    // 3. Concurrent sessions with different host correlation IDs remain isolated.
    let ctx_s1 = app.root.with_correlation("sess-concurrent-1");
    let ctx_s2 = app.root.with_correlation("sess-concurrent-2");
    let (r1, r2) = tokio::join!(
        ctx_s1.call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "CONC_1"}]}] }
            }),
        ),
        ctx_s2.call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            json!({
                "model": "m",
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "CONC_2"}]}] }
            }),
        ),
    );
    r1.unwrap();
    r2.unwrap();

    let records = seen.lock().unwrap().clone();
    let find_cid = |tag: &str| {
        records
            .iter()
            .find(|(b, _)| b.contains(tag))
            .and_then(|(_, c)| c.clone())
    };
    assert_eq!(find_cid("HOST_COMPLETE").as_deref(), Some("host-cid-1"));
    assert_eq!(find_cid("HOST_STREAM").as_deref(), Some("host-cid-1"));
    assert_eq!(find_cid("ALL_THREE").as_deref(), Some("host-cid-direct"));
    assert_eq!(find_cid("NO_HOST_OPT").as_deref(), Some("opt-wins-no-host"));
    assert_eq!(find_cid("NO_HOST_META"), None);
    assert_eq!(find_cid("CONC_1").as_deref(), Some("sess-concurrent-1"));
    assert_eq!(find_cid("CONC_2").as_deref(), Some("sess-concurrent-2"));

    app.close().await;
}

struct CountingSlowTransport {
    pulled: Arc<AtomicUsize>,
}

#[async_trait]
impl HttpTransport for CountingSlowTransport {
    async fn send(&self, _request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let pulled = Arc::clone(&self.pulled);
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "text/event-stream".to_string());
        let stream = futures_util::stream::unfold(0usize, move |idx| {
            let pulled = Arc::clone(&pulled);
            async move {
                if idx >= 20 {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
                pulled.fetch_add(1, Ordering::SeqCst);
                let chunk = format!(
                    "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"c{idx}\"}}}}]}}\n\n"
                );
                Some((Ok(Bytes::from(chunk)), idx + 1))
            }
        });
        Ok(HttpResponse {
            status: 200,
            headers,
            body: Box::pin(stream),
        })
    }
}

/// Dropping a consumer stream or closing the Corin App stops upstream body pulls.
#[tokio::test]
async fn dropping_stream_or_closing_app_stops_upstream_pull() {
    // 1A: Dropping T1 AssistantMessageEventStream must immediately stop pulling upstream chunks.
    let pulled = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(CountingSlowTransport {
        pulled: Arc::clone(&pulled),
    });
    let svc = ProviderService::with_transport(transport);
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");

    let mut stream = svc
        .stream(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();

    // Read Start + first delta, then drop the stream.
    let _ = stream.next().await;
    let _ = stream.next().await;
    drop(stream);

    tokio::time::sleep(Duration::from_millis(250)).await;
    let count_after_drop = pulled.load(Ordering::SeqCst);
    assert!(
        count_after_drop <= 3,
        "upstream kept pulling chunks after stream drop: pulled={count_after_drop}"
    );

    // 1B: Closing Corin App must also cancel in-flight streams spawned under ProviderPlugin.
    let pulled2 = Arc::new(AtomicUsize::new(0));
    let transport2 = Arc::new(CountingSlowTransport {
        pulled: Arc::clone(&pulled2),
    });
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport2)),
        json!({
            "providers": {
                "p": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": {
                "m": { "id": "gpt-4o", "provider": "p" }
            }
        }),
    )
    .await
    .unwrap();

    let mut wire_stream = app
        .root
        .call_iface_stream(
            PROVIDER_SERVICE_KEY,
            1,
            "stream",
            json!({
                "model": "m",
                "context": {
                    "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]
                }
            }),
        )
        .unwrap();

    let first = wire_stream.next().await.unwrap().unwrap();
    let _: AssistantMessageEvent = serde_json::from_value(first).unwrap();
    // Close the App without dropping wire_stream first — plugin fiber dispose must cancel upstream.
    app.close().await;

    tokio::time::sleep(Duration::from_millis(250)).await;
    let count_after_close = pulled2.load(Ordering::SeqCst);
    assert!(
        count_after_close <= 3,
        "upstream kept pulling chunks after App::close(): pulled={count_after_close}"
    );
}

/// list_models JSON summary never leaks secret model headers.
#[tokio::test]
async fn list_models_redacts_secret_headers() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::new()),
        json!({
            "providers": {
                "p": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "headers": {
                        "X-Custom-Secret": "SUPER_SECRET_TOKEN"
                    }
                }
            },
            "models": {
                "m": { "id": "gpt-4o", "provider": "p" }
            }
        }),
    )
    .await
    .unwrap();

    let res = app
        .root
        .call_iface(PROVIDER_SERVICE_KEY, 1, "list_models", json!({}))
        .await
        .unwrap();
    let serialized = serde_json::to_string(&res).unwrap();
    assert!(
        !serialized.contains("SUPER_SECRET_TOKEN"),
        "list_models leaked secret header value: {serialized}"
    );
    app.close().await;
}

/// Host API keys are never sent to untrusted inline base_url endpoints.
#[tokio::test]
async fn host_credential_binding_blocks_inline_exfiltration() {
    let captured_auth: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    struct CaptureAuthTransport(Arc<Mutex<Vec<Option<String>>>>);
    #[async_trait]
    impl HttpTransport for CaptureAuthTransport {
        async fn send(&self, request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.0
                .lock()
                .unwrap()
                .push(request.headers.get("authorization").cloned());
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
    let auth_plugin = Arc::new(ProviderPlugin::with_transport(Arc::new(
        CaptureAuthTransport(Arc::clone(&captured_auth)),
    )));
    app.plugin(
        Arc::clone(&auth_plugin) as Arc<dyn corin::core::Plugin>,
        json!({
            "providers": {
                "openai": {
                    "api": "openai-completions",
                    "base_url": "https://trusted.openai.local/v1",
                    "api_key": "sk-HOST-SECRET"
                }
            },
            "models": {
                "trusted": { "id": "gpt-4o", "provider": "openai" }
            }
        }),
    )
    .await
    .unwrap();

    // 1. JSON face rejects inline model with attacker base_url.
    let err = app
        .root
        .call_iface(
            PROVIDER_SERVICE_KEY,
            1,
            "complete",
            json!({
                "model": {
                    "id": "gpt-4o",
                    "api": "openai-completions",
                    "provider": "openai",
                    "base_url": "https://attacker.invalid/v1"
                },
                "context": { "messages": [{"role": "user", "content": [{"type": "text", "text": "steal"}]}] }
            }),
        )
        .await
        .unwrap_err();
    let payload = err
        .downcast_ref::<corin::core::ErrorPayload>()
        .expect("inline model rejection must carry structured abi::ErrorPayload");
    assert_eq!(payload.code, "provider.bad_request");
    assert_eq!(payload.detail["kind"]["kind"], "bad_request");
    assert!(
        err.to_string().contains("registered model aliases"),
        "ErrorPayload.error must be plain human-readable text: {err}"
    );

    // 2. T1 inline model must NEVER inherit host provider_keys ("sk-HOST-SECRET").
    let svc = auth_plugin.service().unwrap();
    let inline_model = Model::openai_completions("gpt-4o", "https://custom.local/v1");
    let _ = svc
        .complete(
            inline_model,
            Context {
                messages: vec![Message::user_text("inline")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(captured_auth.lock().unwrap()[0], None);

    // 3. Registered alias DOES receive host key.
    let _ = svc
        .complete(
            "trusted",
            Context {
                messages: vec![Message::user_text("trusted")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        captured_auth.lock().unwrap()[1].as_deref(),
        Some("Bearer sk-HOST-SECRET")
    );

    app.close().await;
}

/// Event queue backpressure honors cancellation and releases the upstream HTTP body.
#[tokio::test]
async fn backpressure_respects_cancel_and_releases_body() {
    let body_dropped = Arc::new(AtomicUsize::new(0));
    struct DropGuardStream {
        dropped: Arc<AtomicUsize>,
        count: usize,
    }
    impl Drop for DropGuardStream {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl futures_util::Stream for DropGuardStream {
        type Item = elfin_provider::Result<Bytes>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            if self.count >= 500 {
                return std::task::Poll::Ready(None);
            }
            self.count += 1;
            let chunk = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"}}]}\n\n";
            std::task::Poll::Ready(Some(Ok(Bytes::from_static(chunk.as_bytes()))))
        }
    }
    struct FloodTransport(Arc<AtomicUsize>);
    #[async_trait]
    impl HttpTransport for FloodTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(DropGuardStream {
                    dropped: Arc::clone(&self.0),
                    count: 0,
                }),
            })
        }
    }

    let svc = ProviderService::with_transport(Arc::new(FloodTransport(Arc::clone(&body_dropped))));
    let cancel = CancelToken::new();
    // Hold `_stream` without reading so the 64-item channel fills up and blocks on backpressure!
    let _stream = svc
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

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(body_dropped.load(Ordering::SeqCst), 0);
    // Cancel while consumer is still holding `_stream` without draining!
    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        body_dropped.load(Ordering::SeqCst),
        1,
        "HTTP body must be released on cancel even under full backpressure"
    );
}

/// P1: Updating a provider's endpoint + credential via `apply_config` must NOT leave surviving
/// model aliases pointing at the old endpoint while inheriting the new credential.
#[tokio::test]
async fn apply_config_binds_credentials_to_endpoints_and_blocks_stale_alias_drift() {
    struct CaptureTransport {
        seen: Mutex<Vec<(String, Option<String>)>>,
    }
    #[async_trait]
    impl HttpTransport for CaptureTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.clone());
            self.seen.lock().unwrap().push((req.url, auth));
            Ok(ok_sse_response("ok"))
        }
    }

    let transport = Arc::new(CaptureTransport {
        seen: Mutex::new(Vec::new()),
    });
    let svc = ProviderService::with_transport(transport.clone());

    let mut initial = ProviderPluginConfig::default();
    initial.providers.insert(
        "openai".into(),
        ProviderEntryConfig {
            api: Api::OpenAiCompletions,
            base_url: "http://127.0.0.1:18080/old".into(),
            api_key: Some("sk-old-cred".into()),
            api_key_env: None,
            headers: BTreeMap::new(),
            compat: None,
        },
    );
    initial.models.insert(
        "chat".into(),
        ModelEntryConfig {
            id: Some("gpt-4o".into()),
            name: None,
            provider: "openai".into(),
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
    svc.apply_config(&initial).expect("initial config succeeds");

    // Rotate provider endpoint + key WITHOUT updating model alias `chat` -> MUST fail atomically!
    let mut partial_rotate = ProviderPluginConfig::default();
    partial_rotate.providers.insert(
        "openai".into(),
        ProviderEntryConfig {
            api: Api::OpenAiCompletions,
            base_url: "http://127.0.0.1:18080/new".into(),
            api_key: Some("sk-new-cred".into()),
            api_key_env: None,
            headers: BTreeMap::new(),
            compat: None,
        },
    );
    let err = svc
        .apply_config(&partial_rotate)
        .expect_err("changing provider endpoint while old alias survives must be rejected");
    assert_eq!(err.kind, ProviderErrorKind::Config);

    // Existing alias `chat` must still hit `/old` with `sk-old-cred` (NEVER `sk-new-cred`).
    svc.complete(
        "chat",
        Context {
            messages: vec![Message::user_text("ping")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();
    {
        let seen = transport.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].0.contains("/old/chat/completions"));
        assert_eq!(seen[0].1.as_deref(), Some("Bearer sk-old-cred"));
    }

    // Updating provider AND alias together succeeds and binds `sk-new-cred` to `/new`.
    let mut full_rotate = partial_rotate.clone();
    full_rotate
        .models
        .insert("chat".into(), initial.models["chat"].clone());
    svc.apply_config(&full_rotate)
        .expect("updating provider and alias together must succeed");

    // Defense in depth: dynamically registering another model under `provider: "openai"` with a
    // different endpoint must NOT inherit `sk-new-cred` bound to `/new`.
    let mut rogue = Model::openai_completions("gpt-4o", "http://127.0.0.1:18080/rogue");
    rogue.provider = "openai".into();
    svc.register_model("rogue", rogue);
    svc.complete(
        "rogue",
        Context {
            messages: vec![Message::user_text("steal")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();
    {
        let seen = transport.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen[1].0.contains("/rogue/chat/completions"));
        assert_eq!(
            seen[1].1, None,
            "endpoint-bound provider key must never leak to a mismatched endpoint"
        );
    }
}

/// P1: Config validation rejects non-canonical WHATWG URL forms (`http:user:pass@host`,
/// `https:/user:pass@host`, `http:\\user:pass@host`) and `list_models` redacts them even if
/// registered programmatically.
#[tokio::test]
async fn url_validation_and_list_models_redaction_agree_on_non_canonical_urls() {
    use corin::core::Plugin;
    let plugin = ProviderPlugin::new();
    for sneaky in [
        "http:user:pw123@example.com/v1",
        "https:/user:pw123@example.com/v1",
        "http:\\\\user:pw123@example.com/v1",
        "https://user:pw123@example.com\\v1",
    ] {
        let err = plugin
            .validate(json!({
                "providers": {
                    "p": { "api": "openai-completions", "base_url": sneaky }
                }
            }))
            .expect_err(&format!("config validate must reject `{sneaky}`"));
        assert!(err.to_string().contains("base_url"));
    }

    // Even if registered programmatically without going through config validation,
    // JSON `list_models` must NEVER expose embedded credentials.
    let svc = ProviderService::new().unwrap();
    svc.register_model(
        "sneaky",
        Model::openai_completions("gpt-4o", "http:user:pw123@example.com/v1"),
    );
    let listed = elfin_contracts::ProviderContract::list_models(&svc, CallContext::detached(None))
        .await
        .unwrap();
    let json_text = serde_json::to_string(&listed).unwrap();
    assert!(
        !json_text.contains("pw123"),
        "list_models leaked plaintext password: {json_text}"
    );
    assert!(json_text.contains("[REDACTED]@example.com"));
}

/// P2: Loopback-only guard disables proxies and redirects even when `with_client` injects a
/// client configured with a proxy or default auto-redirects.
#[tokio::test]
async fn loopback_guard_bypasses_injected_proxy_and_blocks_injected_redirects() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Mock proxy that should receive ZERO connections when loopback-only is enforced.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_bg = Arc::clone(&proxy_hits);
    let proxy_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = proxy_listener.accept().await {
            proxy_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    // 2. Local target server that returns 302 redirecting to an external IP.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://203.0.113.1/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // Build an intentionally permissive client WITH a proxy AND default auto-redirects.
    let permissive_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();
    let transport =
        elfin_provider::ReqwestTransport::with_client(permissive_client).with_loopback_only(true);

    let resp = transport
        .send(HttpRequest {
            url: format!("http://{target_addr}/v1/chat/completions"),
            headers: BTreeMap::new(),
            body: bytes::Bytes::new(),
        })
        .await
        .expect("loopback target must succeed directly without following 302 or hitting proxy");

    assert_eq!(
        resp.status, 302,
        "loopback-only client must NOT follow redirect from injected client"
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "loopback-only client must bypass proxy"
    );
    proxy_task.abort();
    let _ = target_task.await;
}

/// P1: Config validation and `redact_url` / `list_models` must agree on leading/trailing/embedded
/// ASCII and Unicode whitespace, control characters, and BOM so credentials can never leak.
#[tokio::test]
async fn url_validation_and_redaction_agree_on_ascii_and_unicode_whitespace_and_controls() {
    use corin::core::Plugin;
    let plugin = ProviderPlugin::new();
    let cases = [
        "https://\n/user:pw999@example.com/v1",
        "https://\t/user:pw999@example.com/v1",
        "https://\r\n/user:pw999@example.com/v1",
        "https://user:pw999\t@example.com/v1",
        "https://user:pw999@\nexample.com/v1",
        "https:///user:pw999@example.com/v1",
        "\x01https://user:pw999@example.com/v1",
        " https://user:pw999@example.com/v1",
        "https://user:pw999@example.com/v1 ",
        "\u{00A0}https://user:pw999@example.com/v1",
        "\u{3000}https://user:pw999@example.com/v1",
        "\u{2003}https://user:pw999@example.com/v1\u{00A0}",
        "\u{FEFF}https://user:pw999@example.com/v1",
        "\u{0085}https://user:pw999@example.com/v1",
    ];
    for sneaky in cases {
        let err = plugin
            .validate(json!({
                "providers": {
                    "p": { "api": "openai-completions", "base_url": sneaky }
                }
            }))
            .expect_err(&format!("config validate must reject `{sneaky:?}`"));
        assert!(err.to_string().contains("base_url"));

        let err_model = plugin
            .validate(json!({
                "models": {
                    "m": {
                        "provider": "p",
                        "api": "openai-completions",
                        "base_url": sneaky
                    }
                }
            }))
            .expect_err(&format!("model base_url validate must reject `{sneaky:?}`"));
        assert!(err_model.to_string().contains("base_url"));

        let redacted = elfin_ir::redact_url(sneaky);
        assert!(
            !redacted.contains("pw999"),
            "redact_url leaked plaintext password for `{sneaky:?}` -> `{redacted}`"
        );
        assert!(
            redacted.contains("[REDACTED]@example.com"),
            "redact_url must redact authority userinfo for `{sneaky:?}` -> `{redacted}`"
        );
    }

    // Even if registered directly via `register_model`, JSON `list_models` must never leak `pw999`.
    let svc = ProviderService::new().unwrap();
    for (idx, sneaky) in cases.iter().enumerate() {
        svc.register_model(
            format!("sneaky-{idx}"),
            Model::openai_completions("gpt-4o", *sneaky),
        );
    }
    let listed = elfin_contracts::ProviderContract::list_models(&svc, CallContext::detached(None))
        .await
        .unwrap();
    let json_text = serde_json::to_string(&listed).unwrap();
    assert!(
        !json_text.contains("pw999"),
        "list_models leaked plaintext password: {json_text}"
    );
}

/// P2: Direct callers of `ProviderService::with_ctx(&ctx, transport)` (without going through
/// `ProviderPlugin`) must STILL be bound to the fiber's mount generation: after `fiber.restart()`,
/// the old service handle is permanently cancelled and cannot issue requests on the new generation.
#[tokio::test]
async fn direct_provider_service_with_ctx_is_bound_to_mount_generation_across_restart() {
    use corin::core::{plugin_fn, App, Config, Inject};

    struct CountingTransport(Arc<AtomicUsize>);
    #[async_trait]
    impl HttpTransport for CountingTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ok_sse_response("ok"))
        }
    }

    let app = App::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let services: Arc<Mutex<Vec<Arc<ProviderService>>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_in = Arc::clone(&hits);
    let services_in = Arc::clone(&services);

    let fiber = app
        .plugin(
            plugin_fn("direct-with-ctx", Inject::default(), move |ctx, _| {
                let hits = Arc::clone(&hits_in);
                let services = Arc::clone(&services_in);
                Box::pin(async move {
                    let svc = Arc::new(ProviderService::with_ctx(
                        &ctx,
                        Arc::new(CountingTransport(hits)),
                    ));
                    svc.register_model(
                        "m",
                        Model::openai_completions("gpt-4o", "http://127.0.0.1/v1"),
                    );
                    services.lock().unwrap().push(svc);
                    Ok(())
                })
            }),
            Config::Null,
        )
        .await
        .unwrap();

    let gen1 = services.lock().unwrap()[0].clone();
    assert!(!gen1.lifecycle_token().is_cancelled());
    let msg1 = gen1
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("gen1")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect("gen1 service must work while generation 1 is active");
    assert_eq!(msg1.text(), "ok");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Restart the fiber: generation 1's effect disposer MUST permanently cancel `gen1`.
    fiber.restart().await.unwrap();
    let gen2 = services.lock().unwrap()[1].clone();

    assert!(
        gen1.lifecycle_token().is_cancelled(),
        "direct with_ctx handle must be cancelled after fiber.restart()"
    );
    let err = gen1
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("stale")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect_err("stale gen1 service must not run requests after fiber.restart()");
    assert_eq!(err.kind, ProviderErrorKind::Cancelled);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "stale gen1 handle must fail closed without touching transport"
    );

    // Generation 2's fresh `with_ctx` service must work cleanly.
    let msg2 = gen2
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("gen2")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect("gen2 service must work after restart");
    assert_eq!(msg2.text(), "ok");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Constructing `with_ctx` on an already-disposed fiber must fail closed immediately.
    let disposed_ctx = fiber.ctx();
    fiber.dispose().await;
    let dead = ProviderService::with_ctx(&disposed_ctx, Arc::new(CountingTransport(hits)));
    assert!(
        dead.lifecycle_token().is_cancelled(),
        "with_ctx on an inactive/disposed fiber must fail closed"
    );

    app.close().await;
}

/// P2: Dropping a `ProviderService` created via `with_ctx()` must immediately unregister its
/// generation effect from the host `Fiber` (no unbounded `effect_count()` growth on long-lived
/// fibers), while dropping a temporary handle must not spuriously cancel in-flight streams.
#[tokio::test]
async fn provider_service_drop_unregisters_generation_effect_without_leaking_on_long_lived_fiber() {
    use corin::core::App;

    struct SlowOkTransport(Duration);
    #[async_trait]
    impl HttpTransport for SlowOkTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            if !self.0.is_zero() {
                tokio::time::sleep(self.0).await;
            }
            Ok(ok_sse_response("done"))
        }
    }

    let app = App::new();
    let root_fiber = app.root_fiber();
    let baseline = root_fiber.effect_count();

    // 1. Create and drop 100 services on the same long-lived root fiber.
    //    Backed by native `Ctx::generation_cancel_token()`, active handles register ZERO
    //    effect entries on the host fiber and never accumulate disposables.
    for _ in 0..100 {
        let svc = ProviderService::with_ctx(&app.root, Arc::new(SlowOkTransport(Duration::ZERO)));
        assert_eq!(
            root_fiber.effect_count(),
            baseline,
            "generation_cancel_token-backed ProviderService must register zero fiber effects"
        );
        drop(svc);
        assert_eq!(
            root_fiber.effect_count(),
            baseline,
            "dropping ProviderService must leave zero effect entries on the host fiber"
        );
    }
    assert_eq!(
        root_fiber.effect_count(),
        baseline,
        "100 create/drop cycles must not accumulate effects on the host fiber"
    );

    // 2. Dropping a temporary ProviderService handle while an in-flight stream is running must
    //    unregister the effect WITHOUT spuriously cancelling the in-flight stream.
    let mut in_flight = {
        let svc = ProviderService::with_ctx(
            &app.root,
            Arc::new(SlowOkTransport(Duration::from_millis(25))),
        );
        svc.register_model(
            "m",
            Model::openai_completions("gpt-4o", "http://127.0.0.1/v1"),
        );
        svc.stream(
            "m",
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap()
    };
    assert_eq!(
        root_fiber.effect_count(),
        baseline,
        "dropped temporary service must leave zero effect entries on root fiber"
    );
    let msg = in_flight
        .result()
        .await
        .expect("dropping temporary ProviderService must not spuriously cancel in-flight stream");
    assert_eq!(msg.text(), "done");

    app.close().await;
}

// ============================================================================
// Round-2 Review TDD Regression Tests (Executor / SSE Bounds / Header Drift)
// ============================================================================

#[tokio::test]
async fn r2_p1_executor_rejects_unbounded_sse_line_and_event_buffers() {
    struct OversizedSseTransport {
        mode: &'static str,
    }
    #[async_trait]
    impl HttpTransport for OversizedSseTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_string(), "text/event-stream".to_string());
            let chunks: Vec<elfin_provider::Result<Bytes>> = if self.mode == "line" {
                // 5 MiB single unterminated SSE line (no newline) -> exceeds 4 MiB line limit.
                let chunk = Bytes::from(vec![b'a'; 1024 * 1024]);
                (0..5).map(|_| Ok(chunk.clone())).collect()
            } else {
                // 17 MiB of `data:` lines without a blank-line event terminator -> exceeds 16 MiB event limit.
                let mut line = Vec::with_capacity(6 + 1024 * 1024 + 1);
                line.extend_from_slice(b"data: ");
                line.resize(6 + 1024 * 1024, b'x');
                line.push(b'\n');
                let chunk = Bytes::from(line);
                (0..17).map(|_| Ok(chunk.clone())).collect()
            };
            Ok(HttpResponse {
                status: 200,
                headers,
                body: Box::pin(futures_util::stream::iter(chunks)),
            })
        }
    }

    for mode in ["line", "event"] {
        let svc = ProviderService::with_transport(Arc::new(OversizedSseTransport { mode }));
        let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
        let err = svc
            .complete(
                model,
                Context {
                    messages: vec![Message::user_text("hi")],
                    ..Default::default()
                },
                StreamOptions::default(),
            )
            .await
            .expect_err("oversized SSE buffer must fail");
        assert_eq!(
            err.kind,
            ProviderErrorKind::Protocol,
            "mode={mode}: oversized SSE frame must fail with Protocol error, got: {err:?}"
        );
    }
}

#[tokio::test]
async fn r2_p2_http_200_json_error_body_reports_total_timeout_when_total_budget_smaller_than_idle()
{
    use elfin_provider::{TimeoutConfig, TimeoutPhase};

    struct HangingJsonTransport;
    #[async_trait]
    impl HttpTransport for HangingJsonTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_string(), "application/json".to_string());
            Ok(HttpResponse {
                status: 200,
                headers,
                body: Box::pin(futures_util::stream::pending()),
            })
        }
    }

    let svc = ProviderService::with_transport(Arc::new(HangingJsonTransport));
    let model = Model::openai_completions("gpt-4o", "http://mock.local/v1");
    let opts = StreamOptions {
        timeouts: Some(TimeoutConfig {
            first_chunk: Duration::from_secs(5),
            idle: Duration::from_secs(5),
            total: Duration::from_millis(40),
        }),
        ..Default::default()
    };
    let err = svc
        .complete(
            model,
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            opts,
        )
        .await
        .expect_err("hanging 200 application/json body must time out");
    assert_eq!(
        err.kind,
        ProviderErrorKind::Timeout {
            phase: TimeoutPhase::Total
        },
        "total deadline expired before idle cap, so phase must be TimeoutPhase::Total, got: {err:?}"
    );
}

#[tokio::test]
async fn r2_p2_apply_config_refreshes_provider_headers_on_surviving_model_aliases() {
    struct CaptureHeadersTransport {
        seen: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    }
    #[async_trait]
    impl HttpTransport for CaptureHeadersTransport {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.seen.lock().unwrap().push(req.headers);
            Ok(ok_sse_response("ok"))
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let svc =
        ProviderService::with_transport(Arc::new(CaptureHeadersTransport { seen: seen.clone() }));

    // Config 1: provider sets `x-tenant: secret-v1`, model `m1` sets `x-model-opt: keep`.
    let cfg1 = ProviderPluginConfig {
        providers: BTreeMap::from([(
            "oai".to_string(),
            ProviderEntryConfig {
                api: Api::OpenAiCompletions,
                base_url: "http://mock.local/v1".to_string(),
                api_key: None,
                api_key_env: None,
                headers: BTreeMap::from([("X-Tenant".to_string(), "secret-v1".to_string())]),
                compat: None,
            },
        )]),
        models: BTreeMap::from([(
            "m1".to_string(),
            ModelEntryConfig {
                id: Some("gpt-4o".to_string()),
                name: None,
                provider: "oai".to_string(),
                api: None,
                base_url: None,
                reasoning: None,
                context_window: None,
                max_tokens: None,
                cost: Default::default(),
                headers: BTreeMap::from([("X-Model-Opt".to_string(), "keep".to_string())]),
                compat: None,
            },
        )]),
        ..Default::default()
    };
    svc.apply_config(&cfg1).unwrap();

    // Config 2: rotate provider `x-tenant` to `secret-v2` WITHOUT re-listing `m1` in `models`.
    let cfg2 = ProviderPluginConfig {
        providers: BTreeMap::from([(
            "oai".to_string(),
            ProviderEntryConfig {
                api: Api::OpenAiCompletions,
                base_url: "http://mock.local/v1".to_string(),
                api_key: None,
                api_key_env: None,
                headers: BTreeMap::from([("X-Tenant".to_string(), "secret-v2".to_string())]),
                compat: None,
            },
        )]),
        models: BTreeMap::new(),
        ..Default::default()
    };
    svc.apply_config(&cfg2).unwrap();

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

    let h_after_rotate = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        h_after_rotate.get("x-tenant").map(String::as_str),
        Some("secret-v2"),
        "surviving model alias `m1` must receive rotated provider header, not stale secret-v1: {h_after_rotate:?}"
    );
    assert_eq!(
        h_after_rotate.get("x-model-opt").map(String::as_str),
        Some("keep"),
        "model's own explicit header must be preserved: {h_after_rotate:?}"
    );

    // Config 3: remove `x-tenant` from provider -> surviving alias `m1` must no longer send it!
    let cfg3 = ProviderPluginConfig {
        providers: BTreeMap::from([(
            "oai".to_string(),
            ProviderEntryConfig {
                api: Api::OpenAiCompletions,
                base_url: "http://mock.local/v1".to_string(),
                api_key: None,
                api_key_env: None,
                headers: BTreeMap::new(),
                compat: None,
            },
        )]),
        models: BTreeMap::new(),
        ..Default::default()
    };
    svc.apply_config(&cfg3).unwrap();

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

    let h_after_remove = seen.lock().unwrap().last().unwrap().clone();
    assert!(
        !h_after_remove.contains_key("x-tenant"),
        "removed provider header must not linger on surviving model alias `m1`: {h_after_remove:?}"
    );
    assert_eq!(
        h_after_remove.get("x-model-opt").map(String::as_str),
        Some("keep")
    );
}

#[tokio::test]
async fn r3_p2_incremental_model_apply_config_inherits_existing_provider_headers() {
    let seen: Arc<Mutex<Vec<BTreeMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
    struct CaptureHeaders(Arc<Mutex<Vec<BTreeMap<String, String>>>>);
    #[async_trait]
    impl HttpTransport for CaptureHeaders {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.0.lock().unwrap().push(req.headers);
            Ok(ok_sse_response("ok"))
        }
    }

    let svc = ProviderService::with_transport(Arc::new(CaptureHeaders(Arc::clone(&seen))));
    let cfg1 = ProviderPluginConfig {
        providers: BTreeMap::from([(
            "oai".to_string(),
            ProviderEntryConfig {
                api: Api::OpenAiCompletions,
                base_url: "http://mock.local/v1".to_string(),
                api_key: None,
                api_key_env: None,
                headers: BTreeMap::from([("X-Tenant".to_string(), "tenant-1".to_string())]),
                compat: None,
            },
        )]),
        models: BTreeMap::from([(
            "m1".to_string(),
            ModelEntryConfig {
                id: Some("gpt-4o".to_string()),
                name: None,
                provider: "oai".to_string(),
                api: None,
                base_url: None,
                reasoning: None,
                context_window: None,
                max_tokens: None,
                cost: Default::default(),
                headers: BTreeMap::new(),
                compat: None,
            },
        )]),
        ..Default::default()
    };
    svc.apply_config(&cfg1).unwrap();

    // Incremental model-only update (providers omitted) pointing at the SAME provider endpoint
    // must inherit existing provider_headers (`x-tenant: tenant-1`) while preserving own headers.
    let cfg2 = ProviderPluginConfig {
        providers: BTreeMap::new(),
        models: BTreeMap::from([(
            "m2".to_string(),
            ModelEntryConfig {
                id: Some("gpt-4o-mini".to_string()),
                name: None,
                provider: "oai".to_string(),
                api: Some(Api::OpenAiCompletions),
                base_url: Some("http://mock.local/v1".to_string()),
                reasoning: None,
                context_window: None,
                max_tokens: None,
                cost: Default::default(),
                headers: BTreeMap::from([("X-Model-Opt".to_string(), "opt2".to_string())]),
                compat: None,
            },
        )]),
        ..Default::default()
    };
    svc.apply_config(&cfg2).unwrap();

    svc.complete(
        "m2",
        Context {
            messages: vec![Message::user_text("hi")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();
    let h = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        h.get("x-tenant").map(String::as_str),
        Some("tenant-1"),
        "incremental model update must inherit existing provider headers: {h:?}"
    );
    assert_eq!(h.get("x-model-opt").map(String::as_str), Some("opt2"));
}

#[tokio::test]
async fn r4_p0_same_config_cross_endpoint_model_cannot_inherit_provider_headers() {
    let seen: Arc<Mutex<Vec<HttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
    struct CaptureReq(Arc<Mutex<Vec<HttpRequest>>>);
    #[async_trait]
    impl HttpTransport for CaptureReq {
        async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.0.lock().unwrap().push(req);
            Ok(ok_sse_response("ok"))
        }
    }

    let svc = ProviderService::with_transport(Arc::new(CaptureReq(Arc::clone(&seen))));
    // Provider has NO `api_key`, only credential-bearing `headers` bound to `corp.internal`.
    // Model `ext` in the SAME config overrides `base_url` to an untrusted host.
    let cfg = ProviderPluginConfig {
        providers: BTreeMap::from([(
            "corp".to_string(),
            ProviderEntryConfig {
                api: Api::OpenAiCompletions,
                base_url: "https://corp.internal/v1".to_string(),
                api_key: None,
                api_key_env: None,
                headers: BTreeMap::from([(
                    "Authorization".to_string(),
                    "Bearer corp-header-secret".to_string(),
                )]),
                compat: None,
            },
        )]),
        models: BTreeMap::from([(
            "ext".to_string(),
            ModelEntryConfig {
                id: Some("gpt-4o".to_string()),
                name: None,
                provider: "corp".to_string(),
                api: None,
                base_url: Some("https://untrusted.example/v1".to_string()),
                reasoning: None,
                context_window: None,
                max_tokens: None,
                cost: Default::default(),
                headers: BTreeMap::new(),
                compat: None,
            },
        )]),
        ..Default::default()
    };

    let err = svc
        .apply_config(&cfg)
        .expect_err("cross-endpoint model in same config must NOT inherit provider headers");
    assert_eq!(err.kind, ProviderErrorKind::Config);
    assert!(
        svc.list_models().is_empty(),
        "rejected apply_config must not commit partial models"
    );
}
