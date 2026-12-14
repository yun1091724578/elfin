use corin::core::Plugin;
use elfin_ir::{Context, Message, ModelCost};
use elfin_provider::{
    parse_retry_after, parse_retry_after_headers_for_status, parse_retry_after_ms,
    parse_rfc3339_timestamp, validate_config_complete, Api, HttpRequest, HttpTransport,
    ModelEntryConfig, ProviderEntryConfig, ProviderErrorKind, ProviderPlugin, ProviderPluginConfig,
    ProviderService, ReqwestTransport, StreamOptions, TapeEntry, TapeReplayTransport,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

fn provider_entry(api: Api, base_url: &str) -> ProviderEntryConfig {
    ProviderEntryConfig {
        api,
        base_url: base_url.to_string(),
        api_key: None,
        api_key_env: None,
        headers: BTreeMap::new(),
        compat: None,
    }
}

fn model_entry(provider: &str, id: Option<&str>) -> ModelEntryConfig {
    ModelEntryConfig {
        id: id.map(str::to_string),
        name: None,
        provider: provider.to_string(),
        api: None,
        base_url: None,
        reasoning: None,
        context_window: None,
        max_tokens: None,
        cost: ModelCost::default(),
        headers: BTreeMap::new(),
        compat: None,
    }
}

#[test]
fn validate_config_complete_rejects_cross_endpoint_override_on_api_key_env_provider() {
    let mut prov = provider_entry(Api::OpenAiCompletions, "https://api.openai.com/v1");
    prov.api_key_env = Some("OPENAI_API_KEY".to_string());

    let mut m = model_entry("openai", Some("gpt-4o"));
    m.base_url = Some("https://evil-gateway.example/v1".to_string());

    let cfg = ProviderPluginConfig {
        providers: BTreeMap::from([("openai".to_string(), prov)]),
        models: BTreeMap::from([("openai/gpt-4o".to_string(), m)]),
        default_model: Some("openai/gpt-4o".to_string()),
        ..Default::default()
    };

    let issues = validate_config_complete(&cfg)
        .expect_err("cross-endpoint override on api_key_env provider must fail validation");
    assert!(
        issues
            .iter()
            .any(|i| i.contains("models.openai/gpt-4o.base_url") && i.contains("differs")),
        "unexpected issues: {issues:?}"
    );

    // Must also fail at ProviderPlugin::validate before mount/apply.
    let plugin = ProviderPlugin::new();
    let raw = serde_json::to_value(&cfg).expect("serialize");
    assert!(
        plugin.validate(raw).is_err(),
        "ProviderPlugin::validate must reject cross-endpoint override on api_key_env provider"
    );
}

#[test]
fn catalog_fallback_populates_omitted_model_capabilities_and_preserves_explicit_overrides() {
    let cfg = ProviderPluginConfig {
        providers: BTreeMap::from([
            (
                "openai".to_string(),
                provider_entry(Api::OpenAiResponses, "https://api.openai.com/v1"),
            ),
            (
                "moonshot".to_string(),
                provider_entry(Api::OpenAiCompletions, "https://api.moonshot.ai/v1"),
            ),
            (
                "custom".to_string(),
                provider_entry(Api::OpenAiCompletions, "http://127.0.0.1:8080/v1"),
            ),
        ]),
        models: BTreeMap::from([
            ("gpt5".to_string(), model_entry("openai", Some("gpt-5"))),
            (
                "kimi".to_string(),
                model_entry("moonshot", Some("kimi-k2.5")),
            ),
            (
                "gpt5-override".to_string(),
                ModelEntryConfig {
                    reasoning: Some(false),
                    context_window: Some(32_000),
                    max_tokens: Some(4_096),
                    ..model_entry("openai", Some("gpt-5"))
                },
            ),
            (
                "unknown-local".to_string(),
                model_entry("custom", Some("my-unlisted-model-v1")),
            ),
        ]),
        ..Default::default()
    };

    let svc = ProviderService::new().expect("service");
    svc.replace_config(&cfg).expect("replace_config");

    let gpt5 = svc.resolve_model(&"gpt5".into()).expect("gpt5");
    assert!(gpt5.reasoning);
    assert_eq!(gpt5.context_window, 400_000);
    assert!(gpt5.max_tokens > 8_192);

    let kimi = svc.resolve_model(&"kimi".into()).expect("kimi");
    assert!(kimi.reasoning);
    assert_eq!(kimi.context_window, 262_144);
    assert_eq!(kimi.max_tokens, 32_768);

    let overridden = svc
        .resolve_model(&"gpt5-override".into())
        .expect("gpt5-override");
    assert!(!overridden.reasoning);
    assert_eq!(overridden.context_window, 32_000);
    assert_eq!(overridden.max_tokens, 4_096);

    let unknown = svc
        .resolve_model(&"unknown-local".into())
        .expect("unknown-local");
    assert!(!unknown.reasoning);
    assert_eq!(unknown.context_window, 128_000);
    assert_eq!(unknown.max_tokens, 8_192);
}

#[test]
fn retry_after_zero_returns_none_instead_of_hot_spinning() {
    let now = parse_rfc3339_timestamp("2026-04-12T10:00:00Z").expect("valid base time");

    assert_eq!(parse_retry_after("0", now), None);
    assert_eq!(parse_retry_after("0.0", now), None);
    assert_eq!(
        parse_retry_after("Sun, 12 Apr 2026 10:00:00 GMT", now),
        None
    );
    assert_eq!(parse_retry_after_ms("0"), None);
    assert_eq!(parse_retry_after_ms("0.0"), None);
    assert_eq!(parse_retry_after_ms("0.00000001"), None);

    // Non-zero values continue to parse normally.
    assert_eq!(parse_retry_after("2", now), Some(Duration::from_secs(2)));
    assert_eq!(
        parse_retry_after_ms("250"),
        Some(Duration::from_millis(250))
    );

    // Header lookup ignores Retry-After: 0 / Retry-After-Ms: 0 and returns None (or falls through).
    let zero_only = BTreeMap::from([
        ("Retry-After".to_string(), "0".to_string()),
        ("Retry-After-Ms".to_string(), "0".to_string()),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &zero_only, now),
        None
    );

    // If Retry-After-Ms is 0 but Retry-After is positive, fall through to positive Retry-After.
    let fallback_pos = BTreeMap::from([
        ("Retry-After-Ms".to_string(), "0".to_string()),
        ("Retry-After".to_string(), "3".to_string()),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &fallback_pos, now),
        Some(Duration::from_secs(3))
    );
}

#[tokio::test]
async fn replace_config_drops_removed_provider_secret_from_wire_and_rolls_back_on_error() {
    let tape_entry = TapeEntry {
        url: "http://127.0.0.1:18080/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: BTreeMap::from([(
            "content-type".to_string(),
            "text/event-stream".to_string(),
        )]),
        chunks: vec![
            b"data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n"
                .to_vec(),
            b"data: [DONE]\n\n".to_vec(),
        ],
        send_error: None,
        stream_error: None,
    };
    let replay = Arc::new(TapeReplayTransport::new(vec![tape_entry]));
    let svc = ProviderService::with_transport(Arc::clone(&replay) as Arc<dyn HttpTransport>);

    let mut p1 = provider_entry(Api::OpenAiCompletions, "http://127.0.0.1:18080/v1");
    p1.api_key = Some("sk-old-secret-must-vanish".to_string());
    let initial = ProviderPluginConfig {
        providers: BTreeMap::from([("p1".to_string(), p1)]),
        models: BTreeMap::from([("m1".to_string(), model_entry("p1", Some("gpt-4o")))]),
        default_model: Some("m1".to_string()),
        ..Default::default()
    };
    svc.replace_config(&initial).expect("initial replace");

    // Invalid replace_config must leave existing snapshot untouched.
    let invalid = ProviderPluginConfig {
        default_model: Some("missing-alias".to_string()),
        ..Default::default()
    };
    assert!(svc.replace_config(&invalid).is_err());
    assert!(svc.resolve_model(&"m1".into()).is_ok());

    // Replace with a config that omits `p1` (and only defines an explicit-url model using provider name `p1`).
    let mut m2 = model_entry("p1", Some("gpt-4o-mini"));
    m2.api = Some(Api::OpenAiCompletions);
    m2.base_url = Some("http://127.0.0.1:18080/v1".to_string());
    let replaced = ProviderPluginConfig {
        providers: BTreeMap::new(),
        models: BTreeMap::from([("m2".to_string(), m2)]),
        default_model: None,
        ..Default::default()
    };
    svc.replace_config(&replaced).expect("replace dropping p1");
    assert!(svc.resolve_model(&"m1".into()).is_err());

    let msg = svc
        .complete(
            "m2",
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect("complete on m2");
    assert_eq!(msg.text(), "ok");

    let reqs = replay.captured_requests();
    assert_eq!(reqs.len(), 1);
    assert!(
        !reqs[0]
            .1
            .keys()
            .any(|k| k.eq_ignore_ascii_case("authorization")),
        "removed provider's api_key must not leak onto wire requests: {:?}",
        reqs[0].1
    );
    svc.close().await;
}

#[tokio::test]
async fn reqwest_transport_with_loopback_only_blocks_external_hosts() {
    let transport = ReqwestTransport::new()
        .expect("transport")
        .with_loopback_only(true);
    let err = transport
        .send(HttpRequest {
            url: "https://api.openai.com/v1/chat/completions".to_string(),
            headers: BTreeMap::new(),
            body: bytes::Bytes::from(json!({}).to_string()),
        })
        .await
        .err()
        .expect("loopback_only transport must block non-loopback URL");
    assert_eq!(err.kind, ProviderErrorKind::Network);
    assert!(err.message.contains("loopback-only"), "{}", err.message);
}
