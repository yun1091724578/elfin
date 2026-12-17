use async_trait::async_trait;
use bytes::Bytes;
use corin::core::App;
use elfin_provider::sse::SseEvent;
use elfin_provider::{
    parse_pem_certificates, parse_retry_after_headers, parse_retry_after_headers_for_status,
    parse_retry_after_ms, parse_rfc3339_timestamp, parse_vendor_duration, transform_messages,
    validate_config_complete, validate_config_static, AnthropicAdapter, Api, ApiAdapter,
    AssistantMessage, AssistantMessageEvent, ContentBlock, Context, DecoderSink, HttpRequest,
    HttpResponse, HttpTransport, ImageContent, MaxTokensField, Message, Model, OpenAiCompat,
    OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ProviderErrorKind, ProviderPlugin,
    ProviderPluginConfig, ProviderService, ReasoningEffort, ReqwestTransport, RetryConfig,
    SecretString, StopReason, StreamOptions, ThinkingFormat, TimeoutConfig, ToolChoice,
    ToolDefinition, ToolResultMessage, Usage, UserContent, WireStreamOptions, MAX_CA_CERT_BYTES,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIICsDCCAZigAwIBAgIIIlHaXeLycyQwDQYJKoZIhvcNAQELBQAwGDEWMBQGA1UEAxMNZWxmaW4t
dGVzdC1jYTAeFw0yNjEyMTMwMjU1MDhaFw00NjEyMTQwMjU1MDhaMBgxFjAUBgNVBAMTDWVsZmlu
LXRlc3QtY2EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC2PGvZpyvM1Y/Q8aXvybWh
aAClnZSaxDwzc/rd83xDIVacyXp9c+P3wTXdwKOQacatxOLQWjz11zJHuPbc2Racc+ezO36quQXc
+WRwk/dxEljVVo3mtUd2lYzcz5obk2KuHumxmpDhyHwwczlP4YrTVbnnSRYnscXYpPuudahQXYyg
O4Ku5Jp3QU/4D1YXDmpVC9w0cxFYRuH760++Lyr9fwos4Vsef5+HyvVpNQqV5j0jaJaYsa4cVU/u
UDqvHunxxfEaNiKbonCshIeD0mM7xLG4uX6O+kd9pesWu0cmZD87eyaNbwilW0mjRe1+NSAWLASu
x3EcTDvB1u8MbiF1AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAIKE3rr4H7G0pmje5WXSaWuUH66b
9i02Cl2M33HcuFZpieuFJFyuP4kwn9wxJouUoS1Y4XKBvFeFwGiAINx269g5P8pxD77nOFuMs6JG
4bMw6nZ4fj5DhYtVaMp+9tStVlBjTbjZOBAHuNQbNf3M8hnu1dU4wwMOmURtCyCCsiDmpDupg4F3
IvKRmuZOZAW/mUYJQS/B1JIcpmJtlkZXup8bvhgmTgF/jEBP2mbYEsLHR8lndkbz1L6lwuovBzNn
PLXUHct+cqJdpj1H6bg+V2yuhXWjtTfz2oztuAEDrRFnWLUUZbFa1qQZGKz/RRekkipTfVz8cNFX
SVrpo2mkmo8=
-----END CERTIFICATE-----
";

struct CaptureTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

#[async_trait]
impl HttpTransport for CaptureTransport {
    async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        self.requests.lock().unwrap().push(req);
        let mut h = BTreeMap::new();
        h.insert("content-type".to_string(), "text/event-stream".to_string());
        let body = vec![
            Ok(Bytes::from_static(
                b"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
            )),
            Ok(Bytes::from_static(b"data: [DONE]\n\n")),
        ];
        Ok(HttpResponse {
            status: 200,
            headers: h,
            body: Box::pin(futures_util::stream::iter(body)),
        })
    }
}

// ============================================================================
// TOP-14: Vendor Rate-Limit Headers, PEM CA Bundles & Extra Headers
// ============================================================================

#[test]
fn top14_vendor_rate_limit_headers_parse_ms_openai_durations_and_anthropic_rfc3339() {
    let now = parse_rfc3339_timestamp("2026-04-12T10:00:00Z").expect("valid base time");

    // 1. retry-after-ms takes precedence over coarse retry-after.
    let mut h = BTreeMap::new();
    h.insert("Retry-After".to_string(), "2".to_string());
    h.insert("Retry-After-Ms".to_string(), "425".to_string());
    assert_eq!(
        parse_retry_after_headers(&h, now),
        Some(Duration::from_millis(425))
    );
    assert_eq!(
        parse_retry_after_ms("1250.5"),
        Some(Duration::from_micros(1_250_500))
    );
    assert_eq!(parse_retry_after_ms("-5"), None);
    assert_eq!(parse_retry_after_ms("NaN"), None);

    // 2. OpenAI compound durations: 500ms, 1.5s, 2m3s, 1h2m3s, microsecond units.
    assert_eq!(
        parse_vendor_duration("500ms"),
        Some(Duration::from_millis(500))
    );
    assert_eq!(
        parse_vendor_duration("1.5s"),
        Some(Duration::from_millis(1_500))
    );
    assert_eq!(
        parse_vendor_duration("2m3s"),
        Some(Duration::from_secs(123))
    );
    assert_eq!(
        parse_vendor_duration("1h2m3s"),
        Some(Duration::from_secs(3_723))
    );
    assert_eq!(
        parse_vendor_duration("250µs"),
        Some(Duration::from_micros(250))
    );
    assert_eq!(parse_vendor_duration("invalid"), None);
    assert_eq!(parse_vendor_duration("12"), None);

    // Without `*-remaining` headers, vendor reset headers take `.min()` among strictly positive
    // durations (never blindly `.max()` across healthy + exhausted buckets).
    let mut openai_h = BTreeMap::new();
    openai_h.insert(
        "x-ratelimit-reset-requests".to_string(),
        "500ms".to_string(),
    );
    openai_h.insert("x-ratelimit-reset-tokens".to_string(), "2m3s".to_string());
    assert_eq!(
        parse_retry_after_headers(&openai_h, now),
        Some(Duration::from_millis(500))
    );

    // 3. Anthropic RFC 3339 timestamps (UTC Z, fractional seconds, timezone offset, min without remaining).
    let mut anth_h = BTreeMap::new();
    anth_h.insert(
        "anthropic-ratelimit-requests-reset".to_string(),
        "2026-04-12T10:00:05.250Z".to_string(),
    );
    anth_h.insert(
        "anthropic-ratelimit-tokens-reset".to_string(),
        "2026-04-12T12:00:12+02:00".to_string(),
    );
    assert_eq!(
        parse_retry_after_headers(&anth_h, now),
        Some(Duration::from_millis(5_250))
    );

    // Past RFC 3339 timestamp yields None.
    let mut past_h = BTreeMap::new();
    past_h.insert(
        "anthropic-ratelimit-requests-reset".to_string(),
        "2026-04-12T09:59:50Z".to_string(),
    );
    assert_eq!(parse_retry_after_headers(&past_h, now), None);

    // Malformed RFC 3339 rejected cleanly.
    assert_eq!(parse_rfc3339_timestamp("2026-02-30T10:00:00Z"), None);
    assert_eq!(parse_rfc3339_timestamp("2026-04-12T10:00:00"), None);

    // 4. HttpResponse::retry_after wires through parse_retry_after_headers.
    let resp = HttpResponse {
        status: 429,
        headers: BTreeMap::from([("x-ratelimit-reset-requests".to_string(), "1.5s".to_string())]),
        body: Box::pin(futures_util::stream::empty()),
    };
    assert_eq!(resp.retry_after(), Some(Duration::from_millis(1_500)));

    // Sanity check UNIX_EPOCH baseline arithmetic on RFC 3339.
    assert_eq!(
        parse_rfc3339_timestamp("1970-01-01T00:00:00Z"),
        Some(UNIX_EPOCH)
    );
    assert_eq!(
        parse_rfc3339_timestamp("2026-04-12T10:00:05.250Z")
            .unwrap()
            .duration_since(now)
            .unwrap(),
        Duration::from_millis(5_250)
    );
    let _ = SystemTime::now();
}

#[tokio::test]
async fn top14_pem_ca_bundle_loading_and_plugin_wiring() {
    // Single cert & multi-cert PEM bundle (with comments/whitespace between certs).
    let single = parse_pem_certificates(TEST_CA_PEM.as_bytes()).expect("single PEM cert");
    assert_eq!(single.len(), 1);

    let bundle = format!("# Corporate Root CA\n{TEST_CA_PEM}\n# Intermediate CA\n{TEST_CA_PEM}");
    let multi = parse_pem_certificates(bundle.as_bytes()).expect("multi-cert PEM bundle");
    assert_eq!(multi.len(), 2);

    // Fail closed on empty, unterminated, or corrupt PEM.
    assert_eq!(
        parse_pem_certificates(b"no certs here").unwrap_err().kind,
        ProviderErrorKind::Config
    );
    assert_eq!(
        parse_pem_certificates(b"-----BEGIN CERTIFICATE-----\nAAAA")
            .unwrap_err()
            .kind,
        ProviderErrorKind::Config
    );
    assert_eq!(
        parse_pem_certificates(
            b"-----BEGIN CERTIFICATE-----\nnot-valid-der\n-----END CERTIFICATE-----"
        )
        .unwrap_err()
        .kind,
        ProviderErrorKind::Config
    );

    // Sync in-memory PEM construction and async offloaded file-path loading.
    let _in_mem = ReqwestTransport::with_ca_pem(bundle.as_bytes()).expect("with_ca_pem");

    let tmp_dir =
        std::env::temp_dir().join(format!("elfin-provider-ca-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let pem_path = tmp_dir.join("corp-bundle.pem");
    std::fs::write(&pem_path, &bundle).unwrap();

    let loaded = ReqwestTransport::from_ca_cert_path(pem_path.to_string_lossy().to_string())
        .await
        .expect("async from_ca_cert_path");
    assert!(format!("{loaded:?}").contains("has_custom_ca: true"));

    // Missing CA path fails closed with Config error.
    let missing = ReqwestTransport::from_ca_cert_path(
        tmp_dir.join("missing-ca.pem").to_string_lossy().to_string(),
    )
    .await
    .unwrap_err();
    assert_eq!(missing.kind, ProviderErrorKind::Config);

    // ProviderPlugin mounts cleanly with top-level `ca_cert_path`.
    let app = App::new();
    let cfg = json!({
        "ca_cert_path": pem_path.to_string_lossy().to_string(),
        "providers": {
            "openai": {
                "api": "openai-completions",
                "base_url": "https://api.openai.com/v1"
            }
        },
        "models": {
            "gpt-4o": { "provider": "openai", "id": "gpt-4o" }
        },
        "default_model": "gpt-4o"
    });
    app.plugin(Arc::new(ProviderPlugin::new()), cfg)
        .await
        .expect("ProviderPlugin with ca_cert_path must mount");
    app.close().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn top14_extra_headers_applied_redacted_and_hot_reloaded() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(CaptureTransport {
        requests: Arc::clone(&captured),
    });

    // Redaction check on ProviderPluginConfig & ReqwestTransport Debug output.
    let cfg_struct = ProviderPluginConfig {
        extra_headers: BTreeMap::from([
            ("X-Tenant".to_string(), "acme-corp".to_string()),
            (
                "Authorization".to_string(),
                "Bearer super-secret-hdr".to_string(),
            ),
        ]),
        ..ProviderPluginConfig::default()
    };
    let dbg_cfg = format!("{cfg_struct:?}");
    assert!(dbg_cfg.contains("acme-corp"));
    assert!(!dbg_cfg.contains("super-secret-hdr"));

    let reqwest_tx = ReqwestTransport::new()
        .unwrap()
        .with_extra_headers(BTreeMap::from([
            ("X-Gateway-Token".to_string(), "secret-gw-token".to_string()),
            ("X-Tenant".to_string(), "acme".to_string()),
        ]))
        .unwrap();
    let dbg_tx = format!("{reqwest_tx:?}");
    assert!(!dbg_tx.contains("secret-gw-token"));
    assert!(dbg_tx.contains("acme"));

    // Reserved transport headers are rejected fail-closed.
    assert_eq!(
        ReqwestTransport::new()
            .unwrap()
            .with_extra_headers(BTreeMap::from([(
                "Host".to_string(),
                "evil.com".to_string()
            )]))
            .unwrap_err()
            .kind,
        ProviderErrorKind::Config
    );

    // End-to-end ProviderPlugin with global extra_headers + provider override + volatile reload.
    let app = App::new();
    let initial = json!({
        "extra_headers": {
            "X-Global-Trace": "trace-v1",
            "X-Shared": "from-global"
        },
        "providers": {
            "oai": {
                "api": "openai-completions",
                "base_url": "http://mock.local/v1",
                "headers": { "X-Shared": "from-provider" }
            }
        },
        "models": {
            "m": { "id": "gpt-4o", "provider": "oai" }
        },
        "default_model": "m"
    });
    let plugin = Arc::new(ProviderPlugin::with_transport(transport));
    let fiber = app
        .plugin(Arc::clone(&plugin) as Arc<dyn corin::core::Plugin>, initial)
        .await
        .expect("mount");

    let svc = plugin.service().expect("mounted service");
    svc.complete(
        "m",
        Context {
            messages: vec![Message::user_text("hi")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();

    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].headers.get("x-global-trace").map(String::as_str),
            Some("trace-v1")
        );
        // Provider header overrides global extra_headers.
        assert_eq!(
            reqs[0].headers.get("x-shared").map(String::as_str),
            Some("from-provider")
        );
    }

    // Volatile hot reload of extra_headers updates surviving models in place.
    let updated = json!({
        "extra_headers": {
            "X-Global-Trace": "trace-v2"
        },
        "providers": {
            "oai": {
                "api": "openai-completions",
                "base_url": "http://mock.local/v1",
                "headers": { "X-Shared": "from-provider" }
            }
        },
        "models": {
            "m": { "id": "gpt-4o", "provider": "oai" }
        },
        "default_model": "m"
    });
    fiber
        .update(updated)
        .await
        .expect("volatile extra_headers update");
    svc.complete(
        "m",
        Context {
            messages: vec![Message::user_text("hi again")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            reqs[1].headers.get("x-global-trace").map(String::as_str),
            Some("trace-v2")
        );
    }
    app.close().await;
}

// ============================================================================
// TOP-06: Reasoning Wire Parity, Wire Boundary Alignment & Cross-Model Wrapping
// ============================================================================

#[test]
fn top06_disable_reasoning_on_openai_responses_and_anthropic() {
    // --- OpenAI Responses ---
    let mut oai_model = Model::openai_responses("o3", "https://api.openai.com/v1");
    oai_model.reasoning = true;
    let oai_ctx = Context {
        system_prompt: Some("sys".to_string()),
        messages: vec![
            Message::user_text("hi"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "plan".to_string(),
                        signature: Some("enc_blob_1".to_string()),
                        item_id: Some("rs_1".to_string()),
                        is_summary: false,
                    },
                    ContentBlock::Text {
                        text: "hello".to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    },
                ],
                api: Api::OpenAiResponses,
                provider: "openai".to_string(),
                model: "o3".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::user_text("next"),
        ],
        tools: Vec::new(),
        tool_choice: None,
    };

    let enabled = OpenAiResponsesAdapter
        .build_request(
            &oai_model,
            &oai_ctx,
            &StreamOptions {
                reasoning_effort: Some(ReasoningEffort::High),
                temperature: Some(0.2),
                ..StreamOptions::default()
            },
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert!(enabled.payload.get("reasoning").is_some());
    assert!(enabled.payload.get("include").is_some());
    assert!(enabled.payload.get("temperature").is_none());
    assert!(enabled.payload["input"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["type"] == "reasoning"));

    // WireStreamOptions -> StreamOptions threads disable_reasoning cleanly.
    let wire_disabled = WireStreamOptions {
        reasoning_effort: Some(ReasoningEffort::High),
        disable_reasoning: true,
        temperature: Some(0.2),
        ..WireStreamOptions::default()
    };
    let disabled_opts: StreamOptions = wire_disabled.into();
    assert!(disabled_opts.disable_reasoning);

    let disabled = OpenAiResponsesAdapter
        .build_request(
            &oai_model,
            &oai_ctx,
            &disabled_opts,
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    // P1-6: On OpenAI reasoning models (`o3`/`gpt-5`), `disable_reasoning: true` emits minimal
    // `"low"` effort (omitting `"summary"` and `"include"`) instead of omitting `"reasoning"`
    // (which would default upstream to `"medium"`), and never re-enables `temperature`.
    assert_eq!(disabled.payload["reasoning"], json!({ "effort": "low" }));
    assert!(disabled.payload["reasoning"].get("summary").is_none());
    assert!(disabled.payload.get("include").is_none());
    assert!(disabled.payload.get("temperature").is_none());
    assert!(
        !disabled.payload["input"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["type"] == "reasoning"),
        "disable_reasoning must strip replayed reasoning items"
    );

    // --- Anthropic ---
    let anth_model =
        Model::anthropic_messages("claude-sonnet-4-20250514", "https://api.anthropic.com");
    let anth_ctx = Context {
        system_prompt: Some("sys".to_string()),
        messages: vec![
            Message::user_text("first"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "secret thought".to_string(),
                        signature: Some("sig_1".to_string()),
                        item_id: None,
                        is_summary: false,
                    },
                    ContentBlock::RedactedThinking {
                        data: "opaque".to_string(),
                    },
                    ContentBlock::Text {
                        text: "answer".to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    },
                ],
                api: Api::AnthropicMessages,
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4-20250514".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::user_text("second"),
        ],
        tools: vec![ToolDefinition {
            name: "read".to_string(),
            description: "read".to_string(),
            parameters: json!({"type": "object"}),
            strict: None,
        }],
        tool_choice: Some(ToolChoice::Required),
    };

    let anth_disabled = AnthropicAdapter
        .build_request(
            &anth_model,
            &anth_ctx,
            &StreamOptions {
                reasoning_effort: Some(ReasoningEffort::High),
                disable_reasoning: true,
                temperature: Some(0.3),
                ..StreamOptions::default()
            },
            Some(&SecretString::new("sk-ant")),
        )
        .expect("disable_reasoning must allow forced tool_choice and temperature");
    assert!(anth_disabled.payload.get("thinking").is_none());
    assert!(anth_disabled.payload.get("output_config").is_none());
    assert!(anth_disabled.payload.get("temperature").is_some());
    assert_eq!(anth_disabled.payload["tool_choice"]["type"], "any");
    let asst_blocks = anth_disabled.payload["messages"][1]["content"]
        .as_array()
        .unwrap();
    assert_eq!(asst_blocks.len(), 1);
    assert_eq!(asst_blocks[0]["type"], "text");
    assert_eq!(asst_blocks[0]["text"], "answer");
}

#[tokio::test]
async fn top06_openai_completions_flush_pending_tool_images_boundary_and_thinking_enable_param() {
    // 1. deepseek-v4.1-flash boundary alignment with flush_pending_tool_images.
    let mut ds = Model::openai_completions("deepseek-v4.1-flash", "https://api.deepseek.com/v1");
    ds.provider = "deepseek".to_string();
    ds.reasoning = true;
    ds.compat = Some(OpenAiCompat {
        supports_store: false,
        supports_developer_role: false,
        supports_reasoning_effort: false,
        supports_usage_in_streaming: true,
        max_tokens_field: MaxTokensField::MaxTokens,
        thinking_format: ThinkingFormat::ReasoningContent,
        supports_strict_tools: false,
        supports_image_input: true,
        ..OpenAiCompat::default()
    });

    let make_asst = |thought: &str, call_id: &str| {
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: thought.to_string(),
                    signature: None,
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::ToolCall {
                    id: call_id.to_string(),
                    name: "inspect".to_string(),
                    arguments: json!({}),
                    raw_arguments: "{}".to_string(),
                    parse_error: None,
                    incomplete: false,
                },
            ],
            api: Api::OpenAiCompletions,
            provider: "deepseek".to_string(),
            model: "deepseek-v4.1-flash".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    };

    let ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("inspect screenshot"),
            make_asst("thought before image", "c1"),
            Message::ToolResult(ToolResultMessage::new(
                "c1",
                "inspect",
                vec![
                    UserContent::text("captured screenshot"),
                    UserContent::Image(ImageContent {
                        data: "aGVsbG8=".to_string(),
                        mime_type: "image/png".to_string(),
                        is_url: false,
                    }),
                ],
                false,
                2,
            )),
            make_asst("thought after image", "c2"),
            Message::tool_result_text("c2", "inspect", "done", false),
        ],
        tools: vec![ToolDefinition {
            name: "inspect".to_string(),
            description: "inspect".to_string(),
            parameters: json!({"type": "object"}),
            strict: None,
        }],
        tool_choice: None,
    };

    let built = OpenAiCompletionsAdapter
        .build_request(
            &ds,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-ds")),
        )
        .unwrap();
    let msgs = built.payload["messages"].as_array().unwrap();
    // Wire layout: [0]=user, [1]=asst1, [2]=tool(c1), [3]=user(flushed image), [4]=asst2, [5]=tool(c2)
    assert_eq!(msgs.len(), 6);
    assert_eq!(msgs[3]["role"], "user");
    assert!(
        msgs[1].get("reasoning_content").is_none(),
        "assistant BEFORE flushed tool-image wire user message must drop reasoning_content: {:?}",
        msgs[1]
    );
    assert_eq!(
        msgs[4]["reasoning_content"], "thought after image",
        "assistant AFTER flushed tool-image wire user message must keep reasoning_content"
    );

    // When a trailing tool result also attaches an image (flushed at end of wire_messages),
    // the flushed user message is the final wire user boundary, so asst2 also drops reasoning_content.
    let mut trailing_ctx = ctx.clone();
    trailing_ctx.messages[4] = Message::ToolResult(ToolResultMessage::new(
        "c2",
        "inspect",
        vec![
            UserContent::text("second screenshot"),
            UserContent::Image(ImageContent {
                data: "d29ybGQ=".to_string(),
                mime_type: "image/png".to_string(),
                is_url: false,
            }),
        ],
        false,
        3,
    ));
    let built_trailing = OpenAiCompletionsAdapter
        .build_request(
            &ds,
            &trailing_ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-ds")),
        )
        .unwrap();
    let trailing_msgs = built_trailing.payload["messages"].as_array().unwrap();
    assert_eq!(trailing_msgs.len(), 7);
    assert_eq!(trailing_msgs[6]["role"], "user");
    assert!(trailing_msgs[1].get("reasoning_content").is_none());
    assert!(trailing_msgs[4].get("reasoning_content").is_none());

    // 2. thinking_enable_param configured via OpenAiCompatOverride in ProviderService + disable_reasoning.
    let captured = Arc::new(Mutex::new(Vec::new()));
    let svc = ProviderService::with_transport(Arc::new(CaptureTransport {
        requests: Arc::clone(&captured),
    }));
    let cfg: ProviderPluginConfig = serde_json::from_value(json!({
        "providers": {
            "qwen": {
                "api": "openai-completions",
                "base_url": "http://mock.local/v1"
            }
        },
        "models": {
            "qwen-reason": {
                "provider": "qwen",
                "id": "qwen3-235b",
                "reasoning": true,
                "compat": {
                    "thinking_enable_param": "enable_thinking",
                    "thinking_format": "reasoning_content"
                }
            }
        }
    }))
    .unwrap();
    svc.apply_config(&cfg).unwrap();

    svc.complete(
        "qwen-reason",
        Context {
            messages: vec![Message::user_text("solve")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();
    svc.complete(
        "qwen-reason",
        Context {
            messages: vec![Message::user_text("summarize")],
            ..Default::default()
        },
        StreamOptions {
            disable_reasoning: true,
            reasoning_effort: Some(ReasoningEffort::High),
            temperature: Some(0.1),
            ..StreamOptions::default()
        },
    )
    .await
    .unwrap();

    {
        let reqs = captured.lock().unwrap();
        let body_on: Value = serde_json::from_slice(&reqs[0].body).unwrap();
        let body_off: Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(body_on["enable_thinking"], json!(true));
        assert_eq!(body_off["enable_thinking"], json!(false));
        assert!(body_off.get("reasoning_effort").is_none());
        assert!(body_off.get("temperature").is_some());
    }
    svc.close().await;
}

#[test]
fn top06_transform_messages_wraps_cross_model_thinking_and_drops_whitespace() {
    let source = Model::anthropic_messages("claude-sonnet-4-5", "https://api.anthropic.com");
    let target = Model::openai_completions("gpt-4o", "https://api.openai.com/v1");

    let history = vec![
        Message::user_text("question"),
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "   \n\t  ".to_string(),
                    signature: Some("sig_empty".to_string()),
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::Thinking {
                    thinking: "  step 1\nstep 2  ".to_string(),
                    signature: Some("sig_real".to_string()),
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::Text {
                    text: "final answer".to_string(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                },
            ],
            api: source.api.clone(),
            provider: source.provider.clone(),
            model: source.id.clone(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
    ];

    let transformed = transform_messages(&history, &target);
    let Message::Assistant(asst) = &transformed[1] else {
        panic!("expected assistant message");
    };
    assert_eq!(
        asst.content.len(),
        2,
        "whitespace-only thinking must be dropped"
    );
    assert!(matches!(
        &asst.content[0],
        ContentBlock::Text { text, .. }
            if text == "<previous_reasoning>\nstep 1\nstep 2\n</previous_reasoning>"
    ));
    assert!(matches!(
        &asst.content[1],
        ContentBlock::Text { text, .. } if text == "final answer"
    ));
}

// ============================================================================
// TOP-22: OpenAI Responses `reasoning_text.{delta,done}` Decoding
// ============================================================================

#[test]
fn top22_openai_responses_decodes_reasoning_text_delta_done_and_mixed_parts() {
    let model = Model::openai_responses("gpt-5", "https://api.openai.com/v1");

    // Case 1: streamed reasoning_text.delta chunks + deduplicated reasoning_text.done
    // plus a second content_index part separated by \n\n.
    let mut decoder = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = DecoderSink::default();
    let events = [
        r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"reasoning","id":"rs_raw_1"}}"#,
        r#"{"type":"response.reasoning_text.delta","output_index":0,"content_index":0,"delta":"raw "}"#,
        r#"{"type":"response.reasoning_text.delta","output_index":0,"content_index":0,"delta":"chain"}"#,
        r#"{"type":"response.reasoning_text.done","output_index":0,"content_index":0,"text":"raw chain"}"#,
        r#"{"type":"response.reasoning_text.delta","output_index":0,"content_index":1,"delta":"part two"}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","id":"rs_raw_1","encrypted_content":"enc_raw"}}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ];
    for raw in events {
        decoder
            .on_event(
                &SseEvent {
                    event: None,
                    data: raw.to_string(),
                    id: None,
                },
                &mut sink,
            )
            .unwrap();
    }
    let (msg, done) = decoder.finish();
    assert!(done);
    assert_eq!(msg.content.len(), 1);
    assert!(matches!(
        &msg.content[0],
        ContentBlock::Thinking { thinking, signature: Some(sig), item_id: Some(id), .. }
            if thinking == "raw chain\n\npart two" && sig == "enc_raw" && id == "rs_raw_1"
    ));
    let deltas: Vec<&str> = sink
        .events
        .iter()
        .filter_map(|e| match e {
            AssistantMessageEvent::ThinkingDelta { delta, .. } => Some(delta.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(deltas, vec!["raw ", "chain", "\n\npart two"]);

    // Case 2: reasoning_text.done WITHOUT prior deltas still emits ThinkingStart + ThinkingDelta.
    let mut dec2 = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink2 = DecoderSink::default();
    for raw in [
        r#"{"type":"response.reasoning_text.done","output_index":0,"content_index":0,"text":"done-only thought"}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ] {
        dec2.on_event(
            &SseEvent {
                event: None,
                data: raw.to_string(),
                id: None,
            },
            &mut sink2,
        )
        .unwrap();
    }
    let (msg2, _) = dec2.finish();
    assert!(matches!(
        &msg2.content[0],
        ContentBlock::Thinking { thinking, .. } if thinking == "done-only thought"
    ));
    assert!(sink2
        .events
        .iter()
        .any(|e| matches!(e, AssistantMessageEvent::ThinkingDelta { delta, .. } if delta == "done-only thought")));

    // Case 3: Dual reasoning streams (`reasoning_summary_text` + `reasoning_text`) for the same
    // `output_index` lock to the first active stream and NEVER concatenate/duplicate both.
    let mut dec3 = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink3 = DecoderSink::default();
    for raw in [
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":"summary bit"}"#,
        r#"{"type":"response.reasoning_text.delta","output_index":0,"content_index":0,"delta":"raw bit"}"#,
        r#"{"type":"response.reasoning_text.done","output_index":0,"content_index":0,"text":"raw bit"}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ] {
        dec3.on_event(
            &SseEvent {
                event: None,
                data: raw.to_string(),
                id: None,
            },
            &mut sink3,
        )
        .unwrap();
    }
    let (msg3, _) = dec3.finish();
    assert!(matches!(
        &msg3.content[0],
        ContentBlock::Thinking { thinking, .. } if thinking == "summary bit"
    ));

    // And when `reasoning_text` arrives first, subsequent `reasoning_summary_text` is ignored.
    let mut dec4 = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink4 = DecoderSink::default();
    for raw in [
        r#"{"type":"response.reasoning_text.delta","output_index":0,"content_index":0,"delta":"raw first"}"#,
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":"summary echo"}"#,
        r#"{"type":"response.reasoning_summary_text.done","output_index":0,"summary_index":0,"text":"summary echo"}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ] {
        dec4.on_event(
            &SseEvent {
                event: None,
                data: raw.to_string(),
                id: None,
            },
            &mut sink4,
        )
        .unwrap();
    }
    let (msg4, _) = dec4.finish();
    assert!(matches!(
        &msg4.content[0],
        ContentBlock::Thinking { thinking, .. } if thinking == "raw first"
    ));
}

#[tokio::test]
async fn reqwest_transport_loopback_guard_rejects_external_host_without_io() {
    let transport = ReqwestTransport::new().unwrap().with_loopback_only(true);
    let err = transport
        .send(HttpRequest {
            url: "https://user:secret@203.0.113.1/v1?api_key=sk-123".to_string(),
            headers: BTreeMap::new(),
            body: Bytes::new(),
        })
        .await
        .err()
        .expect("external egress must be rejected");
    assert_eq!(err.kind, ProviderErrorKind::Network);
    assert!(err.message.contains("network egress blocked"));
    assert!(!err.message.contains("secret"));
    assert!(!err.message.contains("sk-123"));
}

// ============================================================================
// Phase 1.5 Regressions: P0-3, P0-5, P1-1, P1-2, P1-6, P1-7, P1-9
// ============================================================================

#[tokio::test]
async fn p0_3_and_p1_1_rate_limit_status_buckets_zero_and_utf8_safety() {
    let now = parse_rfc3339_timestamp("2026-04-12T10:00:00Z").expect("valid base time");

    // P1-1: Multibyte UTF-8 characters inside RFC 3339 timestamps must return None, never panic.
    assert_eq!(parse_rfc3339_timestamp("2026-04-12T10:15:3éZ"), None);
    assert_eq!(parse_rfc3339_timestamp("2026-04-12T10:1é:30Z"), None);
    assert_eq!(parse_rfc3339_timestamp("2026-04-12T10:15:30Ｚ"), None);

    // P0-3.1: Vendor rate-limit reset headers are honored ONLY on HTTP 429; ignored on 500/502/503/529.
    let vendor_only = BTreeMap::from([
        (
            "x-ratelimit-remaining-requests".to_string(),
            "0".to_string(),
        ),
        ("x-ratelimit-reset-requests".to_string(), "45s".to_string()),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &vendor_only, now),
        Some(Duration::from_secs(45))
    );
    for status in [200, 500, 502, 503, 529] {
        assert_eq!(
            parse_retry_after_headers_for_status(status, &vendor_only, now),
            None,
            "vendor reset headers must be ignored on HTTP {status}"
        );
        let resp = HttpResponse {
            status,
            headers: vendor_only.clone(),
            body: Box::pin(futures_util::stream::empty()),
        };
        assert_eq!(
            resp.retry_after(),
            None,
            "HttpResponse::retry_after must ignore vendor headers on HTTP {status}"
        );
    }

    // Standard RFC `Retry-After` & `Retry-After-Ms` remain honored on BOTH 429 and 503.
    let std_503 = BTreeMap::from([
        ("Retry-After".to_string(), "3".to_string()),
        ("x-ratelimit-reset-requests".to_string(), "90s".to_string()),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(503, &std_503, now),
        Some(Duration::from_secs(3))
    );
    assert_eq!(
        parse_retry_after_headers_for_status(429, &std_503, now),
        Some(Duration::from_secs(3))
    );
    let std_ms_503 = BTreeMap::from([("Retry-After-Ms".to_string(), "350".to_string())]);
    assert_eq!(
        parse_retry_after_headers_for_status(503, &std_ms_503, now),
        Some(Duration::from_millis(350))
    );

    // P0-3.2: Pick ONLY exhausted buckets (`remaining == 0`), never healthy buckets (`remaining > 0`).
    let exhausted_req_healthy_tok = BTreeMap::from([
        (
            "x-ratelimit-remaining-requests".to_string(),
            "0".to_string(),
        ),
        (
            "x-ratelimit-reset-requests".to_string(),
            "750ms".to_string(),
        ),
        (
            "x-ratelimit-remaining-tokens".to_string(),
            "99000".to_string(),
        ),
        ("x-ratelimit-reset-tokens".to_string(), "5m".to_string()),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &exhausted_req_healthy_tok, now),
        Some(Duration::from_millis(750))
    );

    // All buckets healthy (`remaining > 0`) -> None (fall back to exponential backoff).
    let all_healthy = BTreeMap::from([
        (
            "x-ratelimit-remaining-requests".to_string(),
            "50".to_string(),
        ),
        ("x-ratelimit-reset-requests".to_string(), "1m".to_string()),
        (
            "x-ratelimit-remaining-tokens".to_string(),
            "50000".to_string(),
        ),
        ("x-ratelimit-reset-tokens".to_string(), "2m".to_string()),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &all_healthy, now),
        None
    );

    // P0-3.3: `Duration::ZERO` from vendor reset headers (`"0s"`) yields `None` so executor falls
    // back to normal exponential backoff instead of 0ms hot-spinning.
    let zero_vendor = BTreeMap::from([
        (
            "x-ratelimit-remaining-requests".to_string(),
            "0".to_string(),
        ),
        ("x-ratelimit-reset-requests".to_string(), "0s".to_string()),
        (
            "x-ratelimit-remaining-tokens".to_string(),
            "1000".to_string(),
        ),
        ("x-ratelimit-reset-tokens".to_string(), "3m".to_string()),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &zero_vendor, now),
        None
    );
    let zero_unknown =
        BTreeMap::from([("x-ratelimit-reset-requests".to_string(), "0s".to_string())]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &zero_unknown, now),
        None
    );

    // P0-3.4: Anthropic `input-tokens` and `output-tokens` reset headers with `-remaining == 0`.
    let anth_input = BTreeMap::from([
        (
            "anthropic-ratelimit-requests-remaining".to_string(),
            "40".to_string(),
        ),
        (
            "anthropic-ratelimit-requests-reset".to_string(),
            "2026-04-12T10:01:00Z".to_string(),
        ),
        (
            "anthropic-ratelimit-input-tokens-remaining".to_string(),
            "0".to_string(),
        ),
        (
            "anthropic-ratelimit-input-tokens-reset".to_string(),
            "2026-04-12T10:00:08Z".to_string(),
        ),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &anth_input, now),
        Some(Duration::from_secs(8))
    );
    assert_eq!(
        parse_retry_after_headers_for_status(529, &anth_input, now),
        None
    );

    let anth_output = BTreeMap::from([
        (
            "anthropic-ratelimit-output-tokens-remaining".to_string(),
            "0".to_string(),
        ),
        (
            "anthropic-ratelimit-output-tokens-reset".to_string(),
            "2026-04-12T10:00:04Z".to_string(),
        ),
        (
            "anthropic-ratelimit-tokens-remaining".to_string(),
            "10000".to_string(),
        ),
        (
            "anthropic-ratelimit-tokens-reset".to_string(),
            "2026-04-12T10:02:00Z".to_string(),
        ),
    ]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &anth_output, now),
        Some(Duration::from_secs(4))
    );

    // End-to-end executor: HTTP 503 carrying a huge vendor `x-ratelimit-reset-requests: 10m` must
    // ignore the vendor header and retry via normal backoff instead of failing fast!
    struct Flaky503WithVendorHeaders {
        attempts: Arc<std::sync::atomic::AtomicUsize>,
    }
    #[async_trait]
    impl HttpTransport for Flaky503WithVendorHeaders {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            let n = self
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                return Ok(HttpResponse {
                    status: 503,
                    headers: BTreeMap::from([
                        (
                            "x-ratelimit-remaining-requests".to_string(),
                            "0".to_string(),
                        ),
                        ("x-ratelimit-reset-requests".to_string(), "10m".to_string()),
                    ]),
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        b"service unavailable",
                    ))])),
                });
            }
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "text/event-stream".to_string(),
                )]),
                body: Box::pin(futures_util::stream::iter(vec![
                    Ok(Bytes::from_static(
                        b"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"recovered\"},\"finish_reason\":\"stop\"}]}\n\n",
                    )),
                    Ok(Bytes::from_static(b"data: [DONE]\n\n")),
                ])),
            })
        }
    }

    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let svc = ProviderService::with_transport(Arc::new(Flaky503WithVendorHeaders {
        attempts: Arc::clone(&attempts),
    }));
    svc.register_model(
        "m",
        Model::openai_completions("gpt-4o", "http://127.0.0.1/v1"),
    );
    let msg = svc
        .complete(
            "m",
            Context {
                messages: vec![Message::user_text("ping")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 2,
                    initial_backoff: Duration::from_millis(5),
                    max_backoff: Duration::from_millis(50),
                    retry_on_empty_response: false,
                }),
                timeouts: Some(TimeoutConfig {
                    first_chunk: Duration::from_secs(2),
                    idle: Duration::from_secs(2),
                    total: Duration::from_secs(5),
                }),
                ..StreamOptions::default()
            },
        )
        .await
        .expect("503 with vendor reset header must ignore vendor reset and retry via backoff");
    assert_eq!(msg.text(), "recovered");
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
    svc.close().await;
}

#[tokio::test]
async fn p0_5_extra_headers_forbids_auth_overwrite_and_applies_to_register_model() {
    // 1. All auth headers are rejected in `ProviderPluginConfig::extra_headers` and
    //    `ReqwestTransport::with_extra_headers`.
    for auth_hdr in [
        "Authorization",
        "authorization",
        "X-Api-Key",
        "api-key",
        "Proxy-Authorization",
    ] {
        let cfg: ProviderPluginConfig = serde_json::from_value(json!({
            "extra_headers": {
                auth_hdr: "Bearer leaked-or-override"
            }
        }))
        .unwrap();
        assert!(
            validate_config_static(&cfg).is_err(),
            "validate_config_static must reject `{auth_hdr}` in global extra_headers"
        );
        assert!(
            validate_config_complete(&cfg).is_err(),
            "validate_config_complete must reject `{auth_hdr}` in global extra_headers"
        );
        let svc = ProviderService::with_transport(Arc::new(CaptureTransport {
            requests: Arc::new(Mutex::new(Vec::new())),
        }));
        assert_eq!(
            svc.apply_config(&cfg).unwrap_err().kind,
            ProviderErrorKind::Config,
            "apply_config must reject `{auth_hdr}` in global extra_headers"
        );
        svc.close().await;

        assert_eq!(
            ReqwestTransport::new()
                .unwrap()
                .with_extra_headers(BTreeMap::from([(
                    auth_hdr.to_string(),
                    "secret".to_string()
                )]))
                .unwrap_err()
                .kind,
            ProviderErrorKind::Config,
            "ReqwestTransport::with_extra_headers must reject `{auth_hdr}`"
        );
    }

    // 2. Global `extra_headers` applies consistently to models added via `register_model`,
    //    without overwriting provider `resolved_api_key` or model-own headers.
    let captured = Arc::new(Mutex::new(Vec::new()));
    let svc = ProviderService::with_transport(Arc::new(CaptureTransport {
        requests: Arc::clone(&captured),
    }));
    let cfg: ProviderPluginConfig = serde_json::from_value(json!({
        "extra_headers": {
            "X-Global-Org": "org-1",
            "X-Shared": "from-global"
        },
        "providers": {
            "oai": {
                "api": "openai-completions",
                "base_url": "http://mock.local/v1",
                "api_key": "sk-provider-key"
            }
        },
        "models": {
            "cfg-model": { "provider": "oai", "id": "gpt-4o" }
        }
    }))
    .unwrap();
    svc.apply_config(&cfg).unwrap();

    let mut dynamic = Model::openai_completions("gpt-4o-mini", "http://mock.local/v1");
    dynamic.provider = "oai".to_string();
    dynamic
        .headers
        .insert("X-Shared".to_string(), "from-register-model".to_string());
    svc.register_model("dyn-model", dynamic);

    svc.complete(
        "dyn-model",
        Context {
            messages: vec![Message::user_text("hi")],
            ..Default::default()
        },
        StreamOptions::default(),
    )
    .await
    .unwrap();

    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer sk-provider-key"),
            "provider resolved_api_key must stay intact"
        );
        assert_eq!(
            reqs[0].headers.get("x-global-org").map(String::as_str),
            Some("org-1"),
            "register_model must inherit active global extra_headers"
        );
        assert_eq!(
            reqs[0].headers.get("x-shared").map(String::as_str),
            Some("from-register-model"),
            "model own headers must override global extra_headers"
        );
    }
    svc.close().await;
}

#[tokio::test]
async fn p1_2_pem_ca_loader_handles_latin1_comments_trusted_cert_and_16mib_cap() {
    // 1. Non-UTF-8 (Latin-1) comments outside PEM blocks must parse cleanly (Mozilla/OS CA bundles).
    let mut latin1_bundle = Vec::new();
    latin1_bundle.extend_from_slice(b"# NetLock Arany (Class Gold) F\xf5tan\xfas\xedtv\xe1ny\n");
    latin1_bundle.extend_from_slice(TEST_CA_PEM.as_bytes());
    latin1_bundle.extend_from_slice(b"\n# T\xdcRKTRUST Elektronik Sertifika\n");
    let parsed_latin1 =
        parse_pem_certificates(&latin1_bundle).expect("Latin-1 commented CA bundle must parse");
    assert_eq!(parsed_latin1.len(), 1);

    // 2. `-----BEGIN TRUSTED CERTIFICATE-----` .. `-----END TRUSTED CERTIFICATE-----` works cleanly.
    let trusted_pem = TEST_CA_PEM
        .replace(
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN TRUSTED CERTIFICATE-----",
        )
        .replace(
            "-----END CERTIFICATE-----",
            "-----END TRUSTED CERTIFICATE-----",
        );
    let mut mixed_bundle = Vec::new();
    mixed_bundle.extend_from_slice(b"# Latin-1 header \xe9\xf6\n");
    mixed_bundle.extend_from_slice(trusted_pem.as_bytes());
    mixed_bundle.extend_from_slice(b"\n");
    mixed_bundle.extend_from_slice(TEST_CA_PEM.as_bytes());
    let parsed_mixed = parse_pem_certificates(&mixed_bundle)
        .expect("mixed TRUSTED CERTIFICATE + CERTIFICATE bundle must parse");
    assert_eq!(parsed_mixed.len(), 2);

    // 3. Size cap (16 MiB) is enforced both in-memory and on-disk via `from_ca_cert_path`.
    let oversized = vec![b'#'; MAX_CA_CERT_BYTES + 1];
    assert_eq!(
        parse_pem_certificates(&oversized).unwrap_err().kind,
        ProviderErrorKind::Config
    );

    let tmp_dir =
        std::env::temp_dir().join(format!("elfin-provider-ca-p12-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let latin1_path = tmp_dir.join("latin1-bundle.pem");
    std::fs::write(&latin1_path, &mixed_bundle).unwrap();
    let loaded = ReqwestTransport::from_ca_cert_path(latin1_path.to_string_lossy().to_string())
        .await
        .expect("from_ca_cert_path must load Latin-1 + TRUSTED CERTIFICATE bundle");
    assert!(format!("{loaded:?}").contains("has_custom_ca: true"));

    let big_path = tmp_dir.join("oversized-bundle.pem");
    std::fs::write(&big_path, &oversized).unwrap();
    let big_err = ReqwestTransport::from_ca_cert_path(big_path.to_string_lossy().to_string())
        .await
        .unwrap_err();
    assert_eq!(big_err.kind, ProviderErrorKind::Config);
    assert!(big_err.message.contains("exceeds maximum allowed size"));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn p1_6_and_p1_9_structured_thinking_disable_temperature_guard_and_o3_mini_images() {
    // 1. OpenAI Completions: structured `thinking: { "type": "disabled" | "enabled" }` (e.g.
    //    Moonshot kimi-k2.5) + `supports_temperature == false` stays enforced when disable_reasoning=true.
    let mut kimi = Model::openai_completions("kimi-k2.5", "https://api.moonshot.cn/v1");
    kimi.provider = "moonshot".to_string();
    kimi.reasoning = true;
    kimi.compat = Some(OpenAiCompat {
        supports_temperature: false,
        thinking_format: ThinkingFormat::ReasoningContent,
        thinking_enable_param: Some("thinking".to_string()),
        ..OpenAiCompat::default()
    });
    let ctx = Context {
        messages: vec![Message::user_text("summarize")],
        ..Default::default()
    };

    let kimi_on = OpenAiCompletionsAdapter
        .build_request(
            &kimi,
            &ctx,
            &StreamOptions {
                temperature: Some(0.2),
                ..StreamOptions::default()
            },
            Some(&SecretString::new("sk-kimi")),
        )
        .unwrap();
    assert_eq!(kimi_on.payload["thinking"], json!({ "type": "enabled" }));
    assert!(kimi_on.payload.get("temperature").is_none());

    let kimi_off = OpenAiCompletionsAdapter
        .build_request(
            &kimi,
            &ctx,
            &StreamOptions {
                disable_reasoning: true,
                temperature: Some(0.2),
                ..StreamOptions::default()
            },
            Some(&SecretString::new("sk-kimi")),
        )
        .unwrap();
    assert_eq!(kimi_off.payload["thinking"], json!({ "type": "disabled" }));
    assert!(
        kimi_off.payload.get("temperature").is_none(),
        "supports_temperature=false must NEVER be re-enabled when disable_reasoning=true"
    );

    // 2. OpenAI Responses: non-reasoning model with supports_temperature=false still omits
    //    temperature even with disable_reasoning=true; reasoning model emits effort=low.
    let mut fixed_temp_non_reason =
        Model::openai_responses("custom-fixed", "https://api.openai.com/v1");
    fixed_temp_non_reason.reasoning = false;
    fixed_temp_non_reason.compat = Some(OpenAiCompat {
        supports_temperature: false,
        ..OpenAiCompat::default()
    });
    let fixed_built = OpenAiResponsesAdapter
        .build_request(
            &fixed_temp_non_reason,
            &ctx,
            &StreamOptions {
                disable_reasoning: true,
                temperature: Some(0.3),
                ..StreamOptions::default()
            },
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert!(fixed_built.payload.get("reasoning").is_none());
    assert!(fixed_built.payload.get("temperature").is_none());

    // 3. P1-9: o3-mini with supports_image_input=false omits input_image parts cleanly.
    let mut o3_mini = Model::openai_responses("o3-mini", "https://api.openai.com/v1");
    o3_mini.reasoning = true;
    o3_mini.compat = Some(OpenAiCompat {
        supports_image_input: false,
        supports_temperature: false,
        ..OpenAiCompat::default()
    });
    let img_ctx = Context {
        messages: vec![Message::user_content(
            vec![
                UserContent::text("describe"),
                UserContent::Image(ImageContent {
                    data: "aGVsbG8=".to_string(),
                    mime_type: "image/png".to_string(),
                    is_url: false,
                }),
            ],
            1,
        )],
        ..Default::default()
    };
    let o3_built = OpenAiResponsesAdapter
        .build_request(
            &o3_mini,
            &img_ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let user_parts = o3_built.payload["input"][0]["content"].as_array().unwrap();
    assert!(
        !user_parts.iter().any(|p| p["type"] == "input_image"),
        "o3-mini with supports_image_input=false must omit input_image parts"
    );
}

#[test]
fn p1_7_openai_responses_omitted_output_index_tracks_active_reasoning_and_done_prefers_raw() {
    let model = Model::openai_responses("gpt-5", "https://api.openai.com/v1");

    // 1. Omitted `output_index` on reasoning deltas/done/output_item.done after a tool call at
    //    `output_index = 0` must target the active reasoning slot (`output_index = 1`), NOT `0`.
    let mut dec = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink = DecoderSink::default();
    let events = [
        r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"call_0","name":"ping"}}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{}"}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","call_id":"call_0","name":"ping"}}"#,
        r#"{"type":"response.output_item.added","item":{"type":"reasoning","id":"rs_after_tool"}}"#,
        r#"{"type":"response.reasoning_text.delta","delta":"step 1 "}"#,
        r#"{"type":"response.reasoning_text.delta","delta":"step 2"}"#,
        r#"{"type":"response.reasoning_summary_text.delta","delta":"duplicate summary ignored"}"#,
        r#"{"type":"response.output_item.done","item":{"type":"reasoning","id":"rs_after_tool","encrypted_content":"enc_after"}}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ];
    for raw in events {
        dec.on_event(
            &SseEvent {
                event: None,
                data: raw.to_string(),
                id: None,
            },
            &mut sink,
        )
        .unwrap();
    }
    let (msg, done) = dec.finish();
    assert!(done);
    assert_eq!(msg.content.len(), 2);
    assert!(matches!(&msg.content[0], ContentBlock::ToolCall { id, .. } if id == "call_0"));
    assert!(matches!(
        &msg.content[1],
        ContentBlock::Thinking { thinking, signature: Some(sig), item_id: Some(id), .. }
            if thinking == "step 1 step 2" && sig == "enc_after" && id == "rs_after_tool"
    ));

    // 2. Done-only `output_item.done` carrying BOTH `content` and `summary` prefers raw `content`
    //    without concatenating/duplicating both.
    let mut dec2 = OpenAiResponsesAdapter.new_decoder(&model);
    let mut sink2 = DecoderSink::default();
    for raw in [
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","id":"rs_done","encrypted_content":"enc_2","summary":[{"type":"summary_text","text":"short summary"}],"content":[{"type":"reasoning_text","text":"raw part 1"},{"type":"reasoning_text","text":"raw part 2"}]}}"#,
        r#"{"type":"response.completed","response":{"status":"completed"}}"#,
    ] {
        dec2.on_event(
            &SseEvent {
                event: None,
                data: raw.to_string(),
                id: None,
            },
            &mut sink2,
        )
        .unwrap();
    }
    let (msg2, done2) = dec2.finish();
    assert!(done2);
    assert_eq!(msg2.content.len(), 1);
    assert!(matches!(
        &msg2.content[0],
        ContentBlock::Thinking { thinking, signature: Some(sig), .. }
            if thinking == "raw part 1\n\nraw part 2" && sig == "enc_2"
    ));
}
