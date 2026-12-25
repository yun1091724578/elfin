//! End-to-end tests for P0-A: transient gateway-wrapped HTTP 403 retry classification
//! (`bad_response_status_code` / generic `openai_error`) across `elfin-ir` -> `elfin-provider` ->
//! `elfin-engine`, ensuring real auth/permission/policy/quota 401/403 errors fail fast.

use async_trait::async_trait;
use bytes::Bytes;
use corin::core::{App, CancelToken};
use elfin_engine::{
    AgentEvent, EngineErrorKind, Message, ProviderErrorKind, RunRequest, RunStatus, StopReason,
};
use elfin_ir::RetryConfig;
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderPlugin, TapeEntry, TapeReplayTransport,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod common;
use common::{
    assert_authoritative_history_invariants, mount_allow_all_engine, openai_text_tape,
    sse_tape_entry, Latch,
};

fn provider_cfg_with_retry(retry: RetryConfig) -> Value {
    json!({
        "providers": {
            "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
        },
        "models": {
            "m": { "id": "gpt-4o", "provider": "oai" }
        },
        "default_model": "m",
        "default_retry": retry
    })
}

fn http_json_error_tape(status: u16, payload: Value) -> TapeEntry {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status,
        response_headers: headers,
        chunks: vec![payload.to_string().into_bytes()],
        send_error: None,
        stream_error: None,
    }
}

fn fast_retry(max_retries: u32) -> RetryConfig {
    RetryConfig {
        max_retries,
        initial_backoff: Duration::from_millis(5),
        max_backoff: Duration::from_millis(20),
        retry_on_empty_response: true,
    }
}

// ============================================================================
// E2E-A1: Pre-first-chunk gateway 403 retries transparently and completes
// ============================================================================

#[tokio::test]
async fn e2e_a1_pre_first_chunk_gateway_403_retries_transparently_and_completes() {
    let replay = Arc::new(TapeReplayTransport::new(vec![
        http_json_error_tape(
            403,
            json!({
                "error": {
                    "message": "openai_error",
                    "type": "new_api_error",
                    "code": "bad_response_status_code"
                }
            }),
        ),
        openai_text_tape("recovered cleanly", "stop", 50, 12),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .expect("mount provider");
    let engine = mount_allow_all_engine(&app).await;

    let outcome = engine
        .run(RunRequest::user_text("s-a1", "hello"), None)
        .await
        .expect("run completes after retry");

    assert_eq!(outcome.status, RunStatus::Completed);
    assert_eq!(outcome.stop_reason, Some(StopReason::Stop));
    assert_eq!(
        outcome.final_message.as_ref().map(|m| m.text()),
        Some("recovered cleanly".to_string())
    );
    assert_eq!(
        replay.captured_requests().len(),
        2,
        "provider must transparently retry gateway-wrapped 403 exactly once"
    );

    let session = engine.get_session("s-a1").await.expect("load session");
    assert_authoritative_history_invariants(&session.messages);
    assert_eq!(
        session.messages.len(),
        2,
        "transient pre-first-chunk 403 must leave zero failure pollution in session history"
    );
    assert!(matches!(session.messages[0], Message::User { .. }));
    assert!(matches!(session.messages[1], Message::Assistant(_)));

    app.close().await;
}

// ============================================================================
// E2E-A2: Mid-stream SSE gateway 403 withdraws partial turn & retries cleanly
// ============================================================================

#[tokio::test]
async fn e2e_a2_mid_stream_gateway_403_withdraws_partial_turn_and_retries_cleanly() {
    let partial_chunk = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-partial",
            "choices": [{
                "index": 0,
                "delta": {
                    "reasoning_content": "thinking halfway through...",
                    "content": "partial draft"
                },
                "finish_reason": null
            }]
        })
    );
    let mid_stream_err = format!(
        "data: {}\n\n",
        json!({
            "error": {
                "message": "openai_error",
                "type": "new_api_error",
                "code": "bad_response_status_code",
                "status": 403
            }
        })
    );

    let replay = Arc::new(TapeReplayTransport::new(vec![
        sse_tape_entry(&[partial_chunk, mid_stream_err]),
        openai_text_tape("clean second attempt", "stop", 60, 15),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .expect("mount provider");
    let engine = mount_allow_all_engine(&app).await;

    let mut stream = engine
        .run_stream(RunRequest::user_text("s-a2", "solve it"), None)
        .await
        .expect("start stream");

    let mut saw_withdrawn = false;
    let mut withdrawn_chars_total = 0usize;
    while let Some(env) = stream.next().await {
        if let AgentEvent::TurnWithdrawn {
            reason,
            withdrawn_chars,
            ..
        } = &env.event
        {
            if reason == "transient_stream_retry" {
                saw_withdrawn = true;
                withdrawn_chars_total += *withdrawn_chars;
            }
        }
    }
    let outcome = stream.result().await.expect("join stream");

    assert!(
        saw_withdrawn && withdrawn_chars_total > 0,
        "mid-stream gateway 403 must withdraw uncommitted partial turn before retrying"
    );
    assert_eq!(outcome.status, RunStatus::Completed);
    assert_eq!(
        outcome.final_message.as_ref().map(|m| m.text()),
        Some("clean second attempt".to_string())
    );
    assert_eq!(replay.captured_requests().len(), 2);

    let session = engine.get_session("s-a2").await.expect("load session");
    assert_authoritative_history_invariants(&session.messages);
    assert_eq!(session.messages.len(), 2);
    match &session.messages[1] {
        Message::Assistant(a) => assert_eq!(a.text(), "clean second attempt"),
        other => panic!("expected clean Assistant message, got {other:?}"),
    }

    app.close().await;
}

// ============================================================================
// E2E-A3: Repeated gateway 403 exhausts retry budget cleanly with structured info
// ============================================================================

#[tokio::test]
async fn e2e_a3_repeated_gateway_403_exhausts_retry_budget_with_structured_error() {
    let err_tape = || {
        http_json_error_tape(
            403,
            json!({
                "error": {
                    "message": "openai_error",
                    "type": "new_api_error",
                    "code": "bad_response_status_code"
                }
            }),
        )
    };
    let replay = Arc::new(TapeReplayTransport::new(vec![
        err_tape(),
        err_tape(),
        err_tape(),
        openai_text_tape("should never be reached", "stop", 1, 1),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .expect("mount provider");
    let engine = mount_allow_all_engine(&app).await;

    let res = engine
        .run(RunRequest::user_text("s-a3", "hello"), None)
        .await
        .expect("run settles cleanly with RunStatus::Failed");

    assert_eq!(res.status, RunStatus::Failed);
    let err = res
        .error
        .expect("failed run must carry structured EngineError");
    assert_eq!(
        replay.captured_requests().len(),
        3,
        "must issue exactly 1 initial + 2 retries = 3 requests"
    );
    assert_eq!(err.kind, EngineErrorKind::ProviderError);
    assert_eq!(
        err.provider_kind,
        Some(ProviderErrorKind::Upstream { status: Some(403) }),
        "exhausted gateway 403 must preserve Upstream(403) error kind, got: {err:?}"
    );
    assert!(
        err.message.contains("openai_error"),
        "error message should preserve upstream detail: {}",
        err.message
    );

    app.close().await;
}

// ============================================================================
// E2E-A4: Real auth / permission / policy / quota 401/403 fail fast (0 retries)
// ============================================================================

#[tokio::test]
async fn e2e_a4_real_auth_policy_and_quota_403_errors_fail_fast_with_zero_retries() {
    let cases = [
        (
            "http_401_invalid_key",
            401u16,
            json!({"error": {"message": "Incorrect API key provided", "code": "invalid_api_key"}}),
            ProviderErrorKind::Auth,
        ),
        (
            "http_403_invalid_key",
            403u16,
            json!({"error": {"message": "Invalid API key", "code": "invalid_api_key"}}),
            ProviderErrorKind::Auth,
        ),
        (
            "http_403_permission_denied",
            403u16,
            json!({"error": {"message": "Access denied for organization", "code": "permission_denied"}}),
            ProviderErrorKind::Auth,
        ),
        (
            "http_403_region_blocked",
            403u16,
            json!({"error": {"message": "Country, region, or territory not supported", "code": "unsupported_country_region_territory"}}),
            ProviderErrorKind::Auth,
        ),
        (
            "http_403_insufficient_quota",
            403u16,
            json!({"error": {"message": "You exceeded your current quota, please check billing", "code": "insufficient_quota"}}),
            ProviderErrorKind::BadRequest,
        ),
        (
            "http_403_openai_error_with_account_suspended",
            403u16,
            json!({"error": {"message": "Account suspended due to policy violation", "code": "openai_error"}}),
            ProviderErrorKind::Auth,
        ),
        (
            "http_403_chinese_balance_exhausted",
            403u16,
            json!({"error": {"message": "当前令牌余额不足，请充值", "code": "bad_response_status_code"}}),
            ProviderErrorKind::Auth,
        ),
    ];

    for (label, status, body, expected_kind) in cases {
        let replay = Arc::new(TapeReplayTransport::new(vec![
            http_json_error_tape(status, body),
            openai_text_tape("must not retry", "stop", 1, 1),
        ]));

        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_with_retry(fast_retry(3)),
        )
        .await
        .expect("mount provider");
        let engine = mount_allow_all_engine(&app).await;

        let res = engine
            .run(RunRequest::user_text(format!("s-{label}"), "hello"), None)
            .await
            .expect("non-transient auth/policy/quota error settles with RunStatus::Failed");

        assert_eq!(
            res.status,
            RunStatus::Failed,
            "case `{label}` must fail"
        );
        let err = res.error.expect("failed run must carry error");
        assert_eq!(
            replay.captured_requests().len(),
            1,
            "case `{label}` must fail fast with ZERO retries"
        );
        assert_eq!(err.kind, EngineErrorKind::ProviderError);
        assert_eq!(
            err.provider_kind,
            Some(expected_kind.clone()),
            "case `{label}` misclassified: got {:?}",
            err.provider_kind
        );

        app.close().await;
    }
}

// ============================================================================
// E2E-A5: Cancellation during gateway-403 retry backoff aborts immediately
// ============================================================================

struct SignalingGateway403Transport {
    first_request_seen: Arc<Latch>,
    requests: Arc<AtomicUsize>,
}

#[async_trait]
impl HttpTransport for SignalingGateway403Transport {
    async fn send(&self, _req: HttpRequest) -> Result<HttpResponse, elfin_ir::ProviderError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.first_request_seen.open();
        let body = json!({
            "error": {
                "message": "openai_error",
                "type": "new_api_error",
                "code": "bad_response_status_code"
            }
        })
        .to_string();
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        Ok(HttpResponse {
            status: 403,
            headers,
            body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(body))])),
        })
    }
}

#[tokio::test]
async fn e2e_a5_cancel_during_gateway_403_retry_backoff_aborts_without_second_request() {
    let first_seen = Arc::new(Latch::new());
    let requests = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(SignalingGateway403Transport {
        first_request_seen: Arc::clone(&first_seen),
        requests: Arc::clone(&requests),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        provider_cfg_with_retry(RetryConfig {
            max_retries: 3,
            initial_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(30),
            retry_on_empty_response: true,
        }),
    )
    .await
    .expect("mount provider");
    let engine = mount_allow_all_engine(&app).await;

    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    let seen_bg = Arc::clone(&first_seen);
    let canceller = tokio::spawn(async move {
        seen_bg.wait().await;
        // Brief yield so provider enters retry backoff wait cleanly.
        tokio::task::yield_now().await;
        cancel_bg.cancel();
    });

    let started = Instant::now();
    let outcome = engine
        .run(RunRequest::user_text("s-a5", "hello"), Some(cancel))
        .await
        .expect("cancelled run returns RunOutcome::Cancelled");
    let elapsed = started.elapsed();

    canceller.await.expect("canceller task joined");
    assert_eq!(outcome.status, RunStatus::Cancelled);
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "cancellation during retry backoff must never issue a second request"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "cancellation must interrupt 30s retry backoff promptly, took {elapsed:?}"
    );

    app.close().await;
}

// ============================================================================
// EXT-A1: Hostile/extreme 403 shapes (case, empty, HTML, mixed-lang, secret redaction)
// ============================================================================

#[tokio::test]
async fn ext_a1_hostile_gateway_403_shapes_and_secret_redaction() {
    // 1. Mixed-case uppercase gateway error with Retry-After header still retries cleanly.
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("retry-after".to_string(), "0".to_string());
    let upper_403 = TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 403,
        response_headers: headers,
        chunks: vec![json!({
            "error": {
                "code": "BAD_RESPONSE_STATUS_CODE",
                "message": "OPENAI_ERROR"
            }
        })
        .to_string()
        .into_bytes()],
        send_error: None,
        stream_error: None,
    };
    let replay_ok = Arc::new(TapeReplayTransport::new(vec![
        upper_403,
        openai_text_tape("uppercase recovered", "stop", 20, 5),
    ]));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay_ok.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .unwrap();
    let engine = mount_allow_all_engine(&app).await;
    let res = engine
        .run(RunRequest::user_text("s-ext-a1-ok", "hi"), None)
        .await
        .unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(replay_ok.captured_requests().len(), 2);
    app.close().await;

    // 2. Hostile non-transient 403 payloads: empty body, Cloudflare HTML, sneaky mixed-language,
    //    and echoed API key secret MUST all fail fast with 0 retries and redact secrets.
    let raw_secret = "sk-proj-supersecretkey1234567890abcdef";
    let fail_fast_cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("empty_403", Vec::new(), false),
        (
            "cloudflare_html_403",
            b"<html><title>403 Forbidden</title><body>Access denied</body></html>".to_vec(),
            false,
        ),
        (
            "mixed_lang_unauthorized",
            json!({"error": {"code": "bad_response_status_code", "message": "upstream rejected: 无权访问模型"}})
                .to_string()
                .into_bytes(),
            false,
        ),
        (
            "chinese_quota_exhausted",
            json!({"error": {"code": "openai_error", "message": "账号额度已用尽"}})
                .to_string()
                .into_bytes(),
            false,
        ),
        (
            "secret_echoed_in_auth_403",
            json!({"error": {"code": "bad_response_status_code", "message": format!("API_KEY disabled: {raw_secret}")}})
                .to_string()
                .into_bytes(),
            true,
        ),
    ];

    for (label, raw_body, check_redaction) in fail_fast_cases {
        let mut h = BTreeMap::new();
        h.insert("content-type".to_string(), "text/plain".to_string());
        let tape = TapeEntry {
            url: "http://mock.local/v1/chat/completions".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 403,
            response_headers: h,
            chunks: vec![raw_body],
            send_error: None,
            stream_error: None,
        };
        let replay = Arc::new(TapeReplayTransport::new(vec![
            tape,
            openai_text_tape("must not retry", "stop", 1, 1),
        ]));
        let app = App::new();
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_with_retry(fast_retry(3)),
        )
        .await
        .unwrap();
        let engine = mount_allow_all_engine(&app).await;
        let res = engine
            .run(RunRequest::user_text(format!("s-ext-{label}"), "hi"), None)
            .await
            .unwrap();
        assert_eq!(res.status, RunStatus::Failed, "case `{label}` must fail");
        assert_eq!(
            replay.captured_requests().len(),
            1,
            "case `{label}` must fail fast with ZERO retries"
        );
        if check_redaction {
            let err_msg = res.error.expect("error present").message;
            assert!(
                !err_msg.contains(raw_secret),
                "echoed secret must be redacted from 403 error message: {err_msg}"
            );
        }
        app.close().await;
    }
}

// ============================================================================
// EXT-A2: Compound pre-first-chunk 403 -> mid-stream partial 403 -> 200 recovery
// ============================================================================

#[tokio::test]
async fn ext_a2_compound_pre_chunk_and_mid_stream_403_both_recover_in_single_run() {
    let pre_chunk_403 = http_json_error_tape(
        403,
        json!({
            "error": {
                "message": "openai_error",
                "type": "new_api_error",
                "code": "bad_response_status_code"
            }
        }),
    );
    let partial_chunk = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-mid",
            "choices": [{
                "index": 0,
                "delta": { "reasoning_content": "step 1...", "content": "draft" },
                "finish_reason": null
            }]
        })
    );
    let mid_stream_403 = format!(
        "data: {}\n\n",
        json!({
            "error": {
                "message": "openai_error",
                "type": "new_api_error",
                "code": "bad_response_status_code",
                "status": 403
            }
        })
    );
    let replay = Arc::new(TapeReplayTransport::new(vec![
        pre_chunk_403,
        sse_tape_entry(&[partial_chunk, mid_stream_403]),
        openai_text_tape("final survivor", "stop", 80, 10),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .unwrap();
    let engine = mount_allow_all_engine(&app).await;

    let mut stream = engine
        .run_stream(RunRequest::user_text("s-ext-a2", "compound"), None)
        .await
        .unwrap();
    let mut withdrawn_count = 0usize;
    while let Some(env) = stream.next().await {
        if matches!(env.event, AgentEvent::TurnWithdrawn { .. }) {
            withdrawn_count += 1;
        }
    }
    let outcome = stream.result().await.unwrap();
    assert_eq!(outcome.status, RunStatus::Completed);
    assert_eq!(
        outcome.final_message.as_ref().map(|m| m.text()),
        Some("final survivor".to_string())
    );
    assert_eq!(withdrawn_count, 1);
    assert_eq!(
        replay.captured_requests().len(),
        3,
        "1 pre-chunk 403 + 1 mid-stream 403 + 1 final 200 = 3 requests"
    );

    let session = engine.get_session("s-ext-a2").await.unwrap();
    assert_authoritative_history_invariants(&session.messages);
    assert_eq!(session.messages.len(), 2);
    app.close().await;
}
