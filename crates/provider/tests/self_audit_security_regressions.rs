//! Self-audit class-level security regression tests for `elfin-provider`:
//! - N1/N2: Single SSOT `elfin_provider::is_safe_https_default_origin` (re-exported from `elfin-ir`)
//! - N3: `CaCertSource` + `resolve_ca_cert_with_source_from` precedence and labels
//! - N5: `TapeRecorder` JSON string-leaf secret redaction + `TapeEntry::redact_for_export`

use async_trait::async_trait;
use bytes::Bytes;
use elfin_provider::transport::tls::{resolve_ca_cert_with_source_from, CaCertSource};
use elfin_provider::{
    is_safe_https_default_origin, HttpRequest, HttpResponse, HttpTransport, ProviderError,
    ProviderErrorKind, RecordedError, Result, TapeEntry, TapeRecorder, TapeReplayTransport,
};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn n1_n2_provider_reexports_strict_ssot_safe_https_origin_gate() {
    // Allowed public/private standard HTTPS origins.
    for allowed in [
        "https://api.openai.com/v1",
        "https://api.openai.com:443/v1",
        "https://my-gateway.internal/v1",
    ] {
        assert!(
            is_safe_https_default_origin(allowed),
            "expected safe origin for `{allowed}`"
        );
        assert!(
            elfin_provider::config::is_safe_https_default_origin(allowed),
            "config re-export must agree on `{allowed}`"
        );
    }

    // Rejected origins: trailing DNS dot, loopback IPv4/IPv6/localhost, link-local metadata,
    // WHATWG decimal/hex IPv4 shorthands, non-443 ports, cleartext HTTP, embedded userinfo.
    for rejected in [
        "https://api.openai.com./v1",
        "https://127.0.0.1/v1",
        "https://localhost/v1",
        "https://[::1]/v1",
        "https://169.254.169.254/v1",
        "https://2130706433/v1",
        "https://0x7f000001/v1",
        "https://api.openai.com:8443/v1",
        "https://user:pass@api.openai.com/v1",
        "http://api.openai.com/v1",
    ] {
        assert!(
            !is_safe_https_default_origin(rejected),
            "expected `{rejected}` to be rejected by unified SSOT origin gate"
        );
        assert!(
            !elfin_provider::config::is_safe_https_default_origin(rejected),
            "config re-export must also reject `{rejected}`"
        );
    }
}

#[test]
fn n3_resolve_ca_cert_with_source_tracks_precedence_and_labels() {
    assert_eq!(CaCertSource::Explicit.label(), "--ca-cert");
    assert_eq!(CaCertSource::ElfinCaCertEnv.label(), "ELFIN_CA_CERT");
    assert_eq!(CaCertSource::SslCertFileEnv.label(), "SSL_CERT_FILE");

    assert_eq!(
        resolve_ca_cert_with_source_from(
            Some(" /explicit/ca.pem "),
            Some("/env/elfin.pem"),
            Some("/env/ssl.pem"),
        ),
        Some((PathBuf::from("/explicit/ca.pem"), CaCertSource::Explicit))
    );
    assert_eq!(
        resolve_ca_cert_with_source_from(
            Some("   "),
            Some(" /env/elfin.pem "),
            Some("/env/ssl.pem"),
        ),
        Some((
            PathBuf::from("/env/elfin.pem"),
            CaCertSource::ElfinCaCertEnv
        ))
    );
    assert_eq!(
        resolve_ca_cert_with_source_from(None, Some("  "), Some(" /env/ssl.pem ")),
        Some((PathBuf::from("/env/ssl.pem"), CaCertSource::SslCertFileEnv))
    );
    assert_eq!(
        resolve_ca_cert_with_source_from(None, Some(""), Some("   ")),
        None
    );
}

#[tokio::test]
async fn n5_tape_recorder_redacts_json_string_leaves_and_supports_scrubbed_export() {
    struct EchoChunkTransport;

    #[async_trait]
    impl HttpTransport for EchoChunkTransport {
        async fn send(&self, _request: HttpRequest) -> Result<HttpResponse> {
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_string(), "text/event-stream".to_string());
            headers.insert(
                "set-cookie".to_string(),
                "sid=secret_cookie_123".to_string(),
            );
            let chunk = b"data: {\"delta\":\"echo sk-proj-99998888777766665555\"}\n\n".to_vec();
            Ok(HttpResponse {
                status: 200,
                headers,
                body: Box::pin(futures_util::stream::iter(vec![
                    Ok(Bytes::from(chunk)),
                    Ok(Bytes::from_static(b"data: [DONE]\n\n")),
                ])),
            })
        }
    }

    let recorder = TapeRecorder::new(Arc::new(EchoChunkTransport));
    let payload = json!({
        "model": "gpt-4o",
        "max_tokens": 128,
        "stream": true,
        "messages": [
            {
                "role": "user",
                "content": "key is sk-proj-1234567890abcdef123456 and db https://alice:hunter2@db.local/app?token=abc"
            },
            {
                "role": "tool",
                "content": "API_KEY=supersecretvalue9999\nnormal line"
            }
        ],
        "nested": {
            "auth": "Authorization: Bearer tok_live_secret_9876543210",
            "safe_count": 42
        }
    });
    let mut req_headers = BTreeMap::new();
    req_headers.insert(
        "Authorization".to_string(),
        "Bearer sk-proj-header-secret".to_string(),
    );

    let mut resp = recorder
        .send(HttpRequest {
            url: "https://user:pw@api.example.com/v1/chat?api_key=leak".to_string(),
            headers: req_headers,
            body: Bytes::from(payload.to_string()),
        })
        .await
        .expect("send through TapeRecorder");
    while resp.body.next().await.is_some() {}

    // Non-JSON request body also falls back to text redaction.
    let mut resp2 = recorder
        .send(HttpRequest {
            url: "https://api.example.com/v1/raw".to_string(),
            headers: BTreeMap::new(),
            body: Bytes::from_static(b"plain text with sk-proj-rawbodysecret123456"),
        })
        .await
        .expect("send non-JSON body");
    while resp2.body.next().await.is_some() {}

    let entries = recorder.entries();
    assert_eq!(entries.len(), 2);

    let first = &entries[0];
    assert!(!first.url.contains("pw"));
    assert!(!first.url.contains("leak"));
    assert_eq!(
        first
            .request_headers
            .get("Authorization")
            .map(String::as_str),
        Some("[REDACTED]")
    );
    assert_eq!(
        first.response_headers.get("set-cookie").map(String::as_str),
        Some("[REDACTED]")
    );

    // JSON request_body remains valid structured JSON with string leaves scrubbed.
    assert!(!first
        .request_body
        .contains("sk-proj-1234567890abcdef123456"));
    assert!(!first.request_body.contains("hunter2"));
    assert!(!first.request_body.contains("supersecretvalue9999"));
    assert!(!first.request_body.contains("tok_live_secret_9876543210"));
    let parsed: Value = serde_json::from_str(&first.request_body)
        .expect("recorded request_body must stay valid JSON");
    assert_eq!(parsed["model"], "gpt-4o");
    assert_eq!(parsed["max_tokens"], 128);
    assert_eq!(parsed["stream"], true);
    assert_eq!(parsed["nested"]["safe_count"], 42);
    assert!(parsed["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("normal line"));

    // Non-JSON body was scrubbed too.
    assert!(!entries[1]
        .request_body
        .contains("sk-proj-rawbodysecret123456"));
    assert!(entries[1].request_body.contains("[REDACTED_KEY]"));

    // Raw response wire chunks remain intact for lossless TapeReplayTransport replay.
    let raw_chunk_text = String::from_utf8_lossy(&first.chunks[0]);
    assert!(
        raw_chunk_text.contains("sk-proj-99998888777766665555"),
        "wire chunks remain verbatim for lossless replay"
    );
    let replay = TapeReplayTransport::new(vec![first.clone()]);
    let mut replayed = replay
        .send(HttpRequest {
            url: "https://api.example.com/v1/chat".to_string(),
            headers: BTreeMap::new(),
            body: Bytes::from_static(b"{}"),
        })
        .await
        .expect("replay must succeed");
    let mut replayed_bytes = Vec::new();
    while let Some(Ok(b)) = replayed.body.next().await {
        replayed_bytes.extend_from_slice(&b);
    }
    assert!(String::from_utf8_lossy(&replayed_bytes).contains("data: [DONE]"));

    // `redact_for_export()` scrubs response chunks and error messages as well.
    let mut entry_with_err: TapeEntry = first.clone();
    entry_with_err.stream_error = Some(RecordedError::from(&ProviderError::new(
        ProviderErrorKind::Network,
        "upstream leaked sk-proj-errsecret1234567890",
    )));
    let exported = entry_with_err.redact_for_export();
    let exported_chunk = String::from_utf8_lossy(&exported.chunks[0]);
    assert!(!exported_chunk.contains("sk-proj-99998888777766665555"));
    assert!(exported_chunk.contains("[REDACTED_KEY]"));
    let exported_err = exported.stream_error.expect("stream_error preserved");
    assert!(!exported_err.message.contains("sk-proj-errsecret1234567890"));
}
