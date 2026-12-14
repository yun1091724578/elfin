mod rate_limit;
pub mod tls;

pub use rate_limit::{
    parse_retry_after, parse_retry_after_headers, parse_retry_after_headers_for_status,
    parse_retry_after_ms, parse_rfc3339_timestamp, parse_vendor_duration,
};
pub use tls::{
    parse_pem_certificates, resolve_ca_cert_path, resolve_ca_cert_path_with,
    resolve_ca_cert_with_source, resolve_ca_cert_with_source_from, CaCertSource, MAX_CA_CERT_BYTES,
};

use crate::error::{ProviderError, ProviderErrorKind, Result};
use async_trait::async_trait;
use bytes::Bytes;
use corin::core::sync::Mutex;
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime};
use tls::{build_loopback_hardened_client, build_reqwest_client, read_ca_cert_file};

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes>> + Send>>;

/// Transport-framing and hop-by-hop HTTP headers that callers/configs may never overwrite via
/// custom `headers` maps (prevents Host spoofing, request smuggling, proxy-auth tampering, and
/// breaking SSE content negotiation). Single source of truth shared across `transport`,
/// `adapters`, `config`, and `service`.
pub(crate) const RESERVED_TRANSPORT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "content-type",
    "accept",
];

/// Auth headers forbidden in global `ProviderPluginConfig::extra_headers` /
/// `ReqwestTransport::with_extra_headers` so global transport headers can never overwrite
/// provider-scoped `resolved_api_key` or leak credentials across providers.
pub(crate) const FORBIDDEN_GLOBAL_EXTRA_AUTH_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "proxy-authorization",
];

pub(crate) fn is_reserved_transport_header(name: &str) -> bool {
    RESERVED_TRANSPORT_HEADERS
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

pub(crate) fn is_forbidden_global_extra_auth_header(name: &str) -> bool {
    FORBIDDEN_GLOBAL_EXTRA_AUTH_HEADERS
        .iter()
        .any(|auth| name.eq_ignore_ascii_case(auth))
}

pub(crate) fn is_forbidden_global_extra_header(name: &str) -> bool {
    is_reserved_transport_header(name) || is_forbidden_global_extra_auth_header(name)
}

#[derive(Clone)]
pub struct HttpRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("url", &redact_url(&self.url))
            .field("headers", &redact_headers(&self.headers))
            .field("body_len", &self.body.len())
            .finish()
    }
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: ByteStream,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }

    /// Parse retry delay from `Retry-After-Ms`, RFC 9110 `Retry-After`, and (only on HTTP `429`)
    /// vendor OpenAI `x-ratelimit-reset-*` or Anthropic `anthropic-ratelimit-*-reset` headers.
    pub fn retry_after(&self) -> Option<Duration> {
        parse_retry_after_headers_for_status(self.status, &self.headers, SystemTime::now())
    }

    pub fn is_sse(&self) -> bool {
        self.header("content-type")
            .and_then(|ct| ct.split(';').next())
            .map(|media| media.trim().eq_ignore_ascii_case("text/event-stream"))
            .unwrap_or(false)
    }

    pub async fn read_all_text(mut self) -> Result<String> {
        const MAX_READ_ALL_TEXT_BYTES: usize = 16 * 1024 * 1024;
        let mut buf = Vec::new();
        while let Some(chunk) = self.body.next().await {
            let chunk = chunk?;
            if buf.len().saturating_add(chunk.len()) > MAX_READ_ALL_TEXT_BYTES {
                return Err(ProviderError::new(
                    ProviderErrorKind::Protocol,
                    format!(
                        "response body exceeded maximum allowed size ({MAX_READ_ALL_TEXT_BYTES} bytes)"
                    ),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Pluggable HTTP transport abstraction (supports real `reqwest`, wire-level
/// recording, and deterministic offline tape replay for RSI evaluations).
#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse>;

    /// Per-request variant invoked by the executor with a dedicated `abort_reason` slot.
    /// Before dropping an in-flight future on timeout or cancellation, the executor writes
    /// the exact abort `ProviderError` into `abort_reason`, allowing concurrent requests on
    /// the same recorder (such as `TapeRecorder`) to attribute each abort to its own entry.
    async fn send_with_abort_reason(
        &self,
        request: HttpRequest,
        _abort_reason: Arc<Mutex<Option<ProviderError>>>,
    ) -> Result<HttpResponse> {
        self.send(request).await
    }
}

/// Production `reqwest` HTTP transport using `native-tls` (Windows Schannel on Windows).
///
/// Configures TCP + HTTP/2 keepalives to prevent NAT/VPN half-open stalls during long reasoning
/// phases, disables automatic HTTP redirects (`redirect::Policy::none()`) so custom auth headers
/// and POST bodies are never forwarded across origins, and supports custom enterprise CA bundles
/// plus transport-level extra headers (redacted in logs/errors).
///
/// When `loopback_only` is enabled or `CORIN_TEST_BLOCK_EXTERNAL_EGRESS` is truthy (`1`/`true`/`yes`),
/// requests are checked for loopback URLs AND routed through a dedicated hardened client that
/// enforces `.no_proxy()`, `redirect::Policy::none()`, and `LoopbackOnlyResolver` — preventing
/// system proxies, injected `with_client` proxy/redirect policies, or DNS rebinding from escaping.
#[derive(Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    loopback_client: Arc<OnceLock<reqwest::Client>>,
    ca_pem: Option<Arc<[u8]>>,
    extra_headers: BTreeMap<String, String>,
    loopback_only: bool,
    uses_custom_client: bool,
}

impl fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestTransport")
            .field("has_custom_ca", &self.ca_pem.is_some())
            .field("extra_headers", &redact_headers(&self.extra_headers))
            .field("loopback_only", &self.loopback_only)
            .field("uses_custom_client", &self.uses_custom_client)
            .finish()
    }
}

impl ReqwestTransport {
    pub fn new() -> Result<Self> {
        let client = build_reqwest_client(None)?;
        Ok(Self {
            client,
            loopback_client: Arc::new(OnceLock::new()),
            ca_pem: None,
            extra_headers: BTreeMap::new(),
            loopback_only: false,
            uses_custom_client: false,
        })
    }

    /// Build a `ReqwestTransport` with one or more custom root CA certificates parsed from PEM
    /// bytes (supporting corporate TLS-inspection proxies and private LLM gateways).
    pub fn with_ca_pem(pem_bytes: &[u8]) -> Result<Self> {
        let client = build_reqwest_client(Some(pem_bytes))?;
        Ok(Self {
            client,
            loopback_client: Arc::new(OnceLock::new()),
            ca_pem: Some(Arc::from(pem_bytes)),
            extra_headers: BTreeMap::new(),
            loopback_only: false,
            uses_custom_client: false,
        })
    }

    /// Build a `ReqwestTransport` loading custom root CA PEM certificate(s) from `path` off the
    /// Tokio worker thread pool via `corin::core::run_blocking_io` (capped at 16 MiB).
    pub async fn from_ca_cert_path(path: impl Into<String>) -> Result<Self> {
        let path_str = path.into();
        let pem_bytes = read_ca_cert_file(&path_str).await?;
        Self::with_ca_pem(&pem_bytes)
    }

    /// Build a `ReqwestTransport` honoring an optional configured CA bundle path or the
    /// `ELFIN_CA_CERT` / `SSL_CERT_FILE` environment fallback.
    pub async fn from_optional_ca_cert_path(configured: Option<&str>) -> Result<Self> {
        match resolve_ca_cert_path(configured) {
            Some(path) => Self::from_ca_cert_path(path).await,
            None => Self::new(),
        }
    }

    pub fn with_client(client: reqwest::Client) -> Self {
        Self {
            client,
            loopback_client: Arc::new(OnceLock::new()),
            ca_pem: None,
            extra_headers: BTreeMap::new(),
            loopback_only: false,
            uses_custom_client: true,
        }
    }

    /// Attach default extra headers applied to all outbound requests unless overridden by
    /// request-level headers (validates names/values and forbids reserved transport & auth headers).
    pub fn with_extra_headers(mut self, headers: BTreeMap<String, String>) -> Result<Self> {
        let mut normalized = BTreeMap::new();
        for (k, v) in headers {
            if is_forbidden_global_extra_header(&k) {
                return Err(ProviderError::new(
                    ProviderErrorKind::Config,
                    format!(
                        "extra header `{k}` cannot overwrite reserved transport or auth header"
                    ),
                ));
            }
            reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                ProviderError::new(
                    ProviderErrorKind::Config,
                    format!("invalid HTTP header name `{k}`"),
                )
            })?;
            reqwest::header::HeaderValue::from_str(&v).map_err(|_| {
                ProviderError::new(
                    ProviderErrorKind::Config,
                    format!("invalid HTTP header value for `{k}`"),
                )
            })?;
            normalized.insert(k.to_ascii_lowercase(), v);
        }
        self.extra_headers = normalized;
        Ok(self)
    }

    /// Force this transport instance to allow only loopback destinations (`127.0.0.0/8`,
    /// `::1`, `::ffff:127.0.0.0/8`, `localhost`) with proxies, redirects, and external DNS disabled.
    pub fn with_loopback_only(mut self, loopback_only: bool) -> Self {
        self.loopback_only = loopback_only;
        self
    }

    fn effective_client(&self, enforce_loopback: bool) -> Result<&reqwest::Client> {
        if !enforce_loopback {
            return Ok(&self.client);
        }
        if let Some(existing) = self.loopback_client.get() {
            return Ok(existing);
        }
        let hardened = build_loopback_hardened_client(self.ca_pem.as_deref())?;
        Ok(self.loopback_client.get_or_init(|| hardened))
    }
}

fn env_blocks_external_egress() -> bool {
    std::env::var("CORIN_TEST_BLOCK_EXTERNAL_EGRESS")
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("yes")
        })
        .unwrap_or(false)
}

/// True iff `url` targets a strictly local loopback host (`127.0.0.0/8`, `::1`,
/// IPv4-mapped loopback `::ffff:127.0.0.0/8`, or `localhost`).
pub(crate) fn is_loopback_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("localhost.") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        let safe_url = redact_url(&request.url);
        let enforce_loopback = self.loopback_only || env_blocks_external_egress();
        let parsed_url = reqwest::Url::parse(&request.url).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::BadRequest,
                format!("invalid HTTP request for {safe_url}: {e}"),
            )
        })?;
        let target_is_loopback = is_loopback_url(&parsed_url);
        if enforce_loopback && !target_is_loopback {
            return Err(ProviderError::new(
                ProviderErrorKind::Network,
                format!(
                    "network egress blocked by loopback-only guard for non-loopback host in {safe_url}"
                ),
            ));
        }
        // Always route loopback destinations through the `.no_proxy()` hardened client when using
        // the default transport so system HTTP proxies (e.g. Windows Clash/VPN) never hijack
        // local mock servers or local inference runtimes (Ollama/vLLM), even when
        // `CORIN_TEST_BLOCK_EXTERNAL_EGRESS` is unset.
        let use_loopback_client =
            enforce_loopback || (!self.uses_custom_client && target_is_loopback);
        let active_client = self.effective_client(use_loopback_client)?;
        let mut builder = active_client.post(parsed_url);
        for (k, v) in &self.extra_headers {
            if !request.headers.keys().any(|rk| rk.eq_ignore_ascii_case(k)) {
                builder = builder.header(k, v);
            }
        }
        for (k, v) in &request.headers {
            builder = builder.header(k, v);
        }
        let built_req = builder.body(request.body).build().map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::BadRequest,
                format!("invalid HTTP request for {safe_url}: {}", e.without_url()),
            )
        })?;
        let resp = active_client.execute(built_req).await.map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Network,
                format!("HTTP request to {safe_url} failed: {}", e.without_url()),
            )
        })?;

        let status = resp.status().as_u16();
        let mut headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(val) = v.to_str() {
                headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
            }
        }
        let stream = resp.bytes_stream().map(move |item| {
            item.map_err(|e| {
                ProviderError::new(
                    ProviderErrorKind::Network,
                    format!(
                        "HTTP response stream from {safe_url} failed: {}",
                        e.without_url()
                    ),
                )
            })
        });
        Ok(HttpResponse {
            status,
            headers,
            body: Box::pin(stream),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedError {
    pub kind: ProviderErrorKind,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Millisecond representation retained for backward compatibility with existing tapes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// Exact nanosecond representation of `retry_after` (takes precedence over `retry_after_ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_nanos: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_code: Option<String>,
}

impl From<&ProviderError> for RecordedError {
    fn from(err: &ProviderError) -> Self {
        Self {
            kind: err.kind.clone(),
            message: err.message.clone(),
            status: err.status,
            retry_after_ms: err
                .retry_after
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            retry_after_nanos: err
                .retry_after
                .and_then(|d| u64::try_from(d.as_nanos()).ok()),
            provider_code: err.provider_code.clone(),
        }
    }
}

impl From<RecordedError> for ProviderError {
    fn from(rec: RecordedError) -> Self {
        let retry_after = rec
            .retry_after_nanos
            .map(Duration::from_nanos)
            .or_else(|| rec.retry_after_ms.map(Duration::from_millis));
        let mut err = ProviderError::new(rec.kind, rec.message)
            .with_retry_after(retry_after)
            .with_provider_code(rec.provider_code);
        if let Some(status) = rec.status {
            err = err.with_status(status);
        }
        err
    }
}

/// A single recorded wire-level HTTP/SSE exchange.
///
/// Request URL, request/response headers, and JSON string leaves inside `request_body` are
/// secret-redacted at recording time. Raw SSE response `chunks` are kept verbatim for lossless
/// deterministic wire replay (and transport send/stream errors are preserved); call
/// [`TapeEntry::redact_for_export`] to scrub response chunks and error strings before exporting
/// or sharing a tape.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TapeEntry {
    pub url: String,
    pub request_headers: BTreeMap<String, String>,
    pub request_body: String,
    pub status: u16,
    pub response_headers: BTreeMap<String, String>,
    /// Raw UTF-8/byte response chunks as delivered on the wire.
    pub chunks: Vec<Vec<u8>>,
    /// Transport error if `send()` failed before receiving HTTP status/headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_error: Option<RecordedError>,
    /// Transport error if the response body stream failed mid-stream after `chunks`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_error: Option<RecordedError>,
}

impl TapeEntry {
    /// Return a scrubbed copy suitable for external export or bug reports: redacts URL,
    /// request/response headers, `request_body` JSON string leaves, response wire `chunks`,
    /// and any recorded error messages via `elfin_ir::redact_secrets_in_text`.
    pub fn redact_for_export(&self) -> Self {
        let scrub_err = |err: &RecordedError| {
            let mut copy = err.clone();
            copy.message = elfin_ir::redact_secrets_in_text(&copy.message);
            copy
        };
        Self {
            url: redact_url(&self.url),
            request_headers: redact_headers(&self.request_headers),
            request_body: redact_request_body(&self.request_body),
            status: self.status,
            response_headers: redact_headers(&self.response_headers),
            chunks: self
                .chunks
                .iter()
                .map(|c| {
                    let text = String::from_utf8_lossy(c);
                    elfin_ir::redact_secrets_in_text(&text).into_bytes()
                })
                .collect(),
            send_error: self.send_error.as_ref().map(scrub_err),
            stream_error: self.stream_error.as_ref().map(scrub_err),
        }
    }
}

pub(crate) use elfin_ir::redact::{redact_headers, redact_url};

fn redact_json_string_leaves(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => {
            *s = elfin_ir::redact_secrets_in_text(s);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_string_leaves(item);
            }
        }
        serde_json::Value::Object(map) => {
            for value in map.values_mut() {
                redact_json_string_leaves(value);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn redact_request_body(raw: &str) -> String {
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(raw) {
        redact_json_string_leaves(&mut parsed);
        if let Ok(serialized) = serde_json::to_string(&parsed) {
            return serialized;
        }
    }
    elfin_ir::redact_secrets_in_text(raw)
}

/// Default maximum response bytes recorded per `TapeEntry` (64 MiB) to prevent OOM on
/// unbounded heartbeat/comment floods.
pub const DEFAULT_MAX_TAPE_ENTRY_BYTES: usize = 64 * 1024 * 1024;

/// Wraps any `HttpTransport` and records secret-redacted URLs, headers, and `request_body`
/// JSON string leaves alongside verbatim wire response byte chunks and transport failures for
/// debugging or deterministic replay.
pub struct TapeRecorder {
    inner: Arc<dyn HttpTransport>,
    entries: Arc<Mutex<Vec<TapeEntry>>>,
    max_entry_bytes: usize,
    max_entries: Option<usize>,
}

impl TapeRecorder {
    pub fn new(inner: Arc<dyn HttpTransport>) -> Self {
        Self {
            inner,
            entries: Arc::new(Mutex::new(Vec::new())),
            max_entry_bytes: DEFAULT_MAX_TAPE_ENTRY_BYTES,
            max_entries: None,
        }
    }

    pub fn with_max_entry_bytes(mut self, max_entry_bytes: usize) -> Self {
        self.max_entry_bytes = max_entry_bytes;
        self
    }

    /// Cap the maximum number of `TapeEntry` records retained by this recorder. Once reached,
    /// subsequent requests pass through to the inner transport without growing recorded memory.
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = Some(max_entries);
        self
    }

    pub fn entries(&self) -> Vec<TapeEntry> {
        self.entries.lock().clone()
    }
}

#[async_trait]
impl HttpTransport for TapeRecorder {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.send_with_abort_reason(request, Arc::new(Mutex::new(None)))
            .await
    }

    async fn send_with_abort_reason(
        &self,
        request: HttpRequest,
        abort_reason: Arc<Mutex<Option<ProviderError>>>,
    ) -> Result<HttpResponse> {
        let entry_idx = {
            let mut guard = self.entries.lock();
            if self.max_entries.is_some_and(|cap| guard.len() >= cap) {
                None
            } else {
                let idx = guard.len();
                let raw_body = String::from_utf8_lossy(&request.body);
                guard.push(TapeEntry {
                    url: redact_url(&request.url),
                    request_headers: redact_headers(&request.headers),
                    request_body: redact_request_body(&raw_body),
                    status: 0,
                    response_headers: BTreeMap::new(),
                    chunks: Vec::new(),
                    send_error: None,
                    stream_error: None,
                });
                Some(idx)
            }
        };

        let Some(entry_idx) = entry_idx else {
            return self
                .inner
                .send_with_abort_reason(request, abort_reason)
                .await;
        };

        // Ensure that if this future is dropped before response headers arrive, this request's
        // tape entry records the exact per-request `abort_reason` populated by the executor
        // (or falls back to `Cancelled` when dropped for an unknown reason).
        struct SendAbortGuard {
            entries: Arc<Mutex<Vec<TapeEntry>>>,
            abort_reason: Arc<Mutex<Option<ProviderError>>>,
            idx: usize,
            completed: bool,
        }
        impl Drop for SendAbortGuard {
            fn drop(&mut self) {
                if !self.completed {
                    let reason = self.abort_reason.lock().clone().unwrap_or_else(|| {
                        ProviderError::new(
                            ProviderErrorKind::Cancelled,
                            "recorded request aborted before response headers arrived",
                        )
                    });
                    let mut guard = self.entries.lock();
                    if let Some(entry) = guard.get_mut(self.idx) {
                        if entry.status == 0 && entry.send_error.is_none() {
                            entry.send_error = Some(RecordedError::from(&reason));
                        }
                    }
                }
            }
        }
        let mut abort_guard = SendAbortGuard {
            entries: Arc::clone(&self.entries),
            abort_reason: Arc::clone(&abort_reason),
            idx: entry_idx,
            completed: false,
        };

        let resp = match self
            .inner
            .send_with_abort_reason(request, Arc::clone(&abort_reason))
            .await
        {
            Ok(resp) => {
                abort_guard.completed = true;
                resp
            }
            Err(err) => {
                abort_guard.completed = true;
                let mut guard = self.entries.lock();
                if let Some(entry) = guard.get_mut(entry_idx) {
                    entry.send_error = Some(RecordedError::from(&err));
                }
                return Err(err);
            }
        };

        {
            let mut guard = self.entries.lock();
            if let Some(entry) = guard.get_mut(entry_idx) {
                entry.status = resp.status;
                entry.response_headers = redact_headers(&resp.headers);
            }
        }

        // Wrap the response body stream so post-header timeouts/cancellations recorded in
        // `abort_reason` before the executor drops the body are persisted as `stream_error`
        // (while normal early drop after `[DONE]` leaves `abort_reason == None` and records
        // no synthetic error).
        struct RecordingBodyStream {
            inner: ByteStream,
            entries: Arc<Mutex<Vec<TapeEntry>>>,
            abort_reason: Arc<Mutex<Option<ProviderError>>>,
            entry_idx: usize,
            recorded_bytes: usize,
            max_entry_bytes: usize,
            finished: bool,
        }

        impl Stream for RecordingBodyStream {
            type Item = Result<Bytes>;

            fn poll_next(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<Option<Self::Item>> {
                let this = self.as_mut().get_mut();
                if this.finished {
                    return Poll::Ready(None);
                }
                match this.inner.as_mut().poll_next(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(None) => {
                        this.finished = true;
                        Poll::Ready(None)
                    }
                    Poll::Ready(Some(item)) => {
                        let mut guard = this.entries.lock();
                        match item {
                            Ok(bytes) => {
                                if this.recorded_bytes.saturating_add(bytes.len())
                                    > this.max_entry_bytes
                                {
                                    let err = ProviderError::new(
                                        ProviderErrorKind::Protocol,
                                        format!(
                                            "tape recording exceeded maximum allowed entry size of {} bytes",
                                            this.max_entry_bytes
                                        ),
                                    );
                                    this.finished = true;
                                    if let Some(entry) = guard.get_mut(this.entry_idx) {
                                        entry.stream_error = Some(RecordedError::from(&err));
                                    }
                                    return Poll::Ready(Some(Err(err)));
                                }
                                this.recorded_bytes += bytes.len();
                                if let Some(entry) = guard.get_mut(this.entry_idx) {
                                    entry.chunks.push(bytes.to_vec());
                                }
                                Poll::Ready(Some(Ok(bytes)))
                            }
                            Err(err) => {
                                this.finished = true;
                                if let Some(entry) = guard.get_mut(this.entry_idx) {
                                    entry.stream_error = Some(RecordedError::from(&err));
                                }
                                Poll::Ready(Some(Err(err)))
                            }
                        }
                    }
                }
            }
        }

        impl Drop for RecordingBodyStream {
            fn drop(&mut self) {
                if self.finished {
                    return;
                }
                let maybe_reason = self.abort_reason.lock().clone();
                if let Some(reason) = maybe_reason {
                    let mut guard = self.entries.lock();
                    if let Some(entry) = guard.get_mut(self.entry_idx) {
                        if entry.stream_error.is_none() {
                            entry.stream_error = Some(RecordedError::from(&reason));
                        }
                    }
                }
            }
        }

        let recording_stream = RecordingBodyStream {
            inner: resp.body,
            entries: Arc::clone(&self.entries),
            abort_reason,
            entry_idx,
            recorded_bytes: 0,
            max_entry_bytes: self.max_entry_bytes,
            finished: false,
        };

        Ok(HttpResponse {
            status: resp.status,
            headers: resp.headers,
            body: Box::pin(recording_stream),
        })
    }
}

pub type CapturedRequest = (String, BTreeMap<String, String>, String);

/// Offline deterministic transport that replays recorded `TapeEntry` responses in FIFO order,
/// including recorded `send_error` and mid-stream `stream_error`.
pub struct TapeReplayTransport {
    queue: Mutex<VecDeque<TapeEntry>>,
    recorded_requests: Mutex<Vec<CapturedRequest>>,
}

impl TapeReplayTransport {
    pub fn new(entries: impl IntoIterator<Item = TapeEntry>) -> Self {
        Self {
            queue: Mutex::new(entries.into_iter().collect()),
            recorded_requests: Mutex::new(Vec::new()),
        }
    }

    pub fn captured_requests(&self) -> Vec<CapturedRequest> {
        self.recorded_requests.lock().clone()
    }
}

#[async_trait]
impl HttpTransport for TapeReplayTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.recorded_requests.lock().push((
            redact_url(&request.url),
            redact_headers(&request.headers),
            String::from_utf8_lossy(&request.body).into_owned(),
        ));
        let entry = self.queue.lock().pop_front().ok_or_else(|| {
            ProviderError::new(
                ProviderErrorKind::Protocol,
                "TapeReplayTransport exhausted: no more recorded responses",
            )
        })?;
        if let Some(send_err) = entry.send_error {
            return Err(send_err.into());
        }
        if entry.status == 0 {
            return Err(ProviderError::new(
                ProviderErrorKind::Protocol,
                "recorded tape entry has status 0 (request did not complete before headers)",
            ));
        }
        let mut items: Vec<Result<Bytes>> = entry
            .chunks
            .into_iter()
            .map(|c| Ok(Bytes::from(c)))
            .collect();
        if let Some(stream_err) = entry.stream_error {
            items.push(Err(stream_err.into()));
        }
        Ok(HttpResponse {
            status: entry.status,
            headers: entry.response_headers,
            body: Box::pin(futures_util::stream::iter(items)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_url_classifier_allows_local_and_blocks_external() {
        for allowed in [
            "http://127.0.0.1:8080/v1/chat/completions",
            "http://127.255.1.2/v1",
            "http://[::1]:8080/v1",
            "http://[::ffff:127.0.0.1]:8080/v1",
            "http://localhost:3000/v1",
            "http://LOCALHOST./v1",
        ] {
            let url = reqwest::Url::parse(allowed).unwrap();
            assert!(is_loopback_url(&url), "expected loopback for {allowed}");
        }
        for blocked in [
            "https://api.openai.com/v1/chat/completions",
            "http://203.0.113.1/v1",
            "http://0.0.0.0:8080/v1",
            "http://[::]:8080/v1",
            "http://localhost.evil.com/v1",
            "http://169.254.169.254/latest/meta-data",
        ] {
            let url = reqwest::Url::parse(blocked).unwrap();
            assert!(
                !is_loopback_url(&url),
                "expected non-loopback for {blocked}"
            );
        }
    }

    #[tokio::test]
    async fn s7_tape_recorder_and_replay_recover_from_poisoned_locks() {
        struct SimpleTransport;
        #[async_trait]
        impl HttpTransport for SimpleTransport {
            async fn send(&self, _req: HttpRequest) -> Result<HttpResponse> {
                Ok(HttpResponse {
                    status: 200,
                    headers: BTreeMap::from([(
                        "content-type".to_string(),
                        "text/event-stream".to_string(),
                    )]),
                    body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                        b"data: [DONE]\n\n",
                    ))])),
                })
            }
        }

        // Panic while holding TapeRecorder::entries and abort_reason mutexes.
        let recorder = TapeRecorder::new(Arc::new(SimpleTransport));
        let entries_arc = Arc::clone(&recorder.entries);
        assert!(std::thread::spawn(move || {
            let _g = entries_arc.lock();
            panic!("poison entries");
        })
        .join()
        .is_err());

        let abort_reason = Arc::new(Mutex::new(None::<ProviderError>));
        let abort_arc = Arc::clone(&abort_reason);
        assert!(std::thread::spawn(move || {
            let _g = abort_arc.lock();
            panic!("poison abort_reason");
        })
        .join()
        .is_err());

        let mut resp = recorder
            .send_with_abort_reason(
                HttpRequest {
                    url: "http://127.0.0.1/v1".to_string(),
                    headers: BTreeMap::new(),
                    body: Bytes::from_static(b"{}"),
                },
                abort_reason,
            )
            .await
            .unwrap();
        while resp.body.next().await.is_some() {}
        let recorded = recorder.entries();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].status, 200);

        // Panic while holding TapeReplayTransport queue and recorded_requests mutexes.
        let replay = Arc::new(TapeReplayTransport::new(recorded));
        let r1 = Arc::clone(&replay);
        assert!(std::thread::spawn(move || {
            let _g = r1.queue.lock();
            panic!("poison replay queue");
        })
        .join()
        .is_err());
        let r2 = Arc::clone(&replay);
        assert!(std::thread::spawn(move || {
            let _g = r2.recorded_requests.lock();
            panic!("poison replay recorded_requests");
        })
        .join()
        .is_err());

        let replayed = replay
            .send(HttpRequest {
                url: "http://127.0.0.1/v1".to_string(),
                headers: BTreeMap::new(),
                body: Bytes::from_static(b"{}"),
            })
            .await
            .unwrap();
        assert_eq!(replayed.status, 200);
        assert_eq!(replay.captured_requests().len(), 1);
    }

    #[tokio::test]
    async fn default_reqwest_transport_routes_loopback_via_no_proxy_client() {
        let transport = ReqwestTransport::new().expect("default transport");
        assert!(transport.loopback_client.get().is_none());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });
        let resp = transport
            .send(HttpRequest {
                url: format!("http://{addr}/v1"),
                headers: BTreeMap::new(),
                body: Bytes::from_static(b"{}"),
            })
            .await
            .expect("loopback request should bypass proxy via loopback_client");
        assert_eq!(resp.status, 200);
        assert!(
            transport.loopback_client.get().is_some(),
            "loopback request must initialize and route through the no-proxy loopback_client"
        );
        let _ = server.await;
    }
}
