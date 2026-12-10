use crate::error::{ProviderError, ProviderErrorKind, Result};
use async_trait::async_trait;
use bytes::Bytes;
use corin::core::sync::Mutex;
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes>> + Send>>;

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

    /// Parse RFC 9110 `Retry-After` header (either delay-seconds or IMF-fixdate HTTP-date).
    pub fn retry_after(&self) -> Option<Duration> {
        let raw = self.header("retry-after")?.trim();
        parse_retry_after(raw, SystemTime::now())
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

/// Parse RFC 9110 §10.2.3 `Retry-After` value (delay-seconds or IMF-fixdate HTTP-date).
pub fn parse_retry_after(raw: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = raw.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    if let Ok(secs_f) = trimmed.parse::<f64>() {
        return Duration::try_from_secs_f64(secs_f).ok();
    }
    let target = parse_http_date(trimmed)?;
    target.duration_since(now).ok()
}

/// Parse IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`, RFC 9110 §5.6.7) into `SystemTime`.
fn parse_http_date(s: &str) -> Option<SystemTime> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    if !matches!(
        parts[0],
        "Mon," | "Tue," | "Wed," | "Thu," | "Fri," | "Sat," | "Sun,"
    ) {
        return None;
    }
    if parts[1].len() != 2 || !parts[1].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if parts[3].len() != 4 || !parts[3].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month: i64 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3
        || hms
            .iter()
            .any(|seg| seg.len() != 2 || !seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let hour: i64 = hms[0].parse().ok()?;
    let min: i64 = hms[1].parse().ok()?;
    let sec: i64 = hms[2].parse().ok()?;
    let max_day = days_in_month(year, month)?;
    if !(1..=max_day).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(min.checked_mul(60)?)?
        .checked_add(sec)?;
    let secs_u64 = u64::try_from(total_secs).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs_u64))
}

fn days_in_month(year: i64, month: i64) -> Option<i64> {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap { 29 } else { 28 }),
        _ => None,
    }
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01 (checked arithmetic).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let m = month;
    let doy = (153i64.checked_mul(if m > 2 { m - 3 } else { m + 9 })? + 2) / 5 + day - 1;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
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

/// DNS resolver used in loopback-only mode: resolves `localhost` directly to `[127.0.0.1, ::1]`
/// without touching OS DNS or `/etc/hosts`, allows loopback IP literals, and blocks all other hosts.
struct LoopbackOnlyResolver;

impl reqwest::dns::Resolve for LoopbackOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("localhost.") {
                let addrs = vec![
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0)),
                ];
                return Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs);
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                let is_loopback = match ip {
                    IpAddr::V4(v4) => v4.is_loopback(),
                    IpAddr::V6(v6) => {
                        v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
                    }
                };
                if is_loopback {
                    return Ok(
                        Box::new(std::iter::once(SocketAddr::new(ip, 0))) as reqwest::dns::Addrs
                    );
                }
            }
            Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("loopback-only DNS resolver blocked non-loopback host `{host}`"),
            )) as Box<dyn std::error::Error + Send + Sync>)
        })
    }
}

fn build_loopback_hardened_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(LoopbackOnlyResolver))
        .build()
        .map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("failed to build loopback-only reqwest client: {e}"),
            )
        })
}

/// Production `reqwest` HTTP transport using `native-tls` (Windows Schannel on Windows).
///
/// Disables automatic HTTP redirects (`redirect::Policy::none()`) so custom auth headers
/// (`x-api-key`, `authorization`, etc.) and POST bodies are never forwarded across origins.
///
/// When `loopback_only` is enabled or `CORIN_TEST_BLOCK_EXTERNAL_EGRESS` is truthy (`1`/`true`/`yes`),
/// requests are checked for loopback URLs AND routed through a dedicated hardened client that
/// enforces `.no_proxy()`, `redirect::Policy::none()`, and `LoopbackOnlyResolver` — preventing
/// system proxies, injected `with_client` proxy/redirect policies, or DNS rebinding from escaping.
#[derive(Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    loopback_client: Arc<OnceLock<reqwest::Client>>,
    loopback_only: bool,
    uses_custom_client: bool,
}

impl ReqwestTransport {
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                ProviderError::new(
                    ProviderErrorKind::Config,
                    format!("failed to build reqwest client: {e}"),
                )
            })?;
        Ok(Self {
            client,
            loopback_client: Arc::new(OnceLock::new()),
            loopback_only: false,
            uses_custom_client: false,
        })
    }

    pub fn with_client(client: reqwest::Client) -> Self {
        Self {
            client,
            loopback_client: Arc::new(OnceLock::new()),
            loopback_only: false,
            uses_custom_client: true,
        }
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
        let hardened = build_loopback_hardened_client()?;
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

/// A single recorded wire-level HTTP/SSE exchange (request & response secrets redacted,
/// transport send/stream errors preserved for faithful replay).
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

pub(crate) use elfin_ir::redact::{redact_headers, redact_url};

/// Default maximum response bytes recorded per `TapeEntry` (64 MiB) to prevent OOM on
/// unbounded heartbeat/comment floods.
pub const DEFAULT_MAX_TAPE_ENTRY_BYTES: usize = 64 * 1024 * 1024;

/// Wraps any `HttpTransport` and records exact request payloads, redacted headers,
/// raw response byte chunks, and transport failures for debugging or deterministic replay.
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
                guard.push(TapeEntry {
                    url: redact_url(&request.url),
                    request_headers: redact_headers(&request.headers),
                    request_body: String::from_utf8_lossy(&request.body).into_owned(),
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
