//! Hardened HTTP/1.1 local-DNS IP-pinned proxy tunnel helpers (`proxy_dns = "local"`).
//!
//! Extracted as a leaf helper module under `elfin-web` to keep `egress.rs` focused and ensure:
//! - Strict CRLF / NUL / forbidden framing header validation BEFORE opening a proxy socket;
//! - Bounded timeouts on TCP connect, TLS handshakes, and `CONNECT` tunnel setup;
//! - RFC 9110 / RFC 9112 compliant HTTP/1.1 request/response framing via `hyper::client::conn::http1`
//!   (interim `1xx` handling, duplicate/conflicting `Content-Length` rejection, bounded header and
//!   chunked framing) driven inline on the current task without spawning detached background tasks;
//! - Strictly bounded response bodies (`http_body_util::Limited` with `BODY_LIMIT`).

use crate::error::{WebError, WebResult};
use crate::gzip::{gunzip_bounded, BODY_LIMIT};
use bytes::Bytes;
use corin::core::{run_blocking_io, CancelToken};
use futures_util::FutureExt;
use http::header::{
    HeaderName, HeaderValue, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST,
    LOCATION, RETRY_AFTER, TRANSFER_ENCODING, USER_AGENT as HDR_USER_AGENT,
};
use http::{Method, Request, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use url::Url;

pub(crate) const USER_AGENT: &str = "Elfin-Web/1.0";

const MAX_HEADER_TOTAL_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_HEADERS: usize = 128;
const MAX_CHUNK_FRAMING_SLACK_BYTES: usize = 4096;
const MAX_CHUNK_READ_SLICE_BYTES: usize = 2048;
const MAX_CHUNK_FRAME_OVERHEAD_ALLOWANCE: usize = 32;

pub(crate) struct PinnedProxyCall<'a> {
    pub proxy_host: &'a str,
    pub proxy_port: u16,
    pub proxy_is_https: bool,
    pub target_addr: SocketAddr,
    pub target_is_https: bool,
    pub logical_host: &'a str,
    pub target_port: u16,
    pub parsed_target: &'a Url,
    pub method: &'a str,
    pub headers: &'a BTreeMap<String, String>,
    pub body: Option<&'a [u8]>,
    pub operation_timeout: Duration,
    pub decompress_gzip: bool,
    pub allow_redirect_status: bool,
    pub extra_ca_pems: &'a [Vec<u8>],
    pub connect_timeout: Duration,
    pub cancel: &'a CancelToken,
}

pub(crate) struct Http1ProxyResponse {
    pub status: u16,
    pub content_type: String,
    pub location: Option<String>,
    pub retry_after: Option<String>,
    pub body: Vec<u8>,
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// Shared byte-budget state for [`WireAccountingStream`], bounding total wire bytes read during
/// header parsing and preventing zero-payload chunked-framing DoS (e.g. unbounded leading zeros
/// or chunk extensions that `hyper`'s chunked decoder skips without yielding body frames).
struct WireBudget {
    bytes_read: AtomicUsize,
    read_limit: AtomicUsize,
    slice_reads: AtomicBool,
}

impl WireBudget {
    fn new_for_headers() -> Arc<Self> {
        Arc::new(Self {
            bytes_read: AtomicUsize::new(0),
            read_limit: AtomicUsize::new(MAX_HEADER_TOTAL_BYTES + MAX_CHUNK_FRAMING_SLACK_BYTES),
            slice_reads: AtomicBool::new(true),
        })
    }

    fn bytes_read(&self) -> usize {
        self.bytes_read.load(Ordering::Acquire)
    }

    fn set_body_budget(&self, extra_bytes: usize, slice_reads: bool) {
        let now = self.bytes_read();
        self.read_limit
            .store(now.saturating_add(extra_bytes), Ordering::Release);
        self.slice_reads.store(slice_reads, Ordering::Release);
    }

    fn set_absolute_limit(&self, limit: usize, slice_reads: bool) {
        self.read_limit.store(limit, Ordering::Release);
        self.slice_reads.store(slice_reads, Ordering::Release);
    }

    fn is_exhausted(&self) -> bool {
        self.bytes_read.load(Ordering::Acquire) >= self.read_limit.load(Ordering::Acquire)
    }

    fn grant_chunk_payload(&self, payload_len: usize, hard_cap: usize) {
        let delta = payload_len.saturating_add(MAX_CHUNK_FRAME_OVERHEAD_ALLOWANCE);
        let _ = self
            .read_limit
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_add(delta).min(hard_cap))
            });
    }
}

struct WireAccountingStream {
    inner: Box<dyn AsyncReadWrite>,
    budget: Arc<WireBudget>,
}

impl AsyncRead for WireAccountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let read = self.budget.bytes_read.load(Ordering::Acquire);
        let limit = self.budget.read_limit.load(Ordering::Acquire);
        let remaining_budget = limit.saturating_sub(read);
        if remaining_budget == 0 {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP/1.1 wire framing limit exceeded",
            )));
        }
        let max_slice = if self.budget.slice_reads.load(Ordering::Acquire) {
            remaining_budget.min(MAX_CHUNK_READ_SLICE_BYTES)
        } else {
            remaining_budget
        };
        let cap = buf.remaining().min(max_slice);
        let slice = buf.initialize_unfilled_to(cap);
        let mut sub = ReadBuf::new(slice);
        match Pin::new(&mut *self.inner).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                let n = sub.filled().len();
                buf.advance(n);
                self.budget.bytes_read.fetch_add(n, Ordering::AcqRel);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WireAccountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

const MAX_PARSED_RETRY_AFTER_MS: u64 = 300_000;

// Count Gregorian days from the start of year 1. Parse only IMF-fixdate.
fn http_date_seconds(raw: &str) -> Option<i64> {
    if !raw.is_ascii()
        || raw.len() != 29
        || !matches!(
            &raw[..3],
            "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
        )
        || &raw[3..5] != ", "
        || &raw[7..8] != " "
        || &raw[11..12] != " "
        || &raw[16..17] != " "
        || &raw[19..20] != ":"
        || &raw[22..23] != ":"
        || &raw[25..] != " GMT"
    {
        return None;
    }
    let number = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse::<i64>().ok())
            .flatten()
    };
    let day = number(&raw[5..7])?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == &raw[8..11])?;
    let year = number(&raw[12..16])?;
    let (h, m, s) = (
        number(&raw[17..19])?,
        number(&raw[20..22])?,
        number(&raw[23..25])?,
    );
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        28 + i64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year == 0 || day == 0 || day > lengths[month] || h > 23 || m > 59 || s > 59 {
        return None;
    }
    let before = |y: i64| 365 * y + y / 4 - y / 100 + y / 400;
    let days = before(year - 1) - before(1969) + lengths[..month].iter().sum::<i64>() + day - 1;
    Some(days * 86400 + h * 3600 + m * 60 + s)
}

// Integer decimal arithmetic avoids rounding up an exact millisecond or losing a tiny fraction.
fn retry_parts(header: &str, now: i64) -> Option<(u64, u64)> {
    let raw = header.trim();
    if raw.contains(',') {
        return Some((http_date_seconds(raw)?.saturating_sub(now).max(0) as u64, 0));
    }
    let (whole, frac) = match raw.split_once('.') {
        Some((_, "")) => return None,
        Some(parts) => parts,
        None => (raw, ""),
    };
    if (whole.is_empty() && frac.is_empty())
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let secs = whole.bytes().fold(0u64, |n, d| {
        n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
    });
    let mut ms = 0;
    for (i, d) in frac.bytes().enumerate() {
        if i < 3 {
            ms += u64::from(d - b'0') * [100, 10, 1][i]
        } else if d != b'0' {
            ms += 1;
            break;
        }
    }
    Some((secs, ms))
}
pub(crate) fn parse_retry_after_secs(header: &str, now_unix_secs: i64) -> Option<u64> {
    retry_parts(header, now_unix_secs).map(|(s, ms)| s.saturating_add(u64::from(ms > 0)))
}
pub(crate) fn parse_retry_after_ms(header: &str, now_unix_secs: i64) -> Option<u64> {
    retry_parts(header, now_unix_secs).map(|(s, ms)| {
        s.saturating_mul(1000)
            .saturating_add(ms)
            .min(MAX_PARSED_RETRY_AFTER_MS)
    })
}

pub(crate) fn check_status_with_retry_after(
    status: u16,
    retry_after: Option<&str>,
) -> WebResult<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let code = if status >= 500 {
        "http_5xx"
    } else if status >= 400 {
        "http_4xx"
    } else {
        "redirect_not_allowed"
    };
    let retryable = matches!(status, 408 | 429) || (500..=599).contains(&status);
    let mut err = WebError::new(code)
        .with_status(status)
        .with_retryable(retryable);
    if let Some(header) = retry_after.filter(|_| retryable) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if let Some(secs) = parse_retry_after_secs(header, now) {
            let what = if status == 429 {
                "Rate limited"
            } else {
                "Service unavailable"
            };
            err = err
                .with_retry_after_ms(parse_retry_after_ms(header, now))
                .with_hint(format!(
                    "{what} (HTTP {status}); server requested retry after {secs}s"
                ));
        }
    }
    Err(err)
}

fn is_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn validate_and_parse_headers(
    headers: &BTreeMap<String, String>,
) -> WebResult<Vec<(HeaderName, HeaderValue)>> {
    let mut parsed = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        if k.is_empty() || !k.bytes().all(is_http_token_byte) {
            return Err(WebError::new("invalid_header").with_hint("invalid HTTP header name"));
        }
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "proxy-connection"
        ) {
            return Err(WebError::new("invalid_header")
                .with_hint("forbidden HTTP/1.1 framing header override"));
        }
        if v.bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(WebError::new("invalid_header")
                .with_hint("HTTP header value contains forbidden control or CRLF bytes"));
        }
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| WebError::new("invalid_header").with_hint("invalid HTTP header name"))?;
        let val = HeaderValue::from_str(v)
            .map_err(|_| WebError::new("invalid_header").with_hint("invalid HTTP header value"))?;
        parsed.push((name, val));
    }
    Ok(parsed)
}

fn format_host_header(host: &str, port: u16, is_https: bool) -> String {
    let default_port = if is_https { 443 } else { 80 };
    let base = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        base
    } else {
        format!("{base}:{port}")
    }
}

fn build_tls_connector(extra_ca_pems: &[Vec<u8>]) -> WebResult<tokio_native_tls::TlsConnector> {
    let mut builder = native_tls::TlsConnector::builder();
    for pem in extra_ca_pems {
        let cert = native_tls::Certificate::from_pem(pem)
            .map_err(|_| WebError::config("Invalid CA certificate PEM"))?;
        builder.add_root_certificate(cert);
    }
    let inner = builder
        .build()
        .map_err(|_| WebError::new("connection_failed"))?;
    Ok(tokio_native_tls::TlsConnector::from(inner))
}

pub(crate) async fn send_http1_over_pinned_proxy(
    call: PinnedProxyCall<'_>,
) -> Result<Http1ProxyResponse, (WebError, bool)> {
    // Validate caller-supplied headers and method BEFORE opening any proxy socket so
    // CRLF/smuggling inputs fail closed locally with zero bytes sent on the wire.
    let validated_headers = validate_and_parse_headers(call.headers).map_err(|e| (e, false))?;
    if call.method.is_empty() || !call.method.bytes().all(is_http_token_byte) {
        return Err((WebError::new("invalid_header"), false));
    }
    let method = Method::from_bytes(call.method.as_bytes())
        .map_err(|_| (WebError::new("invalid_header"), false))?;
    let host_header = format_host_header(call.logical_host, call.target_port, call.target_is_https);
    let host_header_val = HeaderValue::from_str(&host_header)
        .map_err(|_| (WebError::new("invalid_header"), false))?;

    let path_and_query = match call.parsed_target.query() {
        Some(q) => format!("{}?{q}", call.parsed_target.path()),
        None => call.parsed_target.path().to_string(),
    };
    let request_target = if call.target_is_https {
        path_and_query
    } else {
        format!("http://{}{}", call.target_addr, path_and_query)
    };
    let uri: Uri = request_target
        .parse()
        .map_err(|_| (WebError::new("invalid_url"), false))?;

    let tcp = tokio::select! {
        biased;
        _ = call.cancel.cancelled() => return Err((WebError::cancelled("proxy connect cancelled"), false)),
        res = tokio::time::timeout(call.connect_timeout, TcpStream::connect((call.proxy_host, call.proxy_port))) => {
            match res {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) | Err(_) => return Err((WebError::new("connection_failed").with_retryable(true), true)),
            }
        }
    };
    let mut proxy_stream: Box<dyn AsyncReadWrite> = if call.proxy_is_https {
        let tls = build_tls_connector(call.extra_ca_pems).map_err(|e| (e, false))?;
        let s = tokio::select! {
            biased;
            _ = call.cancel.cancelled() => return Err((WebError::cancelled("proxy TLS cancelled"), false)),
            res = tokio::time::timeout(call.connect_timeout, tls.connect(call.proxy_host, tcp)) => {
                match res {
                    Ok(Ok(s)) => s,
                    Ok(Err(_)) => return Err((WebError::new("connection_failed").with_retryable(false), false)),
                    Err(_) => return Err((WebError::new("connection_failed").with_retryable(true), true)),
                }
            }
        };
        Box::new(s)
    } else {
        Box::new(tcp)
    };

    let stream: Box<dyn AsyncReadWrite> = if call.target_is_https {
        let connect_req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nProxy-Connection: close\r\n\r\n",
            call.target_addr, call.target_addr
        );
        let handshake = async {
            proxy_stream
                .write_all(connect_req.as_bytes())
                .await
                .map_err(|_| {
                    (
                        WebError::new("connection_failed").with_retryable(true),
                        true,
                    )
                })?;
            proxy_stream.flush().await.map_err(|_| {
                (
                    WebError::new("connection_failed").with_retryable(true),
                    true,
                )
            })?;
            read_connect_status(&mut proxy_stream, call.cancel).await
        };
        let connect_status = tokio::select! {
            biased;
            _ = call.cancel.cancelled() => return Err((WebError::cancelled("proxy handshake cancelled"), false)),
            res = tokio::time::timeout(call.connect_timeout, handshake) => match res {
                Ok(Ok(status)) => status,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err((WebError::new("connection_failed").with_retryable(true), true)),
            }
        };
        if !(200..300).contains(&connect_status) {
            return Err((
                WebError::new("connection_failed").with_retryable(false),
                false,
            ));
        }
        let tls = build_tls_connector(call.extra_ca_pems).map_err(|e| (e, false))?;
        let inner_tls = tokio::select! {
            biased;
            _ = call.cancel.cancelled() => return Err((WebError::cancelled("target TLS cancelled"), false)),
            res = tokio::time::timeout(call.connect_timeout, tls.connect(call.logical_host, proxy_stream)) => {
                match res {
                    Ok(Ok(s)) => s,
                    Ok(Err(_)) => return Err((WebError::new("connection_failed").with_retryable(false), false)),
                    Err(_) => return Err((WebError::new("connection_failed").with_retryable(true), true)),
                }
            }
        };
        Box::new(inner_tls)
    } else {
        proxy_stream
    };

    let mut req_builder = Request::builder()
        .method(method)
        .uri(uri)
        .version(Version::HTTP_11)
        .header(HOST, host_header_val)
        .header(HDR_USER_AGENT, HeaderValue::from_static(USER_AGENT))
        .header(CONNECTION, HeaderValue::from_static("close"));
    for (name, val) in validated_headers {
        req_builder = req_builder.header(name, val);
    }
    let req_body = match call.body {
        Some(bytes) => Full::new(Bytes::copy_from_slice(bytes)),
        None => Full::new(Bytes::new()),
    };
    let req = req_builder
        .body(req_body)
        .map_err(|_| (WebError::new("invalid_header"), false))?;

    let io_fut = execute_hyper_http1_exchange(
        stream,
        req,
        call.decompress_gzip,
        call.allow_redirect_status,
        call.cancel,
    );

    tokio::select! {
        biased;
        _ = call.cancel.cancelled() => Err((WebError::cancelled("web request cancelled"), false)),
        res = tokio::time::timeout(call.operation_timeout, io_fut) => match res {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) => Err((err, false)),
            Err(_) => Err((WebError::new("connection_failed").with_retryable(true), false)),
        }
    }
}

async fn execute_hyper_http1_exchange(
    stream: Box<dyn AsyncReadWrite>,
    req: Request<Full<Bytes>>,
    decompress_gzip: bool,
    allow_redirect_status: bool,
    cancel: &CancelToken,
) -> WebResult<Http1ProxyResponse> {
    let budget = WireBudget::new_for_headers();
    let io = TokioIo::new(WireAccountingStream {
        inner: stream,
        budget: Arc::clone(&budget),
    });
    let (mut sender, conn) = http1::Builder::new()
        .title_case_headers(true)
        .max_buf_size(MAX_HEADER_TOTAL_BYTES)
        .max_header_size(MAX_HEADER_TOTAL_BYTES)
        .max_headers(MAX_RESPONSE_HEADERS)
        .handshake(io)
        .await
        .map_err(|err| map_hyper_err(&err))?;

    // Drive hyper's HTTP/1.1 connection state machine inline on the current task (no `tokio::spawn`)
    // so timeouts and cancellation drop the socket deterministically.
    tokio::pin!(conn);
    let mut conn_done = false;
    let send_fut = sender.send_request(req);
    tokio::pin!(send_fut);
    let resp = loop {
        tokio::select! {
            biased;
            res = &mut send_fut => break res.map_err(|err| map_hyper_err(&err))?,
            conn_res = &mut conn, if !conn_done => {
                conn_done = true;
                if let Err(err) = conn_res {
                    return Err(map_hyper_err(&err));
                }
            }
        }
    };

    let status = resp.status().as_u16();
    let content_type = header_str(resp.headers(), &CONTENT_TYPE)
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let location = header_str(resp.headers(), &LOCATION);
    let retry_after = header_str(resp.headers(), &RETRY_AFTER);

    if allow_redirect_status && is_redirect_status(status) {
        return Ok(Http1ProxyResponse {
            status,
            content_type,
            location,
            retry_after,
            body: Vec::new(),
        });
    }
    check_status_with_retry_after(status, retry_after.as_deref())?;

    let is_gzip = parse_content_encoding(resp.headers(), decompress_gzip)?;

    if let Some(cl_val) = resp.headers().get(CONTENT_LENGTH) {
        let cl_str = cl_val
            .to_str()
            .map_err(|_| WebError::new("protocol_error"))?;
        let cl = cl_str
            .trim()
            .parse::<usize>()
            .map_err(|_| WebError::new("protocol_error"))?;
        if cl > BODY_LIMIT {
            return Err(WebError::new("response_too_large"));
        }
    }

    let is_chunked = resp.headers().get_all(TRANSFER_ENCODING).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.to_ascii_lowercase().contains("chunked"))
    });
    let wire_start = budget.bytes_read();
    let hard_wire_cap = wire_start
        .saturating_add(BODY_LIMIT.saturating_mul(2))
        .saturating_add(MAX_HEADER_TOTAL_BYTES);
    if is_chunked {
        let header_estimate: usize = 128
            + resp
                .headers()
                .iter()
                .map(|(k, v)| k.as_str().len() + v.len() + 4)
                .sum::<usize>();
        budget.set_absolute_limit(
            header_estimate.saturating_add(MAX_CHUNK_FRAMING_SLACK_BYTES),
            true,
        );
    } else {
        budget.set_body_budget(BODY_LIMIT.saturating_add(4096), false);
    }

    let mut incoming = resp.into_body();
    let mut wire = Vec::new();
    loop {
        let frame_opt = if is_chunked && budget.is_exhausted() {
            match incoming.frame().now_or_never() {
                Some(res) => res,
                None => return Err(WebError::new("protocol_error")),
            }
        } else {
            let next_fut = incoming.frame();
            tokio::pin!(next_fut);
            loop {
                tokio::select! {
                    biased;
                    res = &mut next_fut => break res,
                    conn_res = &mut conn, if !conn_done => {
                        conn_done = true;
                        if let Err(err) = conn_res {
                            return Err(map_hyper_err(&err));
                        }
                    }
                }
            }
        };
        let Some(frame_res) = frame_opt else {
            break;
        };
        let frame = frame_res.map_err(|err| map_hyper_err(&err))?;
        if let Ok(data) = frame.into_data() {
            if wire.len().saturating_add(data.len()) > BODY_LIMIT {
                return Err(WebError::new("response_too_large"));
            }
            wire.extend_from_slice(&data);
            if is_chunked {
                budget.grant_chunk_payload(data.len(), hard_wire_cap);
            }
        }
    }

    let body = if is_gzip {
        run_blocking_io(cancel.clone(), move |_| gunzip_bounded(&wire, BODY_LIMIT))
            .await
            .map_err(|_| WebError::cancelled("gzip decode cancelled"))??
    } else {
        wire
    };

    Ok(Http1ProxyResponse {
        status,
        content_type,
        location,
        retry_after,
        body,
    })
}

fn header_str(headers: &http::HeaderMap, name: &HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

fn parse_content_encoding(headers: &http::HeaderMap, decompress_gzip: bool) -> WebResult<bool> {
    let mut vals = headers.get_all(CONTENT_ENCODING).iter();
    let Some(first) = vals.next() else {
        return Ok(false);
    };
    if vals.next().is_some() {
        return Err(WebError::new("unsupported_content_encoding"));
    }
    let encoding = first
        .to_str()
        .map_err(|_| WebError::new("unsupported_content_encoding"))?
        .trim()
        .to_ascii_lowercase();
    match (encoding.as_str(), decompress_gzip) {
        ("identity" | "", _) => Ok(false),
        ("gzip", true) => Ok(true),
        _ => Err(WebError::new("unsupported_content_encoding")),
    }
}

fn map_hyper_err(err: &hyper::Error) -> WebError {
    if err.is_parse()
        || err.is_parse_status()
        || err.is_parse_version_h2()
        || err.is_incomplete_message()
        || err.is_body_write_aborted()
    {
        return WebError::new("protocol_error");
    }
    if let Some(io_err) =
        std::error::Error::source(err).and_then(|s| s.downcast_ref::<std::io::Error>())
    {
        if matches!(
            io_err.kind(),
            std::io::ErrorKind::InvalidData
                | std::io::ErrorKind::InvalidInput
                | std::io::ErrorKind::UnexpectedEof
        ) {
            return WebError::new("protocol_error");
        }
    }
    WebError::new("connection_failed")
}

async fn read_connect_status(
    stream: &mut Box<dyn AsyncReadWrite>,
    cancel: &CancelToken,
) -> Result<u16, (WebError, bool)> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while head.len() < 16 * 1024 {
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err((WebError::cancelled("proxy handshake cancelled"), false)),
            r = stream.read(&mut byte) => r.map_err(|_| (WebError::new("connection_failed").with_retryable(true), true))?,
        };
        if n == 0 {
            return Err((WebError::new("protocol_error"), false));
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            let line = std::str::from_utf8(&head)
                .ok()
                .and_then(|s| s.lines().next())
                .ok_or_else(|| (WebError::new("protocol_error"), false))?;
            let mut parts = line.split_whitespace();
            let proto = parts
                .next()
                .ok_or_else(|| (WebError::new("protocol_error"), false))?;
            if !proto.starts_with("HTTP/1.") {
                return Err((WebError::new("protocol_error"), false));
            }
            let status = parts
                .next()
                .filter(|s| s.len() == 3)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| (WebError::new("protocol_error"), false))?;
            return Ok(status);
        }
    }
    Err((WebError::new("protocol_error"), false))
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    #[test]
    fn retry_dates_and_fractional_seconds() {
        for (v, ms) in [
            ("0", 0),
            (".0001", 1),
            ("1.001", 1001),
            ("1.0021", 1003),
            ("Thu, 01 Jan 1970 00:01:00 GMT", 60000),
            ("Sat, 29 Feb 2020 00:00:00 GMT", 300000),
        ] {
            assert_eq!(parse_retry_after_ms(v, 0), Some(ms));
        }
        assert_eq!(
            parse_retry_after_ms("Thu, 01 Jan 1970 00:01:00 GMT", 61),
            Some(0)
        );
        for v in [
            "-1",
            "NaN",
            "inf",
            "Thu, 29 Feb 1900 00:00:00 GMT",
            "Thu, 01 Jan 1970 00:00:00 UTC",
            "Thu, 01 Jan 1970 24:00:00 GMT",
        ] {
            assert_eq!(parse_retry_after_ms(v, 0), None);
        }
        for code in [429, 503] {
            let e = check_status_with_retry_after(code, Some("600")).unwrap_err();
            assert!(e.retryable && e.hint.contains("600s"));
            assert_eq!(e.retry_after_ms, Some(300000));
            assert_eq!(e.to_error_payload().detail["retry_after_ms"], 300000);
        }
    }
}
