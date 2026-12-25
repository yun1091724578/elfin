//! Hardened HTTP/1.1 local-DNS IP-pinned proxy tunnel helpers (`proxy_dns = "local"`).
//!
//! Extracted as a leaf helper module under `elfin-web` to keep `egress.rs` focused and ensure:
//! - Strict CRLF / NUL / forbidden framing header validation BEFORE opening a proxy socket;
//! - Bounded timeouts on `CONNECT` handshake write and response status reads;
//! - Strictly bounded line reads (`take(limit)`) on status, headers, and chunk-size lines;
//! - Incremental bounded `Content-Length` body reads without upfront full-limit zero allocation.

use crate::error::{WebError, WebResult};
use crate::gzip::{gunzip_bounded, BODY_LIMIT};
use corin::core::{run_blocking_io, CancelToken};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use url::Url;

pub(crate) const USER_AGENT: &str = "Elfin-Web/1.0";

const MAX_STATUS_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_TOTAL_BYTES: usize = 64 * 1024;
const MAX_CHUNK_SIZE_LINE_BYTES: usize = 1024;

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

pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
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
    let parsed_retry_after_ms = retry_after
        .map(str::trim)
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .map(|secs| (secs.clamp(0.0, 5.0) * 1000.0).round() as u64);
    Err(WebError::new(code)
        .with_status(status)
        .with_retryable(retryable)
        .with_retry_after_ms(parsed_retry_after_ms))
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

fn validate_http1_headers(headers: &BTreeMap<String, String>) -> WebResult<()> {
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
    }
    Ok(())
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
    // Validate caller-supplied headers BEFORE opening any proxy socket so CRLF/smuggling inputs
    // fail closed locally with zero bytes sent on the wire.
    validate_http1_headers(call.headers).map_err(|e| (e, false))?;
    if call.method.is_empty() || !call.method.bytes().all(is_http_token_byte) {
        return Err((WebError::new("invalid_header"), false));
    }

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

    let host_header = format_host_header(call.logical_host, call.target_port, call.target_is_https);
    let path_and_query = match call.parsed_target.query() {
        Some(q) => format!("{}?{q}", call.parsed_target.path()),
        None => call.parsed_target.path().to_string(),
    };

    let (mut stream, request_target): (Box<dyn AsyncReadWrite>, String) = if call.target_is_https {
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
        (Box::new(inner_tls), path_and_query)
    } else {
        let abs_target = format!("http://{}{}", call.target_addr, path_and_query);
        (proxy_stream, abs_target)
    };

    let mut raw_req = format!(
        "{} {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n",
        call.method, request_target
    );
    for (k, v) in call.headers {
        raw_req.push_str(k);
        raw_req.push_str(": ");
        raw_req.push_str(v);
        raw_req.push_str("\r\n");
    }
    if let Some(body) = call.body {
        raw_req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw_req.push_str("\r\n");

    let io_fut = async {
        stream
            .write_all(raw_req.as_bytes())
            .await
            .map_err(|_| WebError::new("connection_failed").with_retryable(false))?;
        if let Some(body) = call.body {
            stream
                .write_all(body)
                .await
                .map_err(|_| WebError::new("connection_failed").with_retryable(false))?;
        }
        stream
            .flush()
            .await
            .map_err(|_| WebError::new("connection_failed").with_retryable(false))?;
        read_http1_response(
            stream,
            call.decompress_gzip,
            call.allow_redirect_status,
            call.cancel,
        )
        .await
    };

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
            let status = line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| (WebError::new("protocol_error"), false))?;
            return Ok(status);
        }
    }
    Err((WebError::new("protocol_error"), false))
}

/// Strictly bounded line reader using `AsyncReadExt::take`: fails closed with `protocol_error`
/// as soon as `max_bytes` are consumed without encountering `\n`.
async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> WebResult<Option<String>> {
    let mut raw = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader
        .take(limit)
        .read_until(b'\n', &mut raw)
        .await
        .map_err(|_| WebError::new("connection_failed"))?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > max_bytes || !raw.ends_with(b"\n") {
        return Err(WebError::new("protocol_error"));
    }
    String::from_utf8(raw)
        .map(Some)
        .map_err(|_| WebError::new("protocol_error"))
}

async fn read_http1_response(
    stream: Box<dyn AsyncReadWrite>,
    decompress_gzip: bool,
    allow_redirect_status: bool,
    cancel: &CancelToken,
) -> WebResult<Http1ProxyResponse> {
    let mut reader = BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, MAX_STATUS_LINE_BYTES)
        .await?
        .ok_or_else(|| WebError::new("protocol_error"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| WebError::new("protocol_error"))?;

    let mut headers = BTreeMap::new();
    let mut header_bytes = status_line.len();
    loop {
        let remaining = MAX_HEADER_TOTAL_BYTES.saturating_sub(header_bytes);
        if remaining == 0 {
            return Err(WebError::new("protocol_error"));
        }
        let line = read_bounded_line(&mut reader, remaining)
            .await?
            .ok_or_else(|| WebError::new("protocol_error"))?;
        header_bytes = header_bytes.saturating_add(line.len());
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_type = headers
        .get("content-type")
        .cloned()
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let location = headers.get("location").cloned();
    let retry_after = headers.get("retry-after").cloned();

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

    let encoding = headers
        .get("content-encoding")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "identity".to_string());
    let is_gzip = match (encoding.as_str(), decompress_gzip) {
        ("identity" | "", _) => false,
        ("gzip", true) => true,
        _ => return Err(WebError::new("unsupported_content_encoding")),
    };

    let chunked = headers
        .get("transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));
    let wire = if chunked {
        read_chunked_body(&mut reader).await?
    } else if let Some(cl_raw) = headers.get("content-length") {
        let cl = cl_raw
            .trim()
            .parse::<usize>()
            .map_err(|_| WebError::new("protocol_error"))?;
        if cl > BODY_LIMIT {
            return Err(WebError::new("response_too_large"));
        }
        let mut buf = Vec::with_capacity(cl.min(64 * 1024));
        let mut chunk = [0u8; 8192];
        while buf.len() < cl {
            let want = (cl - buf.len()).min(chunk.len());
            let r = reader
                .read(&mut chunk[..want])
                .await
                .map_err(|_| WebError::new("protocol_error"))?;
            if r == 0 {
                return Err(WebError::new("protocol_error"));
            }
            buf.extend_from_slice(&chunk[..r]);
        }
        buf
    } else {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let r = reader
                .read(&mut chunk)
                .await
                .map_err(|_| WebError::new("connection_failed"))?;
            if r == 0 {
                break;
            }
            if buf.len().saturating_add(r) > BODY_LIMIT {
                return Err(WebError::new("response_too_large"));
            }
            buf.extend_from_slice(&chunk[..r]);
        }
        buf
    };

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

async fn read_chunked_body<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> WebResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, MAX_CHUNK_SIZE_LINE_BYTES)
            .await?
            .ok_or_else(|| WebError::new("protocol_error"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_hex, 16).map_err(|_| WebError::new("protocol_error"))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > BODY_LIMIT {
            return Err(WebError::new("response_too_large"));
        }
        let mut rem = size;
        let mut chunk = [0u8; 8192];
        while rem > 0 {
            let want = rem.min(chunk.len());
            let r = reader
                .read(&mut chunk[..want])
                .await
                .map_err(|_| WebError::new("protocol_error"))?;
            if r == 0 {
                return Err(WebError::new("protocol_error"));
            }
            out.extend_from_slice(&chunk[..r]);
            rem -= r;
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|_| WebError::new("protocol_error"))?;
        if crlf != *b"\r\n" {
            return Err(WebError::new("protocol_error"));
        }
    }
    Ok(out)
}
