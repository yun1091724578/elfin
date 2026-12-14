//! Pure HTTP/1.1 wire parsing, framing, header hygiene, encoding, and secret-redaction helpers
//! shared by [`crate::proxy::broker`] and [`crate::proxy::server`].

use super::config::BROKER_REDACTED_MARKER;
use corin::core::CancelToken;
use std::collections::BTreeSet;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const READ_CHUNK_BYTES: usize = 4096;
/// Bounded total deadline for reading an incoming HTTP request head (Slowloris defense).
pub(crate) const HEAD_READ_DEADLINE: Duration = Duration::from_secs(10);
/// Bounded total deadline for reading a buffered HTTP request body (Slowloris defense).
pub(crate) const BODY_READ_DEADLINE: Duration = Duration::from_secs(60);

pub(crate) const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(crate) struct ParsedHttpHead {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body_prefix: Vec<u8>,
}

pub(crate) enum HeadParseError {
    Eof,
    TooLarge,
    Malformed(&'static str),
}

pub(crate) enum BodyReadError {
    TooLarge,
    Malformed(&'static str),
    Cancelled,
}

pub(crate) fn is_hop_by_hop(lower_name: &str) -> bool {
    HOP_BY_HOP_HEADERS.contains(&lower_name)
}

pub(crate) fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub(crate) fn find_header<'a>(
    headers: &'a [(String, String)],
    lower_name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(lower_name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn expects_100_continue(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("expect") && v.trim().eq_ignore_ascii_case("100-continue")
    })
}

pub(crate) fn collect_connection_nominated(headers: &[(String, String)]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for item in v.split(',') {
                let t = item.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    set.insert(t);
                }
            }
        }
    }
    set
}

pub(crate) fn parse_connect_authority(target: &str) -> Option<(String, u16)> {
    if target.is_empty()
        || target.contains(['/', '?', '#', '@', '\\'])
        || target.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    if let Some(after_open) = target.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        let port_str = after_open[close + 1..].strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        if host.is_empty() || port == 0 || host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        return Some((host.to_ascii_lowercase(), port));
    }
    let (host, port_str) = target.split_once(':')?;
    if host.is_empty() || port_str.contains(':') || host.ends_with('.') {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

pub(crate) async fn read_http_head<S>(
    stream: &mut S,
    max_header_bytes: usize,
    timeout: Duration,
    cancel: &CancelToken,
    shutdown: &CancelToken,
) -> Result<ParsedHttpHead, HeadParseError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    let deadline = tokio::time::Instant::now() + timeout.min(HEAD_READ_DEADLINE);

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > max_header_bytes {
            return Err(HeadParseError::TooLarge);
        }
        let read_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(HeadParseError::Eof),
            () = shutdown.cancelled() => return Err(HeadParseError::Eof),
            res = tokio::time::timeout_at(deadline, stream.read(&mut chunk)) => res,
        };
        match read_res {
            Ok(Ok(0)) => {
                return if buf.is_empty() {
                    Err(HeadParseError::Eof)
                } else {
                    Err(HeadParseError::Malformed("incomplete HTTP request header"))
                };
            }
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() > max_header_bytes {
                    return Err(HeadParseError::TooLarge);
                }
            }
            Ok(Err(_)) | Err(_) => return Err(HeadParseError::Eof),
        }
    };

    if header_end > max_header_bytes {
        return Err(HeadParseError::TooLarge);
    }
    parse_http_head_bytes(&buf[..header_end], buf[header_end + 4..].to_vec())
}

pub(crate) fn parse_http_head_bytes(
    head_bytes: &[u8],
    body_prefix: Vec<u8>,
) -> Result<ParsedHttpHead, HeadParseError> {
    if head_bytes.contains(&0) {
        return Err(HeadParseError::Malformed("embedded NUL in HTTP header"));
    }
    let text = std::str::from_utf8(head_bytes)
        .map_err(|_| HeadParseError::Malformed("non-UTF-8 header"))?;

    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(HeadParseError::Malformed("missing HTTP request line"))?;
    if request_line.contains(['\r', '\n']) {
        return Err(HeadParseError::Malformed("bare CR/LF in request line"));
    }

    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty() && s.bytes().all(is_http_token_byte))
        .ok_or(HeadParseError::Malformed("invalid HTTP method"))?;
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HeadParseError::Malformed("missing HTTP request target"))?;
    if target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(HeadParseError::Malformed(
            "control character or whitespace in HTTP request target",
        ));
    }
    let version = parts
        .next()
        .ok_or(HeadParseError::Malformed("missing HTTP version"))?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err(HeadParseError::Malformed(
            "unsupported or malformed HTTP version",
        ));
    }

    let mut headers = Vec::new();
    let mut saw_content_length: Option<u64> = None;
    let mut saw_transfer_encoding = false;
    let mut saw_host = false;

    for line in lines {
        if line.is_empty() {
            return Err(HeadParseError::Malformed("unexpected empty header line"));
        }
        if line.contains(['\r', '\n']) {
            return Err(HeadParseError::Malformed("bare CR/LF smuggling in header"));
        }
        if line.starts_with([' ', '\t']) {
            return Err(HeadParseError::Malformed(
                "obs-fold header continuation rejected",
            ));
        }
        let Some((name, val_raw)) = line.split_once(':') else {
            return Err(HeadParseError::Malformed("missing colon in HTTP header"));
        };
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(HeadParseError::Malformed("invalid HTTP header name"));
        }
        let val = val_raw.trim();
        if name.eq_ignore_ascii_case("host") {
            if saw_host {
                return Err(HeadParseError::Malformed("duplicate Host headers rejected"));
            }
            saw_host = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HeadParseError::Malformed("invalid Content-Length header"));
            }
            let parsed = val
                .parse::<u64>()
                .map_err(|_| HeadParseError::Malformed("invalid Content-Length header"))?;
            if let Some(prev) = saw_content_length {
                if prev != parsed {
                    return Err(HeadParseError::Malformed(
                        "conflicting Content-Length headers",
                    ));
                }
            }
            saw_content_length = Some(parsed);
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if saw_transfer_encoding {
                return Err(HeadParseError::Malformed(
                    "duplicate Transfer-Encoding headers rejected",
                ));
            }
            saw_transfer_encoding = true;
        }
        headers.push((name.to_string(), val.to_string()));
    }

    if saw_transfer_encoding && saw_content_length.is_some() {
        return Err(HeadParseError::Malformed(
            "conflicting Transfer-Encoding and Content-Length headers",
        ));
    }

    Ok(ParsedHttpHead {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body_prefix,
    })
}

pub(crate) async fn read_request_body<S>(
    stream: &mut S,
    headers: &[(String, String)],
    mut buf: Vec<u8>,
    max_body_bytes: usize,
    timeout: Duration,
    cancel: &CancelToken,
    shutdown: &CancelToken,
) -> Result<Vec<u8>, BodyReadError>
where
    S: AsyncRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout.min(BODY_READ_DEADLINE);
    if let Some(te) = find_header(headers, "transfer-encoding") {
        if !te.eq_ignore_ascii_case("chunked") {
            return Err(BodyReadError::Malformed(
                "unsupported Transfer-Encoding (only chunked supported)",
            ));
        }
        return read_chunked_body(stream, buf, max_body_bytes, deadline, cancel, shutdown).await;
    }

    let Some(cl_raw) = find_header(headers, "content-length") else {
        return Ok(Vec::new());
    };
    let expected: usize = cl_raw
        .trim()
        .parse::<usize>()
        .map_err(|_| BodyReadError::Malformed("invalid Content-Length"))?;
    if expected > max_body_bytes {
        return Err(BodyReadError::TooLarge);
    }
    if buf.len() > expected {
        buf.truncate(expected);
    }
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    while buf.len() < expected {
        let to_read = (expected - buf.len()).min(chunk.len());
        let res = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(BodyReadError::Cancelled),
            () = shutdown.cancelled() => return Err(BodyReadError::Cancelled),
            r = tokio::time::timeout_at(deadline, stream.read(&mut chunk[..to_read])) => r,
        };
        match res {
            Ok(Ok(0)) => return Err(BodyReadError::Malformed("truncated request body")),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) | Err(_) => return Err(BodyReadError::Cancelled),
        }
    }
    Ok(buf)
}

async fn read_chunked_body<S>(
    stream: &mut S,
    mut raw: Vec<u8>,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
    cancel: &CancelToken,
    shutdown: &CancelToken,
) -> Result<Vec<u8>, BodyReadError>
where
    S: AsyncRead + Unpin,
{
    let mut decoded = Vec::new();
    let mut tmp = [0u8; READ_CHUNK_BYTES];
    let max_wire_bytes = max_body_bytes.saturating_mul(2).saturating_add(8192);
    let mut total_wire_bytes = raw.len();

    loop {
        let line_end = loop {
            if let Some(rel) = raw.windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            if raw.len() > 128 {
                return Err(BodyReadError::Malformed("invalid chunked size line"));
            }
            let res = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(BodyReadError::Cancelled),
                () = shutdown.cancelled() => return Err(BodyReadError::Cancelled),
                r = tokio::time::timeout_at(deadline, stream.read(&mut tmp)) => r,
            };
            match res {
                Ok(Ok(0)) => return Err(BodyReadError::Malformed("truncated chunked header")),
                Ok(Ok(n)) => {
                    total_wire_bytes = total_wire_bytes.saturating_add(n);
                    if total_wire_bytes > max_wire_bytes {
                        return Err(BodyReadError::TooLarge);
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                Ok(Err(_)) | Err(_) => return Err(BodyReadError::Cancelled),
            }
        };

        let size_line = std::str::from_utf8(&raw[..line_end])
            .map_err(|_| BodyReadError::Malformed("non-UTF-8 chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BodyReadError::Malformed("invalid hex chunk size"));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| BodyReadError::Malformed("invalid hex chunk size"))?;
        raw.drain(..line_end + 2);

        if chunk_len == 0 {
            return Ok(decoded);
        }
        if decoded.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(BodyReadError::TooLarge);
        }

        let needed = chunk_len.saturating_add(2);
        while raw.len() < needed {
            let res = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(BodyReadError::Cancelled),
                () = shutdown.cancelled() => return Err(BodyReadError::Cancelled),
                r = tokio::time::timeout_at(deadline, stream.read(&mut tmp)) => r,
            };
            match res {
                Ok(Ok(0)) => return Err(BodyReadError::Malformed("truncated chunked payload")),
                Ok(Ok(n)) => {
                    total_wire_bytes = total_wire_bytes.saturating_add(n);
                    if total_wire_bytes > max_wire_bytes {
                        return Err(BodyReadError::TooLarge);
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                Ok(Err(_)) | Err(_) => return Err(BodyReadError::Cancelled),
            }
        }
        if &raw[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(BodyReadError::Malformed("missing CRLF after chunk payload"));
        }
        decoded.extend_from_slice(&raw[..chunk_len]);
        raw.drain(..needed);
    }
}

pub(crate) async fn write_simple_response<W: AsyncWrite + Unpin>(
    stream: &mut W,
    status: u16,
    reason: &str,
    block_code: &str,
    body: &str,
) -> io::Result<()> {
    let headers = [
        (
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ),
        ("X-Elfin-Sandbox-Block".to_string(), block_code.to_string()),
    ];
    write_http_response(stream, status, reason, &headers, body.as_bytes()).await
}

pub(crate) async fn write_http_response<W: AsyncWrite + Unpin>(
    stream: &mut W,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.contains(['\r', '\n'])
            || v.contains(['\r', '\n'])
        {
            continue;
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Connection: close\r\n\r\n");

    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

/// Bidirectional async stream relay enforcing a true per-chunk idle timeout (reset on every
/// read/write activity) plus cooperative cancellation.
pub(crate) async fn relay_with_idle_timeout<A, B>(
    client: &mut A,
    upstream: &mut B,
    idle: Duration,
    cancel: &CancelToken,
    shutdown: &CancelToken,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let mut c2u = [0u8; 8192];
    let mut u2c = [0u8; 8192];
    let (mut c_eof, mut u_eof) = (false, false);
    let idle_sleep = tokio::time::sleep(idle);
    tokio::pin!(idle_sleep);

    while !(c_eof && u_eof) {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = shutdown.cancelled() => break,
            () = &mut idle_sleep => break,
            res = cr.read(&mut c2u), if !c_eof => match res {
                Ok(0) => {
                    c_eof = true;
                    let _ = uw.shutdown().await;
                }
                Ok(n) => {
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                    match tokio::time::timeout(idle, uw.write_all(&c2u[..n])).await {
                        Ok(Ok(())) if uw.flush().await.is_ok() => {
                            idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        _ => break,
                    }
                }
                Err(_) => break,
            },
            res = ur.read(&mut u2c), if !u_eof => match res {
                Ok(0) => {
                    u_eof = true;
                    let _ = cw.shutdown().await;
                }
                Ok(n) => {
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                    match tokio::time::timeout(idle, cw.write_all(&u2c[..n])).await {
                        Ok(Ok(())) if cw.flush().await.is_ok() => {
                            idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        _ => break,
                    }
                }
                Err(_) => break,
            },
        }
    }
}

/// Scrub every reflected occurrence of `secret` (raw, full and partial percent-encoded
/// upper/lower, all 4 base64 variants, JSON-escaped, and HTML-escaped) from `input`, delegating
/// directly to [`elfin_ir::redact_known_secrets`]. Returns `(redacted_bytes, replacement_count)`.
pub fn redact_secret_variants(input: &[u8], secret: &str) -> (Vec<u8>, usize) {
    if secret.is_empty() || input.is_empty() {
        return (input.to_vec(), 0);
    }
    redact_all_secrets(input, &[secret])
}

pub(crate) fn redact_all_secrets(input: &[u8], secrets: &[&str]) -> (Vec<u8>, usize) {
    if input.is_empty() || secrets.is_empty() {
        return (input.to_vec(), 0);
    }
    if let Ok(text) = std::str::from_utf8(input) {
        let (scrubbed, count) =
            elfin_ir::redact_known_secrets(text, secrets, BROKER_REDACTED_MARKER);
        return (scrubbed.into_bytes(), count);
    }
    // Preserve non-UTF-8 binary spans losslessly while scrubbing every valid UTF-8 span.
    let mut out = Vec::with_capacity(input.len());
    let mut total = 0usize;
    for chunk in input.utf8_chunks() {
        if !chunk.valid().is_empty() {
            let (scrubbed, count) =
                elfin_ir::redact_known_secrets(chunk.valid(), secrets, BROKER_REDACTED_MARKER);
            out.extend_from_slice(scrubbed.as_bytes());
            total = total.saturating_add(count);
        }
        out.extend_from_slice(chunk.invalid());
    }
    (out, total)
}

pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    let mut padding = 0usize;
    for b in input.bytes() {
        if b == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return None;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    if padding > 2 || vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let (chunks, rem) = vals.as_chunks::<4>();
    for c in chunks {
        let n =
            ((c[0] as u32) << 18) | ((c[1] as u32) << 12) | ((c[2] as u32) << 6) | (c[3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    match rem {
        [a, b] => out.push((((*a as u32) << 18 | (*b as u32) << 12) >> 16) as u8),
        [a, b, c] => {
            let n = ((*a as u32) << 18) | ((*b as u32) << 12) | ((*c as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => {}
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_authority_and_head_parser_reject_smuggling() {
        assert_eq!(
            parse_connect_authority("api.github.com:443"),
            Some(("api.github.com".to_string(), 443))
        );
        assert_eq!(
            parse_connect_authority("[2606:4700:4700::1111]:443"),
            Some(("2606:4700:4700::1111".to_string(), 443))
        );
        for bad in [
            "",
            "api.github.com",
            "api.github.com:0",
            "api.github.com.:443",
            "user@api.github.com:443",
            "api.github.com:443/path",
            "[api.github.com]:443",
            "[not-an-ipv6]:443",
        ] {
            assert_eq!(parse_connect_authority(bad), None, "{bad}");
        }
        assert!(parse_http_head_bytes(
            b"POST /broker/gh HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5",
            Vec::new()
        )
        .is_err());
        assert!(parse_http_head_bytes(
            b"POST /broker/gh HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity",
            Vec::new()
        )
        .is_err());
        assert!(parse_http_head_bytes(
            b"POST /broker/gh HTTP/1.1\r\nContent-Length: +5",
            Vec::new()
        )
        .is_err());
        assert!(parse_http_head_bytes(
            b"POST /broker/gh HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6",
            Vec::new()
        )
        .is_err());
        assert!(parse_http_head_bytes(b"GET / HTTP/1.1\nHost: x", Vec::new()).is_err());
        // Duplicate Host headers and control/tab chars in request target must fail closed.
        assert!(parse_http_head_bytes(
            b"GET /broker/gh/user HTTP/1.1\r\nHost: a.example\r\nHost: b.example",
            Vec::new()
        )
        .is_err());
        assert!(parse_http_head_bytes(
            b"GET /broker/id/.\t./tenant-b/secrets HTTP/1.1\r\nHost: 127.0.0.1",
            Vec::new()
        )
        .is_err());
    }

    #[test]
    fn reflected_secret_redaction_delegates_to_agent_ir_and_scrubs_json_html_b64_pct() {
        let secret = "sk-live/alpha+beta=123!";
        let pct_u = "sk-live%2Falpha%2Bbeta%3D123%21";
        let pct_l = "sk-live%2falpha%2bbeta%3d123%21";
        let b64_s = "c2stbGl2ZS9hbHBoYStiZXRhPTEyMyE=";
        let json_esc = r"sk-live\/alpha+beta=123!";
        let html_esc = "sk-live&#x2F;alpha+beta=123!";
        let payload =
            format!("raw={secret} u={pct_u} l={pct_l} b={b64_s} j={json_esc} h={html_esc} ok=1");
        let (scrubbed, count) = redact_secret_variants(payload.as_bytes(), secret);
        let text = String::from_utf8(scrubbed).unwrap();
        assert_eq!(count, 6, "{text}");
        for leaked in [secret, pct_u, pct_l, b64_s, json_esc, html_esc] {
            assert!(!text.contains(leaked), "leaked {leaked}: {text}");
        }
        assert!(text.contains("ok=1"));
        assert_eq!(text.matches(BROKER_REDACTED_MARKER).count(), 6);
    }

    #[test]
    fn base64_decode_roundtrips_and_rejects_invalid() {
        // Standard base64 of `x-access-token:elfin_broker_0123456789abcdef0123456789abcdef`
        let enc =
            "eC1hY2Nlc3MtdG9rZW46ZWxmaW5fYnJva2VyXzAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVm";
        assert_eq!(
            base64_decode(enc).unwrap(),
            b"x-access-token:elfin_broker_0123456789abcdef0123456789abcdef"
        );
        assert!(base64_decode("!!!invalid!!!").is_none());
    }
}
