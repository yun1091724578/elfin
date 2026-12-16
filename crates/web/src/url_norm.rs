//! Strict URL, hostname, origin, same-site, and IP-classification normalization for `elfin-web`.
//!
//! Aligns with iCode's `chrys.foundation.net.url` + `address_class` while delegating core public IP
//! classification to Tier-0 `elfin_ir::net::is_public_ip` (SSOT).

use crate::error::{WebError, WebResult};
use elfin_ir::net::is_public_ip;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use std::net::{IpAddr, Ipv4Addr};
use url::Url;

/// Default URL length limit for tool inputs.
pub const DEFAULT_URL_LIMIT: usize = 2048;

/// Expanded URL length limit for internal wire requests (after query percent-encoding).
pub const WIRE_URL_LIMIT: usize = 16384;

/// RFC 2544 benchmarking range (`198.18.0.0/15`), commonly returned by fake-IP proxies
/// (Clash, sing-box, Surge).
pub const FAKE_IP_HINT: &str = "the address is in a range fake-IP proxies use; with such a proxy, set an explicit proxy URL and let the proxy resolve names (egress.proxy_dns: \"remote\")";

/// Returns `true` if `ip` is in RFC 2544 benchmarking space (`198.18.0.0/15`).
pub fn is_fake_ip_range(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(_) => false,
    }
}

/// Returns `true` if `ip` must be blocked unless the target origin is granted in `private_origins`.
///
/// Mirrors iCode's `is_restricted_address` (including RFC 6052 well-known NAT64 `64:ff9b::/96`
/// unwrapping on IPv6-only networks) and delegates public IPv4/IPv6 checks to
/// `elfin_ir::net::is_public_ip`.
pub fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !is_public_ip(IpAddr::V4(v4)),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return !is_public_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // RFC 6052 well-known NAT64 prefix `64:ff9b::/96` embeds a public IPv4 in low 32 bits.
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let embedded = Ipv4Addr::from(((u32::from(seg[6])) << 16) | u32::from(seg[7]));
                return !is_public_ip(IpAddr::V4(embedded));
            }
            !is_public_ip(IpAddr::V6(v6))
        }
    }
}

/// Returns `true` for RFC 6761 `localhost` and every subdomain under `.localhost`.
pub fn names_this_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost")
}

/// Parse an IP literal or WHATWG numeric IPv4 shorthand (`2130706433`, `0x7f.1`, `127.1`, `0177.0.0.1`).
///
/// Returns `Some(IpAddr)` when `host` resolves without DNS, or `None` for normal DNS names.
pub fn literal_address(host: &str) -> Option<IpAddr> {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    parse_whatwg_ipv4(trimmed).map(IpAddr::V4)
}

fn parse_whatwg_ipv4(host: &str) -> Option<Ipv4Addr> {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for part in &parts {
        nums.push(parse_ipv4_number(part)?);
    }
    let last_idx = nums.len() - 1;
    for &n in &nums[..last_idx] {
        if n > 255 {
            return None;
        }
    }
    let last = nums[last_idx];
    let max_last: u64 = 1u64 << (8 * (5 - nums.len()));
    if last >= max_last {
        return None;
    }
    let mut ipv4: u32 = u32::try_from(last).ok()?;
    for (i, &n) in nums[..last_idx].iter().enumerate() {
        let shift = 8 * (3 - i);
        ipv4 |= u32::try_from(n).ok()? << shift;
    }
    Some(Ipv4Addr::from(ipv4))
}

fn parse_ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        return u64::from_str_radix(&part[1..], 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

fn is_valid_underscore_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Normalize an exact DNS hostname or IP literal; rejects URL syntax, wildcards, and spaces.
pub fn normalize_hostname(raw: &str) -> WebResult<String> {
    if raw.is_empty()
        || raw.chars().any(char::is_whitespace)
        || raw
            .chars()
            .any(|c| matches!(c, '/' | '@' | '?' | '#' | '\\' | '%' | '*'))
    {
        return Err(WebError::invalid_input("Invalid hostname"));
    }
    let stripped_brackets = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let trimmed = stripped_brackets.trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(WebError::invalid_input("Invalid hostname"));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if trimmed.contains(':') {
        return Err(WebError::invalid_input("Invalid hostname"));
    }
    if !trimmed.contains('_') {
        let ascii = idna::domain_to_ascii_strict(&trimmed)
            .map_err(|_| WebError::invalid_input("Invalid hostname"))?;
        let ascii = ascii.trim_end_matches('.').to_string();
        if ascii.is_empty() || ascii.len() > 253 {
            return Err(WebError::invalid_input("Invalid hostname"));
        }
        return Ok(ascii);
    }
    if !trimmed.is_ascii() {
        return Err(WebError::invalid_input("Invalid hostname"));
    }
    let mut labels = Vec::new();
    for label in trimmed.split('.') {
        if label.contains('_') {
            if !is_valid_underscore_label(label) {
                return Err(WebError::invalid_input("Invalid hostname"));
            }
            labels.push(label.to_string());
        } else {
            let enc = idna::domain_to_ascii_strict(label)
                .map_err(|_| WebError::invalid_input("Invalid hostname"))?;
            labels.push(enc);
        }
    }
    let joined = labels.join(".");
    if joined.is_empty() || joined.len() > 253 {
        return Err(WebError::invalid_input("Invalid hostname"));
    }
    Ok(joined)
}

fn is_invisible_or_bidi_format(c: char) -> bool {
    matches!(
        c as u32,
        0x00A0
            | 0x00AD
            | 0x061C
            | 0x1680
            | 0x180E
            | 0x2000..=0x200F
            | 0x2028..=0x202F
            | 0x205F..=0x206F
            | 0x3000
            | 0xFEFF
            | 0xFFF9..=0xFFFB
    )
}

fn encode_invisible_chars(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut buf = [0u8; 4];
    for c in input.chars() {
        if is_invisible_or_bidi_format(c) {
            let s = c.encode_utf8(&mut buf);
            for encoded in utf8_percent_encode(s, NON_ALPHANUMERIC) {
                out.push_str(encoded);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Strictly normalize an absolute HTTP(S) URL without embedded credentials.
///
/// Rejects C0/C1 control chars, spaces, backslashes, userinfo, non-HTTP(S) schemes, invalid ports,
/// and (when `endpoint = true`) query strings or fragments. Strips fragments and IDNA-encodes host.
pub fn normalize_url(raw: &str, limit: usize, endpoint: bool) -> WebResult<String> {
    if raw.is_empty() || raw.len() > limit {
        return Err(WebError::new("invalid_url").with_hint("Invalid URL length"));
    }
    if raw
        .chars()
        .any(|c| (c as u32) <= 32 || (127..=159).contains(&(c as u32)) || c == '\\')
    {
        return Err(WebError::new("invalid_url").with_hint("Invalid URL characters"));
    }
    let parsed = Url::parse(raw).map_err(|_| {
        WebError::new("invalid_url")
            .with_hint("An absolute HTTP(S) URL without credentials is required")
    })?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(WebError::new("invalid_url")
            .with_hint("An absolute HTTP(S) URL without credentials is required"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || has_raw_userinfo_at(raw) {
        return Err(WebError::new("invalid_url")
            .with_hint("An absolute HTTP(S) URL without credentials is required"));
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| WebError::new("invalid_url").with_hint("Missing host"))?;
    let host = normalize_hostname(host_raw)
        .map_err(|_| WebError::new("invalid_url").with_hint("Invalid hostname"))?;
    let port = parsed.port();
    if port == Some(0) {
        return Err(WebError::new("invalid_url").with_hint("Invalid port"));
    }
    if endpoint && (parsed.query().is_some() || parsed.fragment().is_some()) {
        return Err(WebError::new("invalid_url")
            .with_hint("Endpoints cannot contain query strings or fragments"));
    }
    let authority = {
        let base = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let default_port = if scheme == "https" { 443 } else { 80 };
        match port {
            Some(p) if p != default_port => format!("{base}:{p}"),
            _ => base,
        }
    };
    let path = {
        let p = encode_invisible_chars(parsed.path());
        if p.is_empty() {
            "/".to_string()
        } else {
            p
        }
    };
    let mut out = format!("{scheme}://{authority}{path}");
    if let Some(q) = parsed.query() {
        out.push('?');
        out.push_str(&encode_invisible_chars(q));
    }
    Ok(out)
}

fn has_raw_userinfo_at(raw: &str) -> bool {
    let Some(idx) = raw.find("://") else {
        return false;
    };
    let after = &raw[idx + 3..];
    let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    after[..authority_end].contains('@')
}

/// Extract normalized `scheme://authority` origin from any valid HTTP(S) URL.
pub fn url_origin(raw: &str) -> WebResult<String> {
    let norm = normalize_url(raw, WIRE_URL_LIMIT, false)?;
    let parsed = Url::parse(&norm).map_err(|_| WebError::new("invalid_url"))?;
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| WebError::new("invalid_url"))?;
    let authority = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    Ok(format!("{scheme}://{authority}"))
}

/// Validate an exact bare `scheme://authority` origin (no path beyond `/`, no query, no fragment).
pub fn normalize_origin(raw: &str) -> WebResult<String> {
    let norm = normalize_url(raw, DEFAULT_URL_LIMIT, true)?;
    let parsed = Url::parse(&norm).map_err(|_| WebError::new("invalid_url"))?;
    if parsed.path() != "/" {
        return Err(WebError::invalid_input("An origin cannot contain a path"));
    }
    url_origin(&norm)
}

/// Extract canonical lowercase host (without IPv6 brackets) from an already-normalized URL.
pub fn url_host_unbracketed(url: &str) -> WebResult<String> {
    let parsed = Url::parse(url).map_err(|_| WebError::new("invalid_url"))?;
    let raw = parsed
        .host_str()
        .ok_or_else(|| WebError::new("invalid_url"))?;
    Ok(raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
        .to_ascii_lowercase())
}

/// Extract effective TCP port from a normalized URL (`443` for https, `80` for http).
pub fn url_effective_port(url: &str) -> WebResult<u16> {
    let parsed = Url::parse(url).map_err(|_| WebError::new("invalid_url"))?;
    parsed
        .port_or_known_default()
        .ok_or_else(|| WebError::new("invalid_url"))
}

/// Resolve a relative redirect `Location` against `base` and strictly normalize the target URL.
pub fn resolve_redirect_url(base: &str, location: &str) -> WebResult<String> {
    let parsed_base = Url::parse(base).map_err(|_| WebError::new("invalid_url"))?;
    let joined = parsed_base
        .join(location)
        .map_err(|_| WebError::new("invalid_url"))?;
    normalize_url(joined.as_str(), DEFAULT_URL_LIMIT, false)
}

/// Permit only same scheme, same effective port, and an optional `www.` host prefix change.
pub fn same_site(left: &str, right: &str) -> bool {
    let (Ok(a), Ok(b)) = (Url::parse(left), Url::parse(right)) else {
        return false;
    };
    let host_a = a
        .host_str()
        .unwrap_or("")
        .strip_prefix("www.")
        .unwrap_or_else(|| a.host_str().unwrap_or(""));
    let host_b = b
        .host_str()
        .unwrap_or("")
        .strip_prefix("www.")
        .unwrap_or_else(|| b.host_str().unwrap_or(""));
    a.scheme() == b.scheme()
        && a.port_or_known_default() == b.port_or_known_default()
        && host_a.eq_ignore_ascii_case(host_b)
}

/// Normalize a list of domain filter strings (max 50, hostnames only, deduplicated preserving order).
pub fn normalize_domain_filters(raw: Option<&[String]>) -> WebResult<Vec<String>> {
    let Some(items) = raw else {
        return Ok(Vec::new());
    };
    if items.len() > 50 {
        return Err(WebError::invalid_input("At most 50 hostnames are allowed"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if item.contains(':') {
            return Err(WebError::invalid_input(
                "Domain filters must contain hostnames only",
            ));
        }
        let norm = normalize_hostname(item)?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

/// Returns `true` when `host` equals any filter or is a subdomain (`*.filter`).
pub fn host_matches_any(host: &str, filters: &[String]) -> bool {
    let lower = host.to_ascii_lowercase();
    filters.iter().any(|f| {
        lower == *f
            || (lower.len() > f.len()
                && lower.ends_with(f.as_str())
                && lower.as_bytes()[lower.len() - f.len() - 1] == b'.')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn normalizes_urls_origins_and_rejects_smuggling() {
        assert_eq!(
            normalize_url("HTTPS://Example.COM:443/docs?a=1#frag", 2048, false).unwrap(),
            "https://example.com/docs?a=1"
        );
        assert_eq!(
            normalize_origin("https://API.Example.com:443/").unwrap(),
            "https://api.example.com"
        );
        assert!(normalize_origin("https://api.example.com/v1").is_err());
        assert!(normalize_url("https://user:pass@example.com/", 2048, false).is_err());
        assert!(normalize_url("https://@example.com/", 2048, false).is_err());
        assert!(normalize_url("ftp://example.com/", 2048, false).is_err());
        assert!(normalize_url("https://example.com/\u{0085}x", 2048, false).is_err());
        assert!(normalize_url("https://example.com/a?x=1", 2048, true).is_err());
        assert!(same_site(
            "https://example.com/a",
            "https://www.example.com/b"
        ));
        assert!(!same_site("https://example.com/a", "http://example.com/a"));
        assert!(!same_site(
            "https://a.example.com/",
            "https://b.example.com/"
        ));
    }

    #[test]
    fn detects_whatwg_numeric_ip_literals_and_restricted_addrs() {
        assert_eq!(
            literal_address("2130706433"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            literal_address("0x7f.1"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            literal_address("127.1"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            literal_address("0177.0.0.1"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(literal_address("example.com"), None);
        assert!(is_fake_ip_range(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(is_restricted_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(!is_restricted_ip(IpAddr::V6(
            "64:ff9b::1.1.1.1".parse::<Ipv6Addr>().unwrap()
        )));
        assert!(is_restricted_ip(IpAddr::V6(
            "64:ff9b::127.0.0.1".parse::<Ipv6Addr>().unwrap()
        )));
    }
}
