//! Tier-0 pure IP, loopback, hostname, allow-domain, and safe HTTPS origin classifiers.
//!
//! Single Source of Truth shared across `elfin-ir::catalog`, `elfin-provider`, `elfin-sandbox`,
//! `elfin-cli`, and `elfin-eval`. Strictly zero I/O, zero DNS lookups, zero external URL crate,
//! zero async runtime, and zero intra-crate dependencies (`mod_tier("agent-ir", "net", 0)`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `true` when the test/CI harness has enabled non-loopback external egress blocking
/// via `CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1` (`1` / `true` / `yes`, case-insensitive).
///
/// Tier-0 Single Source of Truth shared across `elfin-provider`, `elfin-web`, and `elfin-sandbox`
/// so tests fail closed before performing external DNS lookups or opening non-loopback sockets.
pub fn env_blocks_external_egress() -> bool {
    std::env::var("CORIN_TEST_BLOCK_EXTERNAL_EGRESS")
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("yes")
        })
        .unwrap_or(false)
}

/// Returns `true` iff `label` is a valid RFC 1035 / RFC 1123 DNS hostname label:
/// 1..=63 ASCII alphanumeric or `-` characters, with no leading or trailing `-`.
pub fn is_valid_hostname_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Returns `true` if `label` looks like a WHATWG IPv4 numeric shorthand component
/// (pure ASCII decimal digits or `0x`/`0X` hexadecimal).
fn is_whatwg_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return hex.is_empty() || hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Returns `true` iff `host` is a syntactically valid DNS hostname.
///
/// Rejects empty strings, lengths `> 253`, leading or trailing `.`, empty labels (`..`),
/// whitespace or control characters, raw IPv4/IPv6 literals, and WHATWG numeric IPv4 shorthands
/// (e.g. `2130706433`, `0x7f000001`, `0x7f.1`, `127.1`, `0177.0.0.1`).
pub fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if !host.split('.').all(is_valid_hostname_label) {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if host.rsplit('.').next().is_some_and(is_whatwg_numeric_label) {
        return false;
    }
    true
}

/// Returns `true` when `host` equals `domain` or is a strict subdomain (`*.domain`),
/// comparing case-insensitively.
pub fn host_matches(host: &str, domain: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let d = domain.trim().to_ascii_lowercase();
    if h.is_empty() || d.is_empty() {
        return false;
    }
    h == d || (h.len() > d.len() && h.ends_with(&d) && h.as_bytes()[h.len() - d.len() - 1] == b'.')
}

/// Normalize and validate one allowed egress domain specification.
///
/// Accepts exact DNS hostnames (`crates.io`, `API.GitHub.COM`) and single leading wildcards
/// (`*.npmjs.org`), returning the canonical lowercase base domain (`npmjs.org`).
/// Rejects empty values, whitespace/control characters, bare `*`, TLD-only wildcards (`*.com`),
/// multi-wildcards, `localhost` / `*.localhost`, IP literals (and numeric IP shorthands),
/// schemes, ports, userinfo, and paths.
pub fn normalize_allow_domain(raw: &str) -> std::result::Result<String, String> {
    if raw.chars().any(|c| c.is_control() || c == '\u{FEFF}') {
        return Err(format!(
            "invalid allow domain `{raw}`: control characters are not allowed"
        ));
    }
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("allow domain must not be empty".to_string());
    }
    let (is_wildcard, candidate) = match trimmed.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, trimmed.as_str()),
    };
    if candidate.is_empty()
        || candidate.contains('*')
        || candidate.contains("://")
        || candidate.contains('/')
        || candidate.contains('\\')
        || candidate.contains(':')
        || candidate.contains('@')
        || candidate.contains('?')
        || candidate.contains('#')
        || candidate.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "invalid allow domain `{raw}` (expected domain like `crates.io` or `*.npmjs.org`)"
        ));
    }
    if candidate.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "invalid allow domain `{raw}`: raw IP literals are not allowed"
        ));
    }
    if !is_valid_hostname(candidate) {
        return Err(format!(
            "invalid allow domain `{raw}` (expected domain like `crates.io` or `*.npmjs.org`)"
        ));
    }
    if candidate == "localhost" || candidate.ends_with(".localhost") {
        return Err(format!(
            "invalid allow domain `{raw}`: loopback/local domains are forbidden"
        ));
    }
    if is_wildcard && !candidate.contains('.') {
        return Err(format!(
            "invalid allow domain `{raw}`: wildcard must include at least two domain labels"
        ));
    }
    Ok(candidate.to_string())
}

/// Returns `true` iff `host` refers strictly to a loopback host:
/// `localhost`, `localhost.` (case-insensitive), `127.0.0.0/8`, `::1`, `[::1]`,
/// expanded `0:0:0:0:0:0:0:1` (bracketed or unbracketed), or IPv4-mapped loopback
/// `::ffff:127.0.0.0/8` (bracketed or unbracketed).
pub fn is_loopback_host(host: &str) -> bool {
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\u{FEFF}')
    {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("localhost.") {
        return true;
    }
    if let Some(after_open) = host.strip_prefix('[') {
        let Some(inner) = after_open.strip_suffix(']') else {
            return false;
        };
        return inner.parse::<Ipv6Addr>().is_ok_and(|v6| {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        });
    }
    if host.contains('[') || host.contains(']') {
        return false;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

/// Returns `true` iff `url` is a valid `http://` or `https://` URL targeting a strictly loopback
/// host (per [`is_loopback_host`]), rejecting embedded userinfo (`@`), whitespace, control
/// characters, backslashes, and malformed ports without depending on an external `url` crate.
pub fn is_loopback_url(url: &str) -> bool {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\u{FEFF}')
        || url.contains('\\')
    {
        return false;
    }
    let rest = if url
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &url[7..]
    } else if url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &url[8..]
    } else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#') {
        return false;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }

    let (host, port_opt) = if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return false;
        };
        let host = &authority[..=close];
        let trailing = &authority[close + 1..];
        let port = if trailing.is_empty() {
            None
        } else {
            let Some(p) = trailing.strip_prefix(':') else {
                return false;
            };
            Some(p)
        };
        (host, port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return false;
        }
        if let Some((h, p)) = authority.split_once(':') {
            if p.contains(':') {
                return false;
            }
            (h, Some(p))
        } else {
            (authority, None)
        }
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().is_err()
        {
            return false;
        }
    }
    is_loopback_host(host)
}

/// Returns `true` iff `ip` is a globally routable public IPv4 address.
///
/// Blocks all non-global ranges: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT),
/// `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local / cloud metadata), `172.16.0.0/12`,
/// `192.0.0.0/24` (IETF protocol assignments), `192.0.2.0/24` (TEST-NET-1), `192.88.99.0/24`
/// (deprecated 6to4 relay), `192.168.0.0/16`, `198.18.0.0/15` (benchmarking), `198.51.100.0/24`
/// (TEST-NET-2), `203.0.113.0/24` (TEST-NET-3), `224.0.0.0/4` (multicast), `240.0.0.0/4`
/// (reserved), and `255.255.255.255` (limited broadcast).
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224.., _, _)
    )
}

/// Returns `true` iff `ip` is a globally routable public IPv6 address.
///
/// Blocks unspecified (`::`), loopback (`::1`), ULA (`fc00::/7`), link-local (`fe80::/10`),
/// deprecated site-local (`fec0::/10`), multicast (`ff00::/8`), documentation (`2001:db8::/32`),
/// Teredo (`2001::/32`), benchmarking (`2001:2::/48`), ORCHID (`2001:10::/28`, `2001:20::/28`),
/// NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), discard (`100::/64`), deprecated 6to4 (`2002::/16`),
/// IPv4-mapped (`::ffff:0:0/96`, fail-closed per RFC 6890 `Global: False` and SSRF defense in
/// depth), deprecated IPv4-compatible (`::/96`), and any address outside global unicast `2000::/3`.
pub fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if ip.to_ipv4_mapped().is_some() || ip.to_ipv4().is_some() {
        return false;
    }
    let seg = ip.segments();
    // ULA fc00::/7, link-local fe80::/10, deprecated site-local fec0::/10.
    if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Only global unicast 2000::/3 is eligible (excludes NAT64 64:ff9b::/96, 64:ff9b:1::/48,
    // discard 100::/64, and all other non-global prefixes).
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    // Documentation 2001:db8::/32, Teredo 2001::/32, benchmarking 2001:2::/48,
    // ORCHID 2001:10::/28 and 2001:20::/28.
    if seg[0] == 0x2001
        && (seg[1] == 0x0db8
            || seg[1] == 0x0000
            || (seg[1] == 0x0002 && seg[2] == 0x0000)
            || (seg[1] & 0xfff0) == 0x0010
            || (seg[1] & 0xfff0) == 0x0020)
    {
        return false;
    }
    // Deprecated 6to4 (2002::/16, RFC 7526).
    if seg[0] == 0x2002 {
        return false;
    }
    true
}

/// Returns `true` iff `ip` is a globally routable public IPv4 or IPv6 address (SSOT SSRF check).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

/// Extract the canonical lowercase host from `url` ONLY when it is a safe default-origin
/// HTTPS URL suitable for ambient credential lookup and brokered upstream routing (`N1`/`N2` SSOT):
/// - requires canonical `https://` scheme on default port (implicit or `:443`);
/// - rejects whitespace, control characters, BOM, backslashes, URL fragments (`#`),
///   query-before-host (`https://?host`), and embedded userinfo (`@`, including `https://@host`);
/// - rejects trailing DNS root dot (`api.openai.com.`), `localhost`, and `*.localhost`;
/// - parses bracketed IPv6 strictly via [`Ipv6Addr`] and requires [`is_public_ipv6`];
/// - parses IPv4 strictly via [`Ipv4Addr`] and requires [`is_public_ipv4`] (rejecting RFC 1918,
///   loopback, CGNAT, link-local/metadata, documentation, multicast, and reserved ranges);
/// - rejects WHATWG numeric IPv4 shorthands (decimal `2130706433`, hex `0x7f000001` / `0x7f.1`,
///   octal `0177.0.0.1`, 2/3-part `127.1` / `127.0.1`).
pub fn extract_safe_https_host(url: &str) -> Option<String> {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\u{FEFF}')
        || url.contains('#')
        || url.contains('\\')
    {
        return None;
    }
    let prefix = url.get(..8)?;
    if !prefix.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = &url[8..];
    if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') {
        return None;
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let ipv6_raw = &after_open[..close];
        let ipv6: Ipv6Addr = ipv6_raw.parse().ok()?;
        if !is_public_ipv6(ipv6) {
            return None;
        }
        let trailing = &after_open[close + 1..];
        let port = if trailing.is_empty() {
            None
        } else {
            Some(trailing.strip_prefix(':')?)
        };
        (format!("[{ipv6}]"), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return None;
        }
        let (host_raw, port) = if let Some((h, p)) = authority.split_once(':') {
            if p.contains(':') {
                return None;
            }
            (h, Some(p))
        } else {
            (authority, None)
        };
        if let Ok(ipv4) = host_raw.parse::<Ipv4Addr>() {
            if !is_public_ipv4(ipv4) {
                return None;
            }
            (ipv4.to_string(), port)
        } else {
            if !is_valid_hostname(host_raw) {
                return None;
            }
            let host = host_raw.to_ascii_lowercase();
            if host == "localhost" || host.ends_with(".localhost") {
                return None;
            }
            (host, port)
        }
    };

    if let Some(port_str) = port_opt {
        if port_str != "443" {
            return None;
        }
    }
    Some(host)
}

/// Returns `true` only when `url` uses canonical HTTPS on the standard port (`443` or implicit)
/// without embedded URL credentials (`user:pass@`) and with a valid non-local hostname or public IP.
pub fn is_safe_https_default_origin(url: &str) -> bool {
    extract_safe_https_host(url).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_label_and_hostname_validation_follow_rfc1035_and_reject_ips() {
        assert!(is_valid_hostname_label("a"));
        assert!(is_valid_hostname_label("api-v2"));
        assert!(is_valid_hostname_label(&"a".repeat(63)));
        assert!(!is_valid_hostname_label(""));
        assert!(!is_valid_hostname_label(&"a".repeat(64)));
        assert!(!is_valid_hostname_label("-leading"));
        assert!(!is_valid_hostname_label("trailing-"));
        assert!(!is_valid_hostname_label("under_score"));
        assert!(!is_valid_hostname_label("bad\nchar"));

        for valid in [
            "api.openai.com",
            "API.DeepSeek.com",
            "my-gateway.internal",
            "123.example.com",
            "host-1",
            "localhost",
        ] {
            assert!(is_valid_hostname(valid), "expected valid hostname: {valid}");
        }
        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        assert!(too_long.len() > 253);
        for invalid in [
            "",
            ".example.com",
            "example.com.",
            "a..b.com",
            "127.0.0.1",
            "8.8.8.8",
            "::1",
            "[::1]",
            "2130706433",
            "0x7f000001",
            "0x7f.1",
            "127.1",
            "0177.0.0.1",
            "bad host.com",
            "bad\nhost.com",
            too_long.as_str(),
        ] {
            assert!(
                !is_valid_hostname(invalid),
                "expected invalid hostname: {invalid}"
            );
        }
    }

    #[test]
    fn normalize_allow_domain_validates_exact_and_wildcard_domains() {
        assert_eq!(normalize_allow_domain("crates.io").unwrap(), "crates.io");
        assert_eq!(normalize_allow_domain("*.npmjs.org").unwrap(), "npmjs.org");
        assert_eq!(
            normalize_allow_domain("  API.GitHub.COM ").unwrap(),
            "api.github.com"
        );
        assert_eq!(
            normalize_allow_domain("*.sub.example.com").unwrap(),
            "sub.example.com"
        );

        for bad in [
            "",
            "   ",
            "*",
            "*.",
            "*.com",
            "*.org",
            "*.*.npmjs.org",
            "foo.*.org",
            ".crates.io",
            "crates.io.",
            "https://crates.io",
            "crates.io:443",
            "user@crates.io",
            "crates.io/path",
            "crates.io\n",
            "\tcrates.io",
            "crates .io",
            "localhost",
            "sub.localhost",
            "*.localhost",
            "127.0.0.1",
            "8.8.8.8",
            "[::1]",
            "2130706433",
            "0x7f.1",
        ] {
            assert!(
                normalize_allow_domain(bad).is_err(),
                "expected error for `{bad}`"
            );
        }
    }

    #[test]
    fn loopback_host_and_url_classifiers_cover_v4_v6_mapped_and_reject_tricks() {
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "LOCALHOST.",
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "[::1]",
            "0:0:0:0:0:0:0:1",
            "[0:0:0:0:0:0:0:1]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::ffff:7f00:1",
            "[::ffff:7f00:1]",
        ] {
            assert!(is_loopback_host(host), "expected loopback host: {host}");
        }
        for non_loopback in [
            "",
            "0.0.0.0",
            "::",
            "[::]",
            "10.0.0.1",
            "8.8.8.8",
            "169.254.169.254",
            "localhost.evil.com",
            "sub.localhost",
            "[127.0.0.1]",
            "::ffff:10.0.0.1",
            "::ffff:8.8.8.8",
            "localhost\n",
        ] {
            assert!(
                !is_loopback_host(non_loopback),
                "expected non-loopback host: {non_loopback}"
            );
        }

        for url in [
            "http://127.0.0.1:8080/v1/chat/completions",
            "https://127.0.0.1/v1",
            "http://127.255.1.2/v1",
            "http://[::1]:8080/v1",
            "http://[0:0:0:0:0:0:0:1]:8080/v1",
            "http://[::ffff:127.0.0.1]:8080/v1",
            "http://localhost:3000/v1",
            "http://LOCALHOST./v1",
            "HTTPS://localhost/v1?ok=1#frag",
        ] {
            assert!(is_loopback_url(url), "expected loopback url: {url}");
        }
        for url in [
            "https://api.openai.com/v1",
            "http://203.0.113.1/v1",
            "http://0.0.0.0:8080/v1",
            "http://[::]:8080/v1",
            "http://localhost.evil.com/v1",
            "http://169.254.169.254/latest/meta-data",
            "http://user:pass@127.0.0.1:8080/v1",
            "http://@localhost/v1",
            "http://localhost\n/v1",
            "http://127.0.0.1\\v1",
            "http://localhost:/v1",
            "http://localhost:99999/v1",
            "ftp://127.0.0.1/file",
        ] {
            assert!(!is_loopback_url(url), "expected non-loopback url: {url}");
        }
    }

    #[test]
    fn public_ip_classifiers_block_all_non_global_v4_and_v6_ranges() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "192.168.255.254",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:8.8.8.8",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2002:7f00:0001::1",
            "2002:0101:0101::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "expected non-public IP: {blocked}");
        }

        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "140.82.121.4",
            "100.63.255.254",
            "100.128.0.1",
            "172.15.255.254",
            "172.32.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_ip(ip), "expected public IP: {allowed}");
        }
    }

    #[test]
    fn safe_https_origin_rejects_private_and_non_public_ips_and_shorthands() {
        for allowed in [
            "https://api.openai.com/v1",
            "https://api.openai.com:443/v1",
            "https://my-gateway.internal/v1",
            "https://1.1.1.1/v1",
            "https://[2606:4700:4700::1111]/v1",
            "https://[2606:4700:4700::1111]:443/v1",
        ] {
            assert!(
                is_safe_https_default_origin(allowed),
                "expected safe origin: {allowed}"
            );
        }

        for rejected in [
            "https://10.0.0.5/v1",
            "https://172.16.0.1/v1",
            "https://192.168.1.1/v1",
            "https://100.64.0.1/v1",
            "https://169.254.169.254/v1",
            "https://127.0.0.1/v1",
            "https://0x7f.1/v1",
            "https://2130706433/v1",
            "https://[2001:db8::1]/v1",
            "https://[fc00::1]/v1",
            "https://[fe80::1]/v1",
            "https://[::ffff:8.8.8.8]/v1",
            "https://[64:ff9b::127.0.0.1]/v1",
            "https://[2002:7f00:1::1]/v1",
        ] {
            assert!(
                !is_safe_https_default_origin(rejected),
                "expected rejected origin: {rejected}"
            );
        }
    }
}
