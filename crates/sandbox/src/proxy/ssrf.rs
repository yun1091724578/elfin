//! Single Source of Truth (SSOT) SSRF public-IP classifier and pluggable DNS/upstream resolver
//! shared across `proxy::server`, `proxy::broker`, and `fetch`.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

/// Boxed future returned by [`UpstreamResolver::resolve`].
pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

/// Returns `true` iff `ip` is a globally routable public IPv4 address.
///
/// Rejects unspecified (`0.0.0.0/8`), RFC 1918 private (`10/8`, `172.16/12`, `192.168/16`),
/// RFC 6598 CGNAT (`100.64/10`), loopback (`127/8`), link-local / cloud metadata
/// (`169.254/16`), IETF protocol / documentation / benchmarking / 6to4 relay ranges, multicast,
/// reserved, and broadcast (`224.0.0.0/3`).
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
/// Rejects unspecified (`::`), loopback (`::1`), ULA (`fc00::/7`), link-local (`fe80::/10`),
/// deprecated site-local (`fec0::/10`), multicast (`ff00::/8`), documentation (`2001:db8::/32`),
/// Teredo (`2001::/32`), benchmarking (`2001:2::/48`), ORCHID (`2001:10::/28`, `2001:20::/28`),
/// NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), IPv4-mapped/compatible addresses with non-public IPv4,
/// 6to4 (`2002::/16`) embedding non-public IPv4, and any address outside global unicast `2000::/3`.
pub fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        // Reject all IPv4-mapped / IPv4-compatible IPv6 literals for SSRF defense in depth
        // unless the embedded IPv4 itself is strictly public — and even for `::ffff:0:0/96`,
        // fail closed so IPv6-mapped IPv4 bypasses cannot sidestep IPv4 checks.
        let _ = v4;
        return false;
    }
    let seg = ip.segments();
    // ULA fc00::/7, link-local fe80::/10, site-local fec0::/10.
    if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Only global unicast 2000::/3 is eligible.
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    // Documentation 2001:db8::/32, Teredo 2001:0::/32, benchmarking 2001:2::/48,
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
    // 6to4 (2002::/16) embeds an IPv4 address in segments 1..2; reject if non-public.
    if seg[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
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

/// Verify that a resolved address set is non-empty and contains **exclusively** public IP addresses.
///
/// Fails closed with [`io::ErrorKind::PermissionDenied`] if ANY returned record points to a
/// loopback, private, link-local, metadata, or reserved network (mitigating dual-record DNS
/// rebinding).
pub fn validate_resolved_public_addrs(host: &str, addrs: &[SocketAddr]) -> io::Result<()> {
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no upstream addresses resolved for `{host}`"),
        ));
    }
    for addr in addrs {
        if !is_public_ip(addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SSRF blocked: upstream `{host}` resolved to non-public address {}",
                    addr.ip()
                ),
            ));
        }
    }
    Ok(())
}

/// Pluggable DNS / upstream address resolver.
///
/// Production uses [`ProductionDnsResolver`], which performs host DNS lookup and enforces
/// [`validate_resolved_public_addrs`]. Tests can inject a custom implementation to deterministically
/// route allowlisted domains to local mock listeners without modifying global DNS or weakening
/// production SSRF enforcement.
pub trait UpstreamResolver: Send + Sync + std::fmt::Debug {
    /// Resolve `(host, port)` into concrete pinned [`SocketAddr`] targets.
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a>;
}

/// Production DNS resolver enforcing fail-closed public-IP SSRF pinning on every lookup.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProductionDnsResolver;

impl UpstreamResolver for ProductionDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a> {
        Box::pin(async move {
            let trimmed = host.trim();
            let stripped = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(trimmed);
            if stripped.is_empty()
                || stripped.ends_with('.')
                || stripped
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid upstream host `{host}`"),
                ));
            }
            let lower = stripped.to_ascii_lowercase();
            if lower == "localhost" || lower.ends_with(".localhost") {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("SSRF blocked: loopback hostname `{host}` is forbidden"),
                ));
            }
            if let Ok(ip) = stripped.parse::<IpAddr>() {
                let addrs = vec![SocketAddr::new(ip, port)];
                validate_resolved_public_addrs(stripped, &addrs)?;
                return Ok(addrs);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((stripped, port)).await?.collect();
            validate_resolved_public_addrs(stripped, &addrs)?;
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_classifier_rejects_all_private_loopback_metadata_and_mapped_ips() {
        let forbidden = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "169.254.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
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
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:8.8.8.8",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
        ];
        for raw in forbidden {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                !is_public_ip(ip),
                "expected non-public IP to be blocked: {raw}"
            );
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "140.82.121.4",
            "172.15.255.254",
            "172.32.0.1",
            "100.63.255.254",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_public_ip(ip), "expected public IP to be allowed: {raw}");
        }
    }

    #[test]
    fn validate_resolved_public_addrs_fails_closed_if_any_record_is_private() {
        let mixed = vec![
            "1.1.1.1:443".parse().unwrap(),
            "169.254.169.254:443".parse().unwrap(),
        ];
        let err = validate_resolved_public_addrs("dual.example.com", &mixed).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let empty_err = validate_resolved_public_addrs("empty.example.com", &[]).unwrap_err();
        assert_eq!(empty_err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[tokio::test]
    async fn production_resolver_blocks_localhost_and_private_ip_literals() {
        let resolver = ProductionDnsResolver;
        for host in [
            "localhost",
            "sub.localhost",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "[::1]",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let err = resolver
                .resolve(host, 443)
                .await
                .expect_err(&format!("{host} must be blocked"));
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "host={host} err={err}"
            );
        }
    }
}
