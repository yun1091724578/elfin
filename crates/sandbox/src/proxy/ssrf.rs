//! Single Source of Truth (SSOT) SSRF public-IP classifier and pluggable DNS/upstream resolver
//! shared across `proxy::server`, `proxy::broker`, and `fetch`.

pub use elfin_ir::net::{is_public_ip, is_public_ipv4, is_public_ipv6};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;

/// Boxed future returned by [`UpstreamResolver::resolve`].
pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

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
                if elfin_ir::net::env_blocks_external_egress() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "network egress blocked by CORIN_TEST_BLOCK_EXTERNAL_EGRESS for `{host}`"
                        ),
                    ));
                }
                return Ok(addrs);
            }
            if elfin_ir::net::env_blocks_external_egress() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "DNS resolution blocked by CORIN_TEST_BLOCK_EXTERNAL_EGRESS for `{host}`"
                    ),
                ));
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
