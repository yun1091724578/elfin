//! Tier-0 TLS / enterprise PEM CA bundle loader and hardened `reqwest` client builders.
//!
//! Scans raw PEM bytes (`&[u8]`) for ASCII `-----BEGIN CERTIFICATE-----` and
//! `-----BEGIN TRUSTED CERTIFICATE-----` markers without requiring the entire bundle file to be
//! valid UTF-8 (Mozilla/OS CA bundles routinely contain Latin-1 comments), and caps bundle reads
//! at [`MAX_CA_CERT_BYTES`] (16 MiB) offloaded via `corin::core::run_blocking_io`.

use crate::error::{ProviderError, ProviderErrorKind, Result};
use corin::core::{run_blocking_io, CancelToken};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Hard upper bound on CA PEM bundle size (16 MiB) for both in-memory and on-disk loads.
pub const MAX_CA_CERT_BYTES: usize = 16 * 1024 * 1024;

const PEM_CERT_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &[u8] = b"-----END CERTIFICATE-----";
const PEM_TRUSTED_CERT_BEGIN: &[u8] = b"-----BEGIN TRUSTED CERTIFICATE-----";
const PEM_TRUSTED_CERT_END: &[u8] = b"-----END TRUSTED CERTIFICATE-----";
const PEM_ANY_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";

/// Provenance of an active custom CA certificate bundle path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaCertSource {
    Explicit,
    ElfinCaCertEnv,
    SslCertFileEnv,
}

impl CaCertSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Explicit => "--ca-cert",
            Self::ElfinCaCertEnv => "ELFIN_CA_CERT",
            Self::SslCertFileEnv => "SSL_CERT_FILE",
        }
    }
}

/// Deterministic CA certificate path & source resolution with precedence:
/// 1. Explicit `explicit` path (trimmed, non-empty) -> [`CaCertSource::Explicit`]
/// 2. `ELFIN_CA_CERT` (`elfin_env`) -> [`CaCertSource::ElfinCaCertEnv`]
/// 3. `SSL_CERT_FILE` (`ssl_env`) -> [`CaCertSource::SslCertFileEnv`]
pub fn resolve_ca_cert_with_source_from(
    explicit: Option<&str>,
    elfin_env: Option<&str>,
    ssl_env: Option<&str>,
) -> Option<(PathBuf, CaCertSource)> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some((PathBuf::from(p), CaCertSource::Explicit));
    }
    if let Some(p) = elfin_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some((PathBuf::from(p), CaCertSource::ElfinCaCertEnv));
    }
    if let Some(p) = ssl_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some((PathBuf::from(p), CaCertSource::SslCertFileEnv));
    }
    None
}

/// Resolve enterprise CA certificate bundle path and its provenance from process environment
/// with precedence: explicit > `ELFIN_CA_CERT` > `SSL_CERT_FILE`.
pub fn resolve_ca_cert_with_source(explicit: Option<&str>) -> Option<(PathBuf, CaCertSource)> {
    if let Some(found) = resolve_ca_cert_with_source_from(explicit, None, None) {
        return Some(found);
    }
    let elfin_env = std::env::var("ELFIN_CA_CERT").ok();
    let ssl_env = std::env::var("SSL_CERT_FILE").ok();
    resolve_ca_cert_with_source_from(None, elfin_env.as_deref(), ssl_env.as_deref())
}

/// Resolve enterprise CA certificate bundle path with precedence:
/// 1. Explicit `configured` path (trimmed, non-empty)
/// 2. `ELFIN_CA_CERT` environment variable
/// 3. `SSL_CERT_FILE` environment variable
pub fn resolve_ca_cert_path(configured: Option<&str>) -> Option<String> {
    resolve_ca_cert_with_source(configured).map(|(p, _)| p.to_string_lossy().into_owned())
}

pub fn resolve_ca_cert_path_with<F>(configured: Option<&str>, mut env: F) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some((p, _)) = resolve_ca_cert_with_source_from(configured, None, None) {
        return Some(p.to_string_lossy().into_owned());
    }
    let elfin_env = env("ELFIN_CA_CERT");
    if let Some((p, _)) = resolve_ca_cert_with_source_from(None, elfin_env.as_deref(), None) {
        return Some(p.to_string_lossy().into_owned());
    }
    let ssl_env = env("SSL_CERT_FILE");
    resolve_ca_cert_with_source_from(None, None, ssl_env.as_deref())
        .map(|(p, _)| p.to_string_lossy().into_owned())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Find the earliest certificate BEGIN marker (`CERTIFICATE` or `TRUSTED CERTIFICATE`) in `bytes`.
fn find_next_pem_begin(bytes: &[u8]) -> Option<(usize, &'static [u8], &'static [u8])> {
    let std_pos = find_subslice(bytes, PEM_CERT_BEGIN);
    let trusted_pos = find_subslice(bytes, PEM_TRUSTED_CERT_BEGIN);
    match (std_pos, trusted_pos) {
        (Some(a), Some(b)) if a <= b => Some((a, PEM_CERT_BEGIN, PEM_CERT_END)),
        (Some(_), Some(b)) => Some((b, PEM_TRUSTED_CERT_BEGIN, PEM_TRUSTED_CERT_END)),
        (Some(a), None) => Some((a, PEM_CERT_BEGIN, PEM_CERT_END)),
        (None, Some(b)) => Some((b, PEM_TRUSTED_CERT_BEGIN, PEM_TRUSTED_CERT_END)),
        (None, None) => None,
    }
}

/// Parse one or more X.509 certificates from a PEM bundle (`-----BEGIN CERTIFICATE-----` or
/// `-----BEGIN TRUSTED CERTIFICATE-----` blocks) for `native-tls` (Windows Schannel, macOS
/// Security.framework, OpenSSL) root CA injection.
///
/// Tolerates non-UTF-8 / Latin-1 comments outside PEM blocks (common in Mozilla/OS CA bundles)
/// and enforces [`MAX_CA_CERT_BYTES`] (16 MiB).
pub fn parse_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<reqwest::Certificate>> {
    if pem_bytes.len() > MAX_CA_CERT_BYTES {
        return Err(ProviderError::new(
            ProviderErrorKind::Config,
            format!(
                "CA certificate PEM bundle exceeds maximum allowed size ({MAX_CA_CERT_BYTES} bytes)"
            ),
        ));
    }
    let mut certs = Vec::new();
    let mut rest = pem_bytes;
    while let Some((begin, begin_marker, end_marker)) = find_next_pem_begin(rest) {
        let after_begin = &rest[begin + begin_marker.len()..];
        let Some(end_rel) = find_subslice(after_begin, end_marker) else {
            return Err(ProviderError::new(
                ProviderErrorKind::Config,
                "unterminated PEM certificate block in CA bundle",
            ));
        };
        let body = &after_begin[..end_rel];
        if find_subslice(body, PEM_ANY_BEGIN_PREFIX).is_some() {
            return Err(ProviderError::new(
                ProviderErrorKind::Config,
                "unterminated PEM certificate block in CA bundle",
            ));
        }
        // Normalize `TRUSTED CERTIFICATE` header/footer to standard `CERTIFICATE` so native TLS
        // backends (including Windows Schannel and macOS Security.framework) accept OpenSSL
        // trusted-certificate bundles uniformly.
        let mut normalized =
            Vec::with_capacity(PEM_CERT_BEGIN.len() + body.len() + PEM_CERT_END.len() + 1);
        normalized.extend_from_slice(PEM_CERT_BEGIN);
        normalized.extend_from_slice(body);
        normalized.extend_from_slice(PEM_CERT_END);
        normalized.push(b'\n');
        let cert = reqwest::Certificate::from_pem(&normalized).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("invalid PEM certificate in CA bundle: {e}"),
            )
        })?;
        certs.push(cert);
        let end_abs = begin + begin_marker.len() + end_rel + end_marker.len();
        rest = &rest[end_abs..];
    }
    if certs.is_empty() {
        return Err(ProviderError::new(
            ProviderErrorKind::Config,
            "CA certificate PEM bundle contains no CERTIFICATE blocks",
        ));
    }
    Ok(certs)
}

/// Read a PEM CA bundle file off the Tokio executor via `corin::core::run_blocking_io`,
/// capping the read at [`MAX_CA_CERT_BYTES`] (16 MiB).
pub(crate) async fn read_ca_cert_file(path: &str) -> Result<Vec<u8>> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(ProviderError::new(
            ProviderErrorKind::Config,
            "ca_cert_path must not be empty",
        ));
    }
    let path_buf = PathBuf::from(trimmed);
    let display_path = trimmed.to_string();
    let display_for_io = display_path.clone();
    let read_res = run_blocking_io(CancelToken::new(), move |_| -> Result<Vec<u8>> {
        let file = std::fs::File::open(&path_buf).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("failed to read CA certificate bundle `{display_for_io}`: {e}"),
            )
        })?;
        let mut buf = Vec::new();
        let cap = (MAX_CA_CERT_BYTES as u64).saturating_add(1);
        file.take(cap).read_to_end(&mut buf).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("failed to read CA certificate bundle `{display_for_io}`: {e}"),
            )
        })?;
        if buf.len() > MAX_CA_CERT_BYTES {
            return Err(ProviderError::new(
                ProviderErrorKind::Config,
                format!(
                    "CA certificate bundle `{display_for_io}` exceeds maximum allowed size ({MAX_CA_CERT_BYTES} bytes)"
                ),
            ));
        }
        Ok(buf)
    })
    .await
    .map_err(|e| {
        ProviderError::new(
            ProviderErrorKind::Config,
            format!("failed to read CA certificate bundle `{display_path}`: {e}"),
        )
    })?;
    read_res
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

fn base_reqwest_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .tcp_keepalive(Duration::from_secs(30))
        .http2_keep_alive_interval(Duration::from_secs(20))
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .http2_keep_alive_while_idle(true)
        .redirect(reqwest::redirect::Policy::none())
}

fn attach_ca_pem(
    mut builder: reqwest::ClientBuilder,
    ca_pem: Option<&[u8]>,
) -> Result<reqwest::ClientBuilder> {
    if let Some(pem) = ca_pem {
        for cert in parse_pem_certificates(pem)? {
            builder = builder.add_root_certificate(cert);
        }
    }
    Ok(builder)
}

pub(crate) fn build_reqwest_client(ca_pem: Option<&[u8]>) -> Result<reqwest::Client> {
    attach_ca_pem(base_reqwest_client_builder(), ca_pem)?
        .build()
        .map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("failed to build reqwest client: {e}"),
            )
        })
}

pub(crate) fn build_loopback_hardened_client(ca_pem: Option<&[u8]>) -> Result<reqwest::Client> {
    attach_ca_pem(base_reqwest_client_builder(), ca_pem)?
        .no_proxy()
        .dns_resolver(Arc::new(LoopbackOnlyResolver))
        .build()
        .map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("failed to build loopback-only reqwest client: {e}"),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_ca_cert_path_respects_precedence_and_ignores_blank_values() {
        let mut env_both = |k: &str| match k {
            "ELFIN_CA_CERT" => Some("/etc/elfin-ca.pem".to_string()),
            "SSL_CERT_FILE" => Some("/etc/ssl-ca.pem".to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_ca_cert_path_with(Some(" /custom/ca.pem "), &mut env_both).as_deref(),
            Some("/custom/ca.pem")
        );
        assert_eq!(
            resolve_ca_cert_path_with(Some("   "), &mut env_both).as_deref(),
            Some("/etc/elfin-ca.pem")
        );
        let mut env_ssl_only = |k: &str| match k {
            "ELFIN_CA_CERT" => Some("  ".to_string()),
            "SSL_CERT_FILE" => Some("/etc/ssl-ca.pem".to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_ca_cert_path_with(None, &mut env_ssl_only).as_deref(),
            Some("/etc/ssl-ca.pem")
        );
    }
}
