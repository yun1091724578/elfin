//! Shared connection-pooled `reqwest::Client` backed by a fail-closed pinned DNS resolver
//! (`mod_tier("sandbox", "proxy::client", 2)`).
//!
//! Eliminates per-request `Client::builder().build()` overhead across both [`crate::proxy::broker`]
//! and [`crate::proxy::server`] while preserving strict pre-resolved SSRF address pinning and
//! refusing any unpinned host lookup.

use corin::core::sync::RwLock;
use corin::core::CancelToken;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderName, HeaderValue, ACCEPT_ENCODING};
use reqwest::{Client, Method, Url};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const MAX_PINNED_HOSTS: usize = 256;

/// Fail-closed `reqwest::dns::Resolve` implementation that returns ONLY pre-validated,
/// host-pinned [`SocketAddr`] records and never falls back to system DNS.
#[derive(Debug, Default)]
pub(crate) struct PinnedDnsResolver {
    entries: RwLock<BTreeMap<String, Vec<SocketAddr>>>,
}

impl PinnedDnsResolver {
    pub(crate) fn pin(&self, host: &str, addrs: Vec<SocketAddr>) -> io::Result<()> {
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("cannot pin zero addresses for `{host}`"),
            ));
        }
        let key = normalize_host_key(host);
        let mut guard = self.entries.write();
        if !guard.contains_key(&key) && guard.len() >= MAX_PINNED_HOSTS {
            if let Some(oldest) = guard.keys().next().cloned() {
                guard.remove(&oldest);
            }
        }
        guard.insert(key, addrs);
        Ok(())
    }
}

impl Resolve for PinnedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let key = normalize_host_key(name.as_str());
        let found = self.entries.read().get(&key).cloned();
        Box::pin(async move {
            match found {
                Some(addrs) if !addrs.is_empty() => {
                    let iter: Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                }
                _ => Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("unpinned host `{key}` rejected by PinnedDnsResolver"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

/// Shared, pooled `reqwest::Client` paired with its [`PinnedDnsResolver`].
#[derive(Debug, Clone)]
pub(crate) struct SharedPinnedClient {
    client: Client,
    resolver: Arc<PinnedDnsResolver>,
}

impl SharedPinnedClient {
    /// Build ONE pooled client with `.no_proxy()`, `.redirect(Policy::none())`, optional
    /// `.https_only(true)`, and fail-closed pinned DNS resolution.
    pub(crate) fn new(https_only: bool, connect_timeout: Duration) -> io::Result<Self> {
        let resolver = Arc::new(PinnedDnsResolver::default());
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .dns_resolver(Arc::clone(&resolver));
        if https_only {
            builder = builder.https_only(true);
        }
        let client = builder
            .build()
            .map_err(|e| io::Error::other(format!("shared pinned HTTP client init failed: {e}")))?;
        Ok(Self { client, resolver })
    }

    pub(crate) fn pin_host(&self, host: &str, addrs: Vec<SocketAddr>) -> io::Result<()> {
        self.resolver.pin(host, addrs)
    }

    /// Execute one host-pinned HTTP(S) request on the shared pooled client with optional
    /// forced `Accept-Encoding: identity`, bounded response body cap, and optional early abort
    /// on forbidden `Content-Encoding`.
    pub(crate) async fn execute_pinned(
        &self,
        req: PinnedHttpRequest,
        cancel: Option<&CancelToken>,
        shutdown: Option<&CancelToken>,
    ) -> Result<PinnedHttpResponse, PinnedHttpError> {
        let method = Method::from_bytes(req.method.as_bytes())
            .map_err(|_| PinnedHttpError::InvalidRequest("invalid HTTP method"))?;
        let url = Url::parse(&req.url)
            .map_err(|_| PinnedHttpError::InvalidRequest("invalid upstream URL"))?;
        if req.https_only && url.scheme() != "https" {
            return Err(PinnedHttpError::ForbiddenScheme);
        }
        if elfin_ir::net::env_blocks_external_egress()
            && req
                .resolved_addrs
                .iter()
                .any(|addr| !addr.ip().is_loopback())
        {
            return Err(PinnedHttpError::EgressBlockedInTest);
        }
        self.pin_host(&req.host, req.resolved_addrs)
            .map_err(|_| PinnedHttpError::UpstreamFailed)?;

        let mut builder = self.client.request(method, url).timeout(req.timeout);
        for (k, v) in &req.headers {
            if req.force_identity_encoding && k.eq_ignore_ascii_case("accept-encoding") {
                continue;
            }
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                builder = builder.header(name, val);
            }
        }
        if req.force_identity_encoding {
            builder = builder.header(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        }
        if !req.body.is_empty() {
            builder = builder.body(req.body);
        }

        let sent = await_or_cancel(builder.send(), cancel, shutdown)
            .await
            .ok_or(PinnedHttpError::Cancelled)?;
        let mut resp = sent.map_err(|_| PinnedHttpError::UpstreamFailed)?;
        if resp
            .content_length()
            .is_some_and(|len| len > req.max_response_body_bytes as u64)
        {
            return Err(PinnedHttpError::ResponseTooLarge);
        }

        let status = resp.status();
        let reason = status.canonical_reason().unwrap_or("OK").to_string();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|s| (k.as_str().to_string(), s.to_string()))
            })
            .collect();

        if req.abort_on_compressed && has_forbidden_content_encoding(&headers) {
            return Ok(PinnedHttpResponse {
                status: status.as_u16(),
                reason,
                headers,
                body: Vec::new(),
            });
        }

        let mut body = Vec::new();
        loop {
            let next = await_or_cancel(resp.chunk(), cancel, shutdown)
                .await
                .ok_or(PinnedHttpError::Cancelled)?;
            match next {
                Ok(Some(chunk)) => {
                    if body.len().saturating_add(chunk.len()) > req.max_response_body_bytes {
                        return Err(PinnedHttpError::ResponseTooLarge);
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => return Err(PinnedHttpError::BodyReadFailed),
            }
        }

        Ok(PinnedHttpResponse {
            status: status.as_u16(),
            reason,
            headers,
            body,
        })
    }
}

pub(crate) struct PinnedHttpRequest {
    pub method: String,
    pub url: String,
    pub host: String,
    pub resolved_addrs: Vec<SocketAddr>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub max_response_body_bytes: usize,
    pub https_only: bool,
    pub force_identity_encoding: bool,
    pub abort_on_compressed: bool,
}

pub(crate) struct PinnedHttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub(crate) enum PinnedHttpError {
    InvalidRequest(&'static str),
    ForbiddenScheme,
    EgressBlockedInTest,
    UpstreamFailed,
    ResponseTooLarge,
    BodyReadFailed,
    Cancelled,
}

pub(crate) fn has_forbidden_content_encoding(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, val)| {
        if !name.eq_ignore_ascii_case("content-encoding") {
            return false;
        }
        let trimmed = val.trim();
        !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity")
    })
}

async fn await_or_cancel<F: std::future::Future>(
    fut: F,
    cancel: Option<&CancelToken>,
    shutdown: Option<&CancelToken>,
) -> Option<F::Output> {
    match (cancel, shutdown) {
        (Some(c), Some(s)) => {
            tokio::select! {
                biased;
                () = c.cancelled() => None,
                () = s.cancelled() => None,
                res = fut => Some(res),
            }
        }
        (Some(c), None) => {
            tokio::select! {
                biased;
                () = c.cancelled() => None,
                res = fut => Some(res),
            }
        }
        (None, Some(s)) => {
            tokio::select! {
                biased;
                () = s.cancelled() => None,
                res = fut => Some(res),
            }
        }
        (None, None) => Some(fut.await),
    }
}

fn normalize_host_key(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pinned_dns_resolver_returns_pinned_addrs_and_fails_closed_on_unknown_host() {
        let shared = SharedPinnedClient::new(false, Duration::from_secs(5)).unwrap();
        let addr: SocketAddr = "140.82.121.6:443".parse().unwrap();
        shared.pin_host("API.GitHub.COM", vec![addr]).unwrap();

        let name: Name = "api.github.com".parse().unwrap();
        let resolved: Vec<SocketAddr> = shared.resolver.resolve(name).await.unwrap().collect();
        assert_eq!(resolved, vec![addr]);

        let unpinned: Name = "unpinned.example.com".parse().unwrap();
        assert!(shared.resolver.resolve(unpinned).await.is_err());
    }
}
