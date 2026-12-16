//! Shared bounded HTTP egress with validated numeric TCP targets, original TLS SNI, explicit-only
//! proxy handling, and Corin cooperative cancellation.
//!
//! Mirrors iCode's `WebEgressRuntime` + `ValidatedAsyncTransport` while reusing Elfin's `reqwest`,
//! `native-tls`, `tokio-native-tls`, and `corin::core::run_blocking_io` (zero new crates).

use crate::config::{ProxyDnsMode, WebEgressConfig};
use crate::error::{WebError, WebResult};
use crate::gzip::{gunzip_bounded, BODY_LIMIT};
use crate::policy::DestinationPolicy;
use crate::url_norm::{
    is_fake_ip_range, is_restricted_ip, literal_address, names_this_host, normalize_origin,
    normalize_url, url_effective_port, url_host_unbracketed, FAKE_IP_HINT, WIRE_URL_LIMIT,
};
use corin::core::{run_blocking_io, CancelToken};
use futures_util::Future;
use http::HeaderMap;
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use url::Url;

/// Maximum concurrent outbound web requests across a single runtime build (matches iCode).
pub const MAX_CONCURRENT_WEB_REQUESTS: usize = 3;

/// Connect timeout for every fallback address except the final one (prevents black-holed IPv6
/// routes from exhausting the whole execution deadline).
const FALLBACK_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Hard cap on custom enterprise CA PEM bundle reads (16 MiB, matches `elfin-provider`).
const MAX_CA_CERT_BYTES: usize = 16 * 1024 * 1024;

const PEM_CERT_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &[u8] = b"-----END CERTIFICATE-----";
const PEM_TRUSTED_BEGIN: &[u8] = b"-----BEGIN TRUSTED CERTIFICATE-----";
const PEM_TRUSTED_END: &[u8] = b"-----END TRUSTED CERTIFICATE-----";

const USER_AGENT: &str = "Elfin-Web/1.0";

/// Boxed future returned by [`UpstreamResolver::resolve`].
pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

/// Pluggable DNS resolver so unit/integration tests can route public hostnames to local mock
/// listeners without weakening production SSRF enforcement.
pub trait UpstreamResolver: Send + Sync + std::fmt::Debug {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a>;
}

/// Production DNS resolver querying host DNS via `tokio::net::lookup_host`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProductionDnsResolver;

impl UpstreamResolver for ProductionDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a> {
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
            let mut deduped = Vec::with_capacity(addrs.len());
            for addr in addrs {
                if !deduped.contains(&addr) {
                    deduped.push(addr);
                }
            }
            Ok(deduped)
        })
    }
}

/// Outbound HTTP request submitted through [`WebEgressRuntime`].
#[derive(Debug, Clone)]
pub struct WebHttpRequest {
    pub method: reqwest::Method,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<Vec<u8>>,
    pub operation_timeout: Duration,
    pub decompress_gzip: bool,
    /// When `true`, caller inspects 3xx status and `Location` header manually (e.g. `web_fetch`).
    pub allow_redirect_status: bool,
}

/// Bounded HTTP response returned by [`WebEgressRuntime::send`].
#[derive(Debug, Clone)]
pub struct WebHttpResponse {
    pub status: u16,
    pub content_type: String,
    pub location: Option<String>,
    pub retry_after: Option<String>,
    pub body: Vec<u8>,
}

/// Build-scoped concurrency gate, explicit proxy settings, and optional custom CA certificates.
///
/// Never holds a global connection pool; every outbound call builds a short-lived execution-owned
/// transport with `no_proxy()` (or explicit proxy) and zero ambient cookies.
#[derive(Clone)]
pub struct WebEgressRuntime {
    proxy_url: Option<String>,
    proxy_dns: ProxyDnsMode,
    allow_fake_ip_dns: bool,
    gate: Arc<Semaphore>,
    resolver: Arc<dyn UpstreamResolver>,
    extra_ca_pems: Arc<Vec<Vec<u8>>>,
}

impl WebEgressRuntime {
    /// Construct a runtime from validated [`WebEgressConfig`], loading any custom CA bundle off
    /// the Tokio worker via `corin::core::run_blocking_io`.
    pub async fn build(
        cfg: &WebEgressConfig,
        resolver: Arc<dyn UpstreamResolver>,
        cancel: CancelToken,
    ) -> WebResult<Self> {
        let proxy_url = match cfg
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(normalize_origin(raw)?),
            None => None,
        };
        let extra_ca_pems = match cfg
            .ca_cert_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(path) => load_ca_pem_blocks(path, cancel).await?,
            None => Vec::new(),
        };
        Ok(Self {
            proxy_url,
            proxy_dns: cfg.proxy_dns,
            allow_fake_ip_dns: cfg.allow_fake_ip_dns,
            gate: Arc::new(Semaphore::new(MAX_CONCURRENT_WEB_REQUESTS)),
            resolver,
            extra_ca_pems: Arc::new(extra_ca_pems),
        })
    }

    pub fn proxy_origin(&self) -> Option<&str> {
        self.proxy_url.as_deref()
    }

    pub fn proxy_dns(&self) -> ProxyDnsMode {
        self.proxy_dns
    }

    /// Acquire one of the 3 shared concurrency permits, honoring cooperative cancellation and
    /// deadline.
    pub async fn acquire_permit(
        &self,
        cancel: &CancelToken,
    ) -> WebResult<tokio::sync::OwnedSemaphorePermit> {
        let gate = Arc::clone(&self.gate);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(WebError::cancelled("web request cancelled")),
            permit = gate.acquire_owned() => permit.map_err(|_| WebError::new("connection_failed")),
        }
    }

    /// Execute one bounded HTTP request under `policy`, validating DNS/IPs and TLS identity.
    pub async fn send(
        &self,
        policy: &DestinationPolicy,
        req: &WebHttpRequest,
        cancel: &CancelToken,
    ) -> WebResult<WebHttpResponse> {
        if cancel.is_cancelled() {
            return Err(WebError::cancelled("web request cancelled"));
        }
        let norm_url = normalize_url(&req.url, WIRE_URL_LIMIT, false)?;
        let origin = policy.check(&norm_url)?;
        let host = url_host_unbracketed(&norm_url)?;
        let port = url_effective_port(&norm_url)?;
        let private_granted = policy.allows_private(&origin);

        if let Some(proxy_origin) = self.proxy_url.as_deref() {
            if self.proxy_dns == ProxyDnsMode::Remote {
                return self
                    .send_via_remote_dns_proxy(
                        proxy_origin,
                        &norm_url,
                        &host,
                        private_granted,
                        req,
                        cancel,
                    )
                    .await;
            }
            let addrs = self
                .resolve_and_validate_addrs(&host, port, private_granted, cancel)
                .await?;
            let ipv4_addrs: Vec<SocketAddr> =
                addrs.into_iter().filter(SocketAddr::is_ipv4).collect();
            if ipv4_addrs.is_empty() {
                return Err(WebError::new("proxy_ipv6_unsupported"));
            }
            return self
                .send_via_local_dns_proxy(
                    LocalProxyTarget {
                        proxy_origin,
                        norm_url: &norm_url,
                        logical_host: &host,
                        target_port: port,
                        ipv4_addrs: &ipv4_addrs,
                    },
                    req,
                    cancel,
                )
                .await;
        }

        let addrs = self
            .resolve_and_validate_addrs(&host, port, private_granted, cancel)
            .await?;
        self.send_direct_pinned(&norm_url, &host, &addrs, req, cancel)
            .await
    }

    async fn resolve_and_validate_addrs(
        &self,
        host: &str,
        port: u16,
        private_granted: bool,
        cancel: &CancelToken,
    ) -> WebResult<Vec<SocketAddr>> {
        if !private_granted && names_this_host(host) {
            return Err(WebError::new("private_address_blocked"));
        }
        if let Some(ip) = literal_address(host) {
            if !private_granted && is_restricted_ip(ip) {
                let hint = if is_fake_ip_range(ip) {
                    FAKE_IP_HINT
                } else {
                    ""
                };
                return Err(WebError::new("private_address_blocked").with_hint(hint));
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let addrs = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(WebError::cancelled("web DNS lookup cancelled")),
            res = self.resolver.resolve(host, port) => {
                res.map_err(|_| WebError::new("dns_failure"))?
            }
        };
        if addrs.is_empty() {
            return Err(WebError::new("dns_failure"));
        }
        if !private_granted
            && addrs.iter().any(|a| {
                let ip = a.ip();
                is_restricted_ip(ip) && !(self.allow_fake_ip_dns && is_fake_ip_range(ip))
            })
        {
            let fake_ip = addrs.iter().any(|a| is_fake_ip_range(a.ip()));
            let hint = if fake_ip { FAKE_IP_HINT } else { "" };
            return Err(WebError::new("private_address_blocked").with_hint(hint));
        }
        Ok(addrs)
    }

    async fn send_direct_pinned(
        &self,
        norm_url: &str,
        host: &str,
        addrs: &[SocketAddr],
        req: &WebHttpRequest,
        cancel: &CancelToken,
    ) -> WebResult<WebHttpResponse> {
        let mut last_err = WebError::new("dns_failure");
        for (idx, &addr) in addrs.iter().enumerate() {
            let is_last = idx + 1 == addrs.len();
            let connect_timeout = if is_last {
                req.operation_timeout
            } else {
                req.operation_timeout.min(FALLBACK_CONNECT_TIMEOUT)
            };
            let client = self.build_reqwest_client(
                None,
                Some((host, addr)),
                connect_timeout,
                req.operation_timeout,
            )?;
            match execute_reqwest_call(&client, norm_url, req, cancel).await {
                Ok(resp) => return Ok(resp),
                Err((err, can_try_next_addr)) => {
                    if can_try_next_addr && !is_last {
                        last_err = err;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err)
    }

    async fn send_via_remote_dns_proxy(
        &self,
        proxy_origin: &str,
        norm_url: &str,
        host: &str,
        private_granted: bool,
        req: &WebHttpRequest,
        cancel: &CancelToken,
    ) -> WebResult<WebHttpResponse> {
        if let Some(ip) = literal_address(host) {
            if ip.is_ipv6() {
                return Err(WebError::new("proxy_ipv6_unsupported"));
            }
            if !private_granted && is_restricted_ip(ip) {
                return Err(WebError::new("private_address_blocked"));
            }
        } else if !private_granted && names_this_host(host) {
            return Err(WebError::new("private_address_blocked"));
        }
        let client = self.build_reqwest_client(
            Some(proxy_origin),
            None,
            req.operation_timeout,
            req.operation_timeout,
        )?;
        execute_reqwest_call(&client, norm_url, req, cancel)
            .await
            .map_err(|(e, _)| e)
    }

    async fn send_via_local_dns_proxy(
        &self,
        target: LocalProxyTarget<'_>,
        req: &WebHttpRequest,
        cancel: &CancelToken,
    ) -> WebResult<WebHttpResponse> {
        let parsed_target =
            Url::parse(target.norm_url).map_err(|_| WebError::new("invalid_url"))?;
        let target_is_https = parsed_target.scheme() == "https";
        let parsed_proxy =
            Url::parse(target.proxy_origin).map_err(|_| WebError::new("invalid_url"))?;
        let proxy_host = url_host_unbracketed(target.proxy_origin)?;
        let proxy_port = url_effective_port(target.proxy_origin)?;
        let proxy_is_https = parsed_proxy.scheme() == "https";

        let mut last_err = WebError::new("dns_failure");
        for (idx, &addr) in target.ipv4_addrs.iter().enumerate() {
            let is_last = idx + 1 == target.ipv4_addrs.len();
            let connect_timeout = if is_last {
                req.operation_timeout
            } else {
                req.operation_timeout.min(FALLBACK_CONNECT_TIMEOUT)
            };
            let fut = send_http1_over_pinned_proxy(PinnedProxyCall {
                proxy_host: &proxy_host,
                proxy_port,
                proxy_is_https,
                target_addr: addr,
                target_is_https,
                logical_host: target.logical_host,
                target_port: target.target_port,
                parsed_target: &parsed_target,
                req,
                extra_ca_pems: &self.extra_ca_pems,
                connect_timeout,
                cancel,
            });
            match fut.await {
                Ok(resp) => return Ok(resp),
                Err((err, can_try_next)) => {
                    if can_try_next && !is_last {
                        last_err = err;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err)
    }

    fn build_reqwest_client(
        &self,
        proxy_origin: Option<&str>,
        pinned: Option<(&str, SocketAddr)>,
        connect_timeout: Duration,
        total_timeout: Duration,
    ) -> WebResult<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .timeout(total_timeout)
            .pool_max_idle_per_host(0)
            .user_agent(USER_AGENT);
        if let Some(proxy_url) = proxy_origin {
            let proxy = reqwest::Proxy::all(proxy_url)
                .map_err(|_| WebError::config("Invalid proxy URL"))?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }
        if let Some((host, addr)) = pinned {
            builder = builder.resolve(host, addr);
        }
        for pem in self.extra_ca_pems.iter() {
            let cert = reqwest::Certificate::from_pem(pem)
                .map_err(|_| WebError::config("Invalid CA certificate PEM"))?;
            builder = builder.add_root_certificate(cert);
        }
        builder
            .build()
            .map_err(|_| WebError::new("connection_failed"))
    }
}

async fn execute_reqwest_call(
    client: &reqwest::Client,
    norm_url: &str,
    req: &WebHttpRequest,
    cancel: &CancelToken,
) -> Result<WebHttpResponse, (WebError, bool)> {
    let mut rb = client.request(req.method.clone(), norm_url);
    for (k, v) in &req.headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if let Some(ref body) = req.body {
        rb = rb.body(body.clone());
    }
    let mut resp = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err((WebError::cancelled("web request cancelled"), false)),
        res = rb.send() => match res {
            Ok(r) => r,
            Err(err) => {
                let can_try_next = err.is_connect() && is_retryable_reqwest(&err);
                let retryable = is_retryable_reqwest(&err);
                return Err((WebError::new("connection_failed").with_retryable(retryable), can_try_next));
            }
        }
    };
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let content_type = header_str(&headers, "content-type")
        .unwrap_or("application/octet-stream")
        .to_string();
    let location = header_str(&headers, "location").map(str::to_string);
    let retry_after = header_str(&headers, "retry-after").map(str::to_string);

    if req.allow_redirect_status && is_redirect_status(status) {
        return Ok(WebHttpResponse {
            status,
            content_type,
            location,
            retry_after,
            body: Vec::new(),
        });
    }
    if let Err(err) = check_status_with_retry_after(status, retry_after.as_deref()) {
        return Err((err, false));
    }

    if let Some(cl_raw) = header_str(&headers, "content-length") {
        let cl = cl_raw
            .trim()
            .parse::<usize>()
            .map_err(|_| (WebError::new("protocol_error"), false))?;
        if cl > BODY_LIMIT {
            return Err((WebError::new("response_too_large"), false));
        }
    }
    let encoding = header_str(&headers, "content-encoding")
        .unwrap_or("identity")
        .trim()
        .to_ascii_lowercase();
    let is_gzip = match (encoding.as_str(), req.decompress_gzip) {
        ("identity" | "", _) => false,
        ("gzip", true) => true,
        _ => return Err((WebError::new("unsupported_content_encoding"), false)),
    };

    let mut wire = Vec::new();
    loop {
        let chunk_opt = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err((WebError::cancelled("web response cancelled"), false)),
            res = resp.chunk() => match res {
                Ok(c) => c,
                Err(err) => {
                    return Err((
                        WebError::new("connection_failed").with_retryable(is_retryable_reqwest(&err)),
                        false,
                    ));
                }
            }
        };
        let Some(chunk) = chunk_opt else { break };
        if wire.len().saturating_add(chunk.len()) > BODY_LIMIT {
            return Err((WebError::new("response_too_large"), false));
        }
        wire.extend_from_slice(&chunk);
    }

    let body = if is_gzip {
        run_blocking_io(cancel.clone(), move |_| gunzip_bounded(&wire, BODY_LIMIT))
            .await
            .map_err(|_| (WebError::cancelled("gzip decode cancelled"), false))?
            .map_err(|e| (e, false))?
    } else {
        wire
    };

    Ok(WebHttpResponse {
        status,
        content_type,
        location,
        retry_after,
        body,
    })
}

fn is_retryable_reqwest(err: &reqwest::Error) -> bool {
    if err.is_timeout() || err.is_connect() {
        // Never retry TLS certificate validation failures.
        let msg = err.to_string().to_ascii_lowercase();
        if msg.contains("certificate") || msg.contains("tls") || msg.contains("ssl") {
            return false;
        }
        return true;
    }
    false
}

/// Validate HTTP status code without ever disclosing non-2xx upstream response bodies.
pub fn check_status(status: u16) -> WebResult<()> {
    check_status_with_retry_after(status, None)
}

fn check_status_with_retry_after(status: u16, retry_after: Option<&str>) -> WebResult<()> {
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

pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

// ============================================================================
// Local-DNS IP-Pinned Proxy Tunnel (`proxy_dns = "local"`)
// ============================================================================

struct LocalProxyTarget<'a> {
    proxy_origin: &'a str,
    norm_url: &'a str,
    logical_host: &'a str,
    target_port: u16,
    ipv4_addrs: &'a [SocketAddr],
}

struct PinnedProxyCall<'a> {
    proxy_host: &'a str,
    proxy_port: u16,
    proxy_is_https: bool,
    target_addr: SocketAddr,
    target_is_https: bool,
    logical_host: &'a str,
    target_port: u16,
    parsed_target: &'a Url,
    req: &'a WebHttpRequest,
    extra_ca_pems: &'a [Vec<u8>],
    connect_timeout: Duration,
    cancel: &'a CancelToken,
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

async fn send_http1_over_pinned_proxy(
    call: PinnedProxyCall<'_>,
) -> Result<WebHttpResponse, (WebError, bool)> {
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
        // Tunnel CONNECT to validated numeric IPv4; verify target TLS cert against logical_host.
        let connect_req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nProxy-Connection: close\r\n\r\n",
            call.target_addr, call.target_addr
        );
        proxy_stream
            .write_all(connect_req.as_bytes())
            .await
            .map_err(|_| {
                (
                    WebError::new("connection_failed").with_retryable(true),
                    true,
                )
            })?;
        let connect_status = read_connect_status(&mut proxy_stream, call.cancel).await?;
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
        call.req.method.as_str(),
        request_target
    );
    for (k, v) in &call.req.headers {
        raw_req.push_str(k);
        raw_req.push_str(": ");
        raw_req.push_str(v);
        raw_req.push_str("\r\n");
    }
    if let Some(ref body) = call.req.body {
        raw_req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw_req.push_str("\r\n");

    let io_fut = async {
        stream
            .write_all(raw_req.as_bytes())
            .await
            .map_err(|_| WebError::new("connection_failed").with_retryable(false))?;
        if let Some(ref body) = call.req.body {
            stream
                .write_all(body)
                .await
                .map_err(|_| WebError::new("connection_failed").with_retryable(false))?;
        }
        stream
            .flush()
            .await
            .map_err(|_| WebError::new("connection_failed").with_retryable(false))?;
        read_http1_response(stream, call.req, call.cancel).await
    };

    tokio::select! {
        biased;
        _ = call.cancel.cancelled() => Err((WebError::cancelled("web request cancelled"), false)),
        res = tokio::time::timeout(call.req.operation_timeout, io_fut) => match res {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) => Err((err, false)),
            Err(_) => Err((WebError::new("connection_failed").with_retryable(true), false)),
        }
    }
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

async fn read_http1_response(
    stream: Box<dyn AsyncReadWrite>,
    req: &WebHttpRequest,
    cancel: &CancelToken,
) -> WebResult<WebHttpResponse> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .await
        .map_err(|_| WebError::new("connection_failed"))?;
    if n == 0 {
        return Err(WebError::new("protocol_error"));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| WebError::new("protocol_error"))?;

    let mut headers = BTreeMap::new();
    let mut header_bytes = status_line.len();
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .await
            .map_err(|_| WebError::new("connection_failed"))?;
        if read == 0 {
            return Err(WebError::new("protocol_error"));
        }
        header_bytes = header_bytes.saturating_add(read);
        if header_bytes > 64 * 1024 {
            return Err(WebError::new("protocol_error"));
        }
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

    if req.allow_redirect_status && is_redirect_status(status) {
        return Ok(WebHttpResponse {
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
    let is_gzip = match (encoding.as_str(), req.decompress_gzip) {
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
        let mut buf = vec![0u8; cl];
        reader
            .read_exact(&mut buf)
            .await
            .map_err(|_| WebError::new("protocol_error"))?;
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

    Ok(WebHttpResponse {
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
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .await
            .map_err(|_| WebError::new("protocol_error"))?;
        if n == 0 {
            return Err(WebError::new("protocol_error"));
        }
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_hex, 16).map_err(|_| WebError::new("protocol_error"))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > BODY_LIMIT {
            return Err(WebError::new("response_too_large"));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .await
            .map_err(|_| WebError::new("protocol_error"))?;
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

// ============================================================================
// Enterprise PEM CA Bundle Loader (offloaded via `run_blocking_io`)
// ============================================================================

async fn load_ca_pem_blocks(path: &str, cancel: CancelToken) -> WebResult<Vec<Vec<u8>>> {
    let pb = PathBuf::from(path);
    let label = path.to_string();
    let raw = run_blocking_io(cancel, move |_| -> WebResult<Vec<u8>> {
        use std::io::Read;
        let file = std::fs::File::open(&pb)
            .map_err(|e| WebError::config(format!("failed to read CA bundle `{label}`: {e}")))?;
        let mut buf = Vec::new();
        let cap = (MAX_CA_CERT_BYTES as u64).saturating_add(1);
        file.take(cap)
            .read_to_end(&mut buf)
            .map_err(|e| WebError::config(format!("failed to read CA bundle `{label}`: {e}")))?;
        if buf.len() > MAX_CA_CERT_BYTES {
            return Err(WebError::config("CA bundle exceeds 16 MiB limit"));
        }
        Ok(buf)
    })
    .await
    .map_err(|_| WebError::cancelled("CA bundle load cancelled"))??;

    extract_pem_certificates(&raw)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_pem_certificates(raw: &[u8]) -> WebResult<Vec<Vec<u8>>> {
    let mut certs = Vec::new();
    let mut rest = raw;
    loop {
        let std_pos = find_subslice(rest, PEM_CERT_BEGIN);
        let tr_pos = find_subslice(rest, PEM_TRUSTED_BEGIN);
        let next = match (std_pos, tr_pos) {
            (Some(a), Some(b)) if a <= b => Some((a, PEM_CERT_BEGIN, PEM_CERT_END)),
            (Some(_), Some(b)) => Some((b, PEM_TRUSTED_BEGIN, PEM_TRUSTED_END)),
            (Some(a), None) => Some((a, PEM_CERT_BEGIN, PEM_CERT_END)),
            (None, Some(b)) => Some((b, PEM_TRUSTED_BEGIN, PEM_TRUSTED_END)),
            (None, None) => None,
        };
        let Some((begin, bm, em)) = next else { break };
        let after = &rest[begin + bm.len()..];
        let end_rel = find_subslice(after, em)
            .ok_or_else(|| WebError::config("unterminated PEM block in CA bundle"))?;
        let body = &after[..end_rel];
        let mut normalized =
            Vec::with_capacity(PEM_CERT_BEGIN.len() + body.len() + PEM_CERT_END.len() + 1);
        normalized.extend_from_slice(PEM_CERT_BEGIN);
        normalized.extend_from_slice(body);
        normalized.extend_from_slice(PEM_CERT_END);
        normalized.push(b'\n');
        // Validate certificate parses cleanly before accepting.
        let _ = reqwest::Certificate::from_pem(&normalized)
            .map_err(|e| WebError::config(format!("invalid PEM certificate in CA bundle: {e}")))?;
        certs.push(normalized);
        rest = &rest[begin + bm.len() + end_rel + em.len()..];
    }
    if certs.is_empty() {
        return Err(WebError::config("CA bundle contains no CERTIFICATE blocks"));
    }
    Ok(certs)
}
