//! Host-side loopback HTTP `CONNECT`, forward-HTTP, and zero-trust credential broker server.
//!
//! Runs 100% safe Rust inside a caller-owned `Arc<corin::core::Fiber>` using `spawn_scoped` with
//! cooperative `CancelToken` shutdown and `tokio::sync::Semaphore` concurrency bounds.

use super::broker::{
    BrokerRequest, BrokerUpstreamTransport, CredentialBroker, ReqwestHttpsTransport,
};
use super::config::{EgressProxyPolicy, ProxyStatsSnapshot};
use super::http::{
    collect_connection_nominated, find_header, is_hop_by_hop, parse_connect_authority,
    read_http_head, read_request_body, write_http_response, write_simple_response, BodyReadError,
    HeadParseError, ParsedHttpHead,
};
use super::ssrf::{ProductionDnsResolver, UpstreamResolver};
use corin::core::{CancelToken, Fiber};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Client, Method, Url};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";

#[derive(Debug, Default)]
struct ProxyStatsAtomic {
    total_connections: AtomicU64,
    active_connections: AtomicU64,
    connect_allowed: AtomicU64,
    connect_denied_domain: AtomicU64,
    connect_denied_port: AtomicU64,
    connect_denied_ssrf: AtomicU64,
    forward_allowed: AtomicU64,
    forward_denied: AtomicU64,
    broker_requests_allowed: AtomicU64,
    broker_requests_denied: AtomicU64,
    broker_secrets_redacted: AtomicU64,
    malformed_requests: AtomicU64,
}

impl ProxyStatsAtomic {
    fn snapshot(&self) -> ProxyStatsSnapshot {
        ProxyStatsSnapshot {
            total_connections: self.total_connections.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            connect_allowed: self.connect_allowed.load(Ordering::Relaxed),
            connect_denied_domain: self.connect_denied_domain.load(Ordering::Relaxed),
            connect_denied_port: self.connect_denied_port.load(Ordering::Relaxed),
            connect_denied_ssrf: self.connect_denied_ssrf.load(Ordering::Relaxed),
            forward_allowed: self.forward_allowed.load(Ordering::Relaxed),
            forward_denied: self.forward_denied.load(Ordering::Relaxed),
            broker_requests_allowed: self.broker_requests_allowed.load(Ordering::Relaxed),
            broker_requests_denied: self.broker_requests_denied.load(Ordering::Relaxed),
            broker_secrets_redacted: self.broker_secrets_redacted.load(Ordering::Relaxed),
            malformed_requests: self.malformed_requests.load(Ordering::Relaxed),
        }
    }
}

struct ActiveConnGuard<'a>(&'a AtomicU64);

impl Drop for ActiveConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct ProxyShared {
    policy: EgressProxyPolicy,
    broker: CredentialBroker,
    resolver: Arc<dyn UpstreamResolver>,
    broker_transport: Arc<dyn BrokerUpstreamTransport>,
    stats: ProxyStatsAtomic,
    shutdown: CancelToken,
}

/// Active host-side loopback egress proxy and zero-trust credential broker.
#[derive(Debug)]
pub struct HostEgressProxy {
    listen_addr: SocketAddr,
    unix_socket_path: Option<PathBuf>,
    shared: Arc<ProxyShared>,
    accept_cancels: Vec<CancelToken>,
}

impl HostEgressProxy {
    /// Start a production host egress proxy on `127.0.0.1:0` (and `<unix_socket_dir>/proxy.sock`
    /// with mode `0600` on Unix when `unix_socket_dir` is `Some`), managed by `fiber`.
    pub async fn start(
        policy: EgressProxyPolicy,
        fiber: Arc<Fiber>,
        unix_socket_dir: Option<&Path>,
    ) -> io::Result<Arc<Self>> {
        Self::start_with_hooks(
            policy,
            fiber,
            unix_socket_dir,
            Arc::new(ProductionDnsResolver),
            None,
        )
        .await
    }

    /// Start a host egress proxy with injectable [`UpstreamResolver`] and optional
    /// [`BrokerUpstreamTransport`] hooks (used for deterministic offline integration tests).
    pub async fn start_with_hooks(
        policy: EgressProxyPolicy,
        fiber: Arc<Fiber>,
        unix_socket_dir: Option<&Path>,
        resolver: Arc<dyn UpstreamResolver>,
        broker_transport: Option<Arc<dyn BrokerUpstreamTransport>>,
    ) -> io::Result<Arc<Self>> {
        policy.validate()?;
        let broker = CredentialBroker::new(&policy.credential_routes)?;
        let transport: Arc<dyn BrokerUpstreamTransport> =
            broker_transport.unwrap_or_else(|| Arc::new(ReqwestHttpsTransport));

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let listen_addr = tcp_listener.local_addr()?;

        let shared = Arc::new(ProxyShared {
            policy,
            broker,
            resolver,
            broker_transport: transport,
            stats: ProxyStatsAtomic::default(),
            shutdown: CancelToken::new(),
        });
        let semaphore = Arc::new(Semaphore::new(shared.policy.max_concurrency));
        let tcp_cancel = spawn_tcp_accept_loop(
            tcp_listener,
            Arc::clone(&fiber),
            Arc::clone(&shared),
            Arc::clone(&semaphore),
        )?;

        #[cfg(unix)]
        let (accept_cancels, unix_socket_path) = if let Some(dir) = unix_socket_dir {
            let (uds_listener, sock_path) = bind_private_unix_socket(dir).await?;
            match spawn_unix_accept_loop(
                uds_listener,
                Arc::clone(&fiber),
                Arc::clone(&shared),
                Arc::clone(&semaphore),
            ) {
                Ok(uds_cancel) => (vec![tcp_cancel, uds_cancel], Some(sock_path)),
                Err(err) => {
                    shared.shutdown.cancel();
                    tcp_cancel.cancel();
                    let cleanup_path = sock_path;
                    let _ = corin::core::run_blocking_io(CancelToken::new(), move |_| {
                        let _ = std::fs::remove_file(&cleanup_path);
                    })
                    .await;
                    return Err(err);
                }
            }
        } else {
            (vec![tcp_cancel], None)
        };

        #[cfg(not(unix))]
        let (accept_cancels, unix_socket_path) = {
            let _ = unix_socket_dir;
            (vec![tcp_cancel], None)
        };

        Ok(Arc::new(Self {
            listen_addr,
            unix_socket_path,
            shared,
            accept_cancels,
        }))
    }

    /// Loopback TCP address (`127.0.0.1:<port>`) where this proxy is listening.
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Canonical `http://127.0.0.1:<port>` proxy base URL.
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.listen_addr)
    }

    /// Path to the host Unix domain socket (`proxy.sock`) on Unix when enabled, else `None`.
    pub fn unix_socket_path(&self) -> Option<&Path> {
        self.unix_socket_path.as_deref()
    }

    /// Snapshot of runtime traffic, denial, and redaction counters.
    pub fn stats(&self) -> ProxyStatsSnapshot {
        self.shared.stats.snapshot()
    }

    /// Return the per-session placeholder token for `route_id` (never exposes real secrets).
    pub fn broker_placeholder(&self, route_id: &str) -> Option<&str> {
        self.shared.broker.placeholder_for(route_id)
    }

    /// Build the host-injected environment variables passed to sandboxed children.
    pub fn child_env_vars(&self, proxy_base_url: &str) -> Vec<(String, String)> {
        let base = proxy_base_url.trim_end_matches('/');
        let mut vars = vec![
            ("HTTP_PROXY".to_string(), base.to_string()),
            ("HTTPS_PROXY".to_string(), base.to_string()),
            ("ALL_PROXY".to_string(), base.to_string()),
            ("NO_PROXY".to_string(), DEFAULT_NO_PROXY.to_string()),
            ("http_proxy".to_string(), base.to_string()),
            ("https_proxy".to_string(), base.to_string()),
            ("all_proxy".to_string(), base.to_string()),
            ("no_proxy".to_string(), DEFAULT_NO_PROXY.to_string()),
        ];
        vars.extend(self.shared.broker.child_env_vars(base));
        vars
    }

    /// Cooperatively cancel the accept loop(s) and all active proxied connections.
    pub fn shutdown(&self) {
        self.shared.shutdown.cancel();
        for tok in &self.accept_cancels {
            tok.cancel();
        }
    }
}

impl Drop for HostEgressProxy {
    fn drop(&mut self) {
        self.shutdown();
        #[cfg(unix)]
        if let Some(ref sock) = self.unix_socket_path {
            let _ = std::fs::remove_file(sock);
            if let Some(parent) = sock.parent() {
                let _ = std::fs::remove_dir(parent);
            }
        }
    }
}

fn spawn_tcp_accept_loop(
    listener: TcpListener,
    fiber: Arc<Fiber>,
    shared: Arc<ProxyShared>,
    semaphore: Arc<Semaphore>,
) -> io::Result<CancelToken> {
    let conn_fiber = Arc::clone(&fiber);
    fiber
        .spawn_scoped(move |cancel| async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = shared.shutdown.cancelled() => break,
                    res = listener.accept() => res,
                };
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let permit = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = shared.shutdown.cancelled() => break,
                    res = Arc::clone(&semaphore).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let conn_shared = Arc::clone(&shared);
                let _ = conn_fiber.spawn_scoped(move |conn_cancel| async move {
                    let _permit = permit;
                    handle_client_connection(stream, conn_shared, conn_cancel).await;
                });
            }
        })
        .map_err(|e| io::Error::other(format!("failed to spawn TCP proxy accept loop: {e}")))
}

#[cfg(unix)]
async fn bind_private_unix_socket(dir: &Path) -> io::Result<(tokio::net::UnixListener, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;

    let dir_owned = dir.to_path_buf();
    let sock_path = corin::core::run_blocking_io(CancelToken::new(), move |_| -> io::Result<_> {
        elfin_fs::create_private_dir_all(&dir_owned)?;
        let sock = dir_owned.join("proxy.sock");
        if sock.exists() {
            let _ = std::fs::remove_file(&sock);
        }
        Ok(sock)
    })
    .await
    .map_err(|e| io::Error::other(e.to_string()))??;

    let listener = tokio::net::UnixListener::bind(&sock_path)?;
    let chmod_path = sock_path.clone();
    corin::core::run_blocking_io(CancelToken::new(), move |_| -> io::Result<()> {
        std::fs::set_permissions(&chmod_path, std::fs::Permissions::from_mode(0o600))
    })
    .await
    .map_err(|e| io::Error::other(e.to_string()))??;

    Ok((listener, sock_path))
}

#[cfg(unix)]
fn spawn_unix_accept_loop(
    listener: tokio::net::UnixListener,
    fiber: Arc<Fiber>,
    shared: Arc<ProxyShared>,
    semaphore: Arc<Semaphore>,
) -> io::Result<CancelToken> {
    let conn_fiber = Arc::clone(&fiber);
    fiber
        .spawn_scoped(move |cancel| async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = shared.shutdown.cancelled() => break,
                    res = listener.accept() => res,
                };
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let permit = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = shared.shutdown.cancelled() => break,
                    res = Arc::clone(&semaphore).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let conn_shared = Arc::clone(&shared);
                let _ = conn_fiber.spawn_scoped(move |conn_cancel| async move {
                    let _permit = permit;
                    handle_client_connection(stream, conn_shared, conn_cancel).await;
                });
            }
        })
        .map_err(|e| io::Error::other(format!("failed to spawn Unix proxy accept loop: {e}")))
}

async fn handle_client_connection<S>(mut stream: S, shared: Arc<ProxyShared>, cancel: CancelToken)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    shared
        .stats
        .total_connections
        .fetch_add(1, Ordering::Relaxed);
    shared
        .stats
        .active_connections
        .fetch_add(1, Ordering::Relaxed);
    let _active_guard = ActiveConnGuard(&shared.stats.active_connections);

    let idle = Duration::from_secs(shared.policy.idle_timeout_secs);
    let head = match read_http_head(
        &mut stream,
        shared.policy.max_header_bytes,
        idle,
        &cancel,
        &shared.shutdown,
    )
    .await
    {
        Ok(h) => h,
        Err(HeadParseError::Eof) => return,
        Err(HeadParseError::TooLarge) => {
            shared
                .stats
                .malformed_requests
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "header_too_large",
                "HTTP request header block exceeded limit",
            )
            .await;
            return;
        }
        Err(HeadParseError::Malformed(msg)) => {
            shared
                .stats
                .malformed_requests
                .fetch_add(1, Ordering::Relaxed);
            let _ =
                write_simple_response(&mut stream, 400, "Bad Request", "malformed_request", msg)
                    .await;
            return;
        }
    };

    if head.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(&mut stream, head, &shared, &cancel).await;
        return;
    }

    let host_hdr = find_header(&head.headers, "host");
    if CredentialBroker::parse_broker_target(&head.target, host_hdr).is_some() {
        handle_broker_request(&mut stream, head, &shared, &cancel).await;
        return;
    }

    if head
        .target
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        handle_http_forward(&mut stream, head, &shared, &cancel).await;
        return;
    }

    shared.stats.forward_denied.fetch_add(1, Ordering::Relaxed);
    let _ = write_simple_response(
        &mut stream,
        403,
        "Forbidden",
        "direct_request_denied",
        "direct proxy requests require CONNECT, http:// forward target, or /broker/<route>",
    )
    .await;
}

async fn handle_connect<S>(
    stream: &mut S,
    head: ParsedHttpHead,
    shared: &ProxyShared,
    cancel: &CancelToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case("transfer-encoding")
            || (k.eq_ignore_ascii_case("content-length") && v.trim() != "0")
        {
            shared
                .stats
                .malformed_requests
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(
                stream,
                400,
                "Bad Request",
                "malformed_connect",
                "body framing headers are forbidden on CONNECT",
            )
            .await;
            return;
        }
    }

    let Some((host, port)) = parse_connect_authority(&head.target) else {
        shared
            .stats
            .malformed_requests
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            400,
            "Bad Request",
            "malformed_connect",
            "CONNECT target must be host:port",
        )
        .await;
        return;
    };

    if !shared.policy.is_port_allowed(port) {
        shared
            .stats
            .connect_denied_port
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            403,
            "Forbidden",
            "port_not_allowed",
            &format!("CONNECT port {port} is not in allowed_ports"),
        )
        .await;
        return;
    }
    if !shared.policy.is_domain_allowed(&host) {
        shared
            .stats
            .connect_denied_domain
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            403,
            "Forbidden",
            "domain_not_allowed",
            &format!("CONNECT domain `{host}` is not in allowed_domains"),
        )
        .await;
        return;
    }

    let resolved = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        () = shared.shutdown.cancelled() => return,
        res = shared.resolver.resolve(&host, port) => res,
    };
    let addrs = match resolved {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => {
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                "upstream_resolve_empty",
                "upstream resolved to zero addresses",
            )
            .await;
            return;
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            shared
                .stats
                .connect_denied_ssrf
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(
                stream,
                403,
                "Forbidden",
                "ssrf_blocked",
                "CONNECT target blocked by SSRF public-IP guard",
            )
            .await;
            return;
        }
        Err(_) => {
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                "upstream_resolve_failed",
                "failed to resolve CONNECT upstream host",
            )
            .await;
            return;
        }
    };

    let mut upstream = match connect_pinned_addrs(&addrs, cancel, &shared.shutdown).await {
        Ok(s) => s,
        Err(_) => {
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                "upstream_connect_failed",
                "failed to connect to pinned upstream address",
            )
            .await;
            return;
        }
    };

    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || stream.flush().await.is_err()
    {
        return;
    }
    if !head.body_prefix.is_empty() && upstream.write_all(&head.body_prefix).await.is_err() {
        return;
    }

    shared.stats.connect_allowed.fetch_add(1, Ordering::Relaxed);
    let idle = Duration::from_secs(shared.policy.idle_timeout_secs);
    let _ = tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(Ok((0, 0))),
        () = shared.shutdown.cancelled() => Ok(Ok((0, 0))),
        res = tokio::time::timeout(idle, tokio::io::copy_bidirectional(stream, &mut upstream)) => res,
    };
}

async fn handle_broker_request<S>(
    stream: &mut S,
    head: ParsedHttpHead,
    shared: &ProxyShared,
    cancel: &CancelToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let idle = Duration::from_secs(shared.policy.idle_timeout_secs);
    let body = match read_request_body(
        stream,
        &head.headers,
        head.body_prefix,
        shared.policy.max_broker_body_bytes,
        idle,
        cancel,
        &shared.shutdown,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            shared
                .stats
                .broker_requests_denied
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(
                stream,
                413,
                "Payload Too Large",
                "body_too_large",
                "broker request body exceeds max_broker_body_bytes",
            )
            .await;
            return;
        }
        Err(BodyReadError::Malformed(msg)) => {
            shared
                .stats
                .malformed_requests
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(stream, 400, "Bad Request", "malformed_body", msg).await;
            return;
        }
        Err(BodyReadError::Cancelled) => return,
    };

    let req = BrokerRequest {
        method: head.method,
        target: head.target,
        headers: head.headers,
        body,
    };
    let resp = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        () = shared.shutdown.cancelled() => return,
        r = shared.broker.handle_request(
            req,
            shared.resolver.as_ref(),
            shared.broker_transport.as_ref(),
            idle,
            shared.policy.max_broker_body_bytes,
        ) => r,
    };

    if resp.allowed {
        shared
            .stats
            .broker_requests_allowed
            .fetch_add(1, Ordering::Relaxed);
    } else {
        shared
            .stats
            .broker_requests_denied
            .fetch_add(1, Ordering::Relaxed);
    }
    if resp.redactions > 0 {
        shared
            .stats
            .broker_secrets_redacted
            .fetch_add(resp.redactions, Ordering::Relaxed);
    }
    let _ = write_http_response(stream, resp.status, &resp.reason, &resp.headers, &resp.body).await;
}

async fn handle_http_forward<S>(
    stream: &mut S,
    head: ParsedHttpHead,
    shared: &ProxyShared,
    cancel: &CancelToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Ok(url) = Url::parse(&head.target) else {
        shared
            .stats
            .malformed_requests
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            400,
            "Bad Request",
            "malformed_forward_url",
            "invalid HTTP forward-proxy URL",
        )
        .await;
        return;
    };
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        shared.stats.forward_denied.fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            403,
            "Forbidden",
            "forward_url_forbidden",
            "forward proxy requires plain http:// URL without embedded credentials",
        )
        .await;
        return;
    }
    let Some(host_raw) = url.host_str() else {
        shared.stats.forward_denied.fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            400,
            "Bad Request",
            "malformed_forward_url",
            "missing host in forward URL",
        )
        .await;
        return;
    };
    let host = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
    let port = url.port_or_known_default().unwrap_or(80);

    if !shared.policy.is_port_allowed(port) {
        shared.stats.forward_denied.fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            403,
            "Forbidden",
            "port_not_allowed",
            &format!("HTTP forward port {port} is not in allowed_ports"),
        )
        .await;
        return;
    }
    if !shared.policy.is_domain_allowed(host) {
        shared.stats.forward_denied.fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            403,
            "Forbidden",
            "domain_not_allowed",
            &format!("HTTP forward domain `{host}` is not in allowed_domains"),
        )
        .await;
        return;
    }

    let resolved = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        () = shared.shutdown.cancelled() => return,
        res = shared.resolver.resolve(host, port) => res,
    };
    let addrs = match resolved {
        Ok(list) if !list.is_empty() => list,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            shared.stats.forward_denied.fetch_add(1, Ordering::Relaxed);
            shared
                .stats
                .connect_denied_ssrf
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(
                stream,
                403,
                "Forbidden",
                "ssrf_blocked",
                "HTTP forward target blocked by SSRF public-IP guard",
            )
            .await;
            return;
        }
        _ => {
            shared.stats.forward_denied.fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                "upstream_resolve_failed",
                "failed to resolve HTTP forward upstream",
            )
            .await;
            return;
        }
    };

    let idle = Duration::from_secs(shared.policy.idle_timeout_secs);
    let body = match read_request_body(
        stream,
        &head.headers,
        head.body_prefix,
        shared.policy.max_broker_body_bytes,
        idle,
        cancel,
        &shared.shutdown,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            shared.stats.forward_denied.fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(
                stream,
                413,
                "Payload Too Large",
                "body_too_large",
                "HTTP forward request body exceeds limit",
            )
            .await;
            return;
        }
        Err(BodyReadError::Malformed(msg)) => {
            shared
                .stats
                .malformed_requests
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(stream, 400, "Bad Request", "malformed_body", msg).await;
            return;
        }
        Err(BodyReadError::Cancelled) => return,
    };

    let Ok(method) = Method::from_bytes(head.method.as_bytes()) else {
        shared
            .stats
            .malformed_requests
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            stream,
            400,
            "Bad Request",
            "malformed_method",
            "invalid HTTP method",
        )
        .await;
        return;
    };

    let Ok(client) = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(idle)
        .resolve_to_addrs(host, &addrs)
        .build()
    else {
        let _ = write_simple_response(
            stream,
            502,
            "Bad Gateway",
            "forward_client_failed",
            "failed to initialize HTTP forward client",
        )
        .await;
        return;
    };

    let mut builder = client.request(method, url);
    let conn_nominated = collect_connection_nominated(&head.headers);
    for (k, v) in &head.headers {
        let lower = k.to_ascii_lowercase();
        if is_hop_by_hop(&lower)
            || conn_nominated.contains(&lower)
            || lower == "host"
            || lower == "content-length"
        {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    if !body.is_empty() {
        builder = builder.body(body);
    }

    let sent = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        () = shared.shutdown.cancelled() => return,
        res = builder.send() => res,
    };
    let mut resp = match sent {
        Ok(r) => r,
        Err(_) => {
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                "forward_upstream_failed",
                "HTTP forward upstream request failed",
            )
            .await;
            return;
        }
    };

    if resp
        .content_length()
        .is_some_and(|len| len > shared.policy.max_broker_body_bytes as u64)
    {
        let _ = write_simple_response(
            stream,
            502,
            "Bad Gateway",
            "forward_response_too_large",
            "HTTP forward upstream response exceeded body cap",
        )
        .await;
        return;
    }

    let status = resp.status();
    let reason = status.canonical_reason().unwrap_or("OK").to_string();
    let raw_resp_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();
    let resp_conn_nominated = collect_connection_nominated(&raw_resp_headers);
    let resp_headers: Vec<(String, String)> = raw_resp_headers
        .into_iter()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !(is_hop_by_hop(&lower)
                || lower == "content-length"
                || resp_conn_nominated.contains(&lower))
        })
        .collect();

    let mut resp_body = Vec::new();
    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            () = shared.shutdown.cancelled() => return,
            res = resp.chunk() => res,
        };
        match next {
            Ok(Some(chunk)) => {
                if resp_body.len().saturating_add(chunk.len()) > shared.policy.max_broker_body_bytes
                {
                    let _ = write_simple_response(
                        stream,
                        502,
                        "Bad Gateway",
                        "forward_response_too_large",
                        "HTTP forward upstream response exceeded body cap",
                    )
                    .await;
                    return;
                }
                resp_body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => {
                let _ = write_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    "forward_body_read_failed",
                    "HTTP forward upstream body read failed",
                )
                .await;
                return;
            }
        }
    }

    shared.stats.forward_allowed.fetch_add(1, Ordering::Relaxed);
    let _ = write_http_response(stream, status.as_u16(), &reason, &resp_headers, &resp_body).await;
}

async fn connect_pinned_addrs(
    addrs: &[SocketAddr],
    cancel: &CancelToken,
    shutdown: &CancelToken,
) -> io::Result<TcpStream> {
    let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, "no pinned addresses");
    for &addr in addrs {
        let attempt = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            () = shutdown.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown"));
            }
            res = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)) => res,
        };
        match attempt {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = err,
            Err(_) => {
                last_err = io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out");
            }
        }
    }
    Err(last_err)
}
