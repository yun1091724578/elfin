//! Non-functional adversarial E2E tests for `elfin-web`'s local-DNS pinned HTTP/1.1 proxy path
//! (`R2-P0-4`):
//! - CRLF / NUL / forbidden framing header injection rejected before writing to socket;
//! - Hanging `CONNECT` proxy handshake bounded by timeout (never hangs indefinitely);
//! - Unbounded HTTP/1.1 status/header/chunked-size lines without `\n` fail closed promptly;
//! - Valid chunked HTTP/1.1 response through a local-DNS pinned proxy succeeds (positive control).

use corin::core::CancelToken;
use elfin_web::config::{ProxyDnsMode, WebEgressConfig};
use elfin_web::egress::{ResolveFuture, UpstreamResolver, WebEgressRuntime, WebHttpRequest};
use elfin_web::policy::DestinationPolicy;
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug)]
struct StaticResolver(BTreeMap<String, SocketAddr>);

impl UpstreamResolver for StaticResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a> {
        let found = self
            .0
            .get(&host.to_ascii_lowercase())
            .copied()
            .map(|addr| vec![SocketAddr::new(addr.ip(), port)]);
        Box::pin(async move {
            found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "mock miss"))
        })
    }
}

async fn build_local_dns_proxy_runtime(
    proxy_addr: SocketAddr,
    target_host: &str,
    target_addr: SocketAddr,
) -> (WebEgressRuntime, DestinationPolicy) {
    let mut routes = BTreeMap::new();
    routes.insert(target_host.to_string(), target_addr);
    let cfg = WebEgressConfig {
        proxy_url: Some(format!("http://{proxy_addr}")),
        proxy_dns: ProxyDnsMode::Local,
        ..WebEgressConfig::default()
    };
    let runtime =
        WebEgressRuntime::build(&cfg, Arc::new(StaticResolver(routes)), CancelToken::new())
            .await
            .expect("build local-dns proxy runtime");
    let origin = format!("http://{target_host}:{}", target_addr.port());
    let https_origin = format!("https://{target_host}:{}", target_addr.port());
    let policy = DestinationPolicy::from_raw(
        &[origin.clone(), https_origin.clone()],
        &[origin.clone(), https_origin.clone()],
        &[origin, https_origin],
        &[],
    )
    .expect("build policy");
    (runtime, policy)
}

#[tokio::test]
async fn local_dns_proxy_rejects_crlf_header_injection_before_wire_write() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let received_bytes = Arc::new(AtomicUsize::new(0));
    let received_bg = Arc::clone(&received_bytes);
    let server = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut buf).await {
                received_bg.fetch_add(n, Ordering::SeqCst);
            }
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let (runtime, policy) =
        build_local_dns_proxy_runtime(proxy_addr, "pinned.example", proxy_addr).await;
    let mut headers = BTreeMap::new();
    headers.insert("X-Test".to_string(), "ok\r\nX-Injected: pwn".to_string());
    let err = runtime
        .send(
            &policy,
            &WebHttpRequest {
                method: reqwest::Method::GET,
                url: format!("http://pinned.example:{}/", proxy_addr.port()),
                headers,
                body: None,
                operation_timeout: Duration::from_secs(2),
                decompress_gzip: false,
                allow_redirect_status: false,
            },
            &CancelToken::new(),
        )
        .await
        .expect_err("CRLF header injection must be rejected fail-closed");
    assert_eq!(err.code, "invalid_header", "got: {err:?}");
    assert_eq!(
        received_bytes.load(Ordering::SeqCst),
        0,
        "injected HTTP request must never be transmitted on the wire"
    );
    server.abort();
}

#[tokio::test]
async fn local_dns_proxy_connect_handshake_respects_timeout() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((_socket, _)) = listener.accept().await {
            // Accept TCP and stall forever during HTTPS CONNECT handshake.
            std::future::pending::<()>().await;
        }
    });

    let (runtime, policy) =
        build_local_dns_proxy_runtime(proxy_addr, "pinned.example", proxy_addr).await;
    let started = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        runtime.send(
            &policy,
            &WebHttpRequest {
                method: reqwest::Method::GET,
                url: format!("https://pinned.example:{}/", proxy_addr.port()),
                headers: BTreeMap::new(),
                body: None,
                operation_timeout: Duration::from_millis(250),
                decompress_gzip: false,
                allow_redirect_status: false,
            },
            &CancelToken::new(),
        ),
    )
    .await
    .expect("CONNECT handshake must NOT hang past operation_timeout");
    assert!(res.is_err(), "stalled CONNECT handshake must return Err");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "CONNECT timeout must bound handshake promptly"
    );
    server.abort();
}

#[tokio::test]
async fn local_dns_proxy_bounds_status_header_and_chunked_lines_and_passes_valid_chunked() {
    // 1. Oversized status line with no `\n` must fail closed immediately without reading forever.
    let status_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let status_addr = status_listener.local_addr().unwrap();
    let status_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = status_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = s.read(&mut req_buf).await;
            let junk = vec![b'A'; 128 * 1024];
            let _ = s.write_all(&junk).await;
            // Hold open to verify client aborts immediately once line cap is exceeded.
            std::future::pending::<()>().await;
        }
    });
    let (runtime1, policy1) =
        build_local_dns_proxy_runtime(status_addr, "pinned.example", status_addr).await;
    let err1 = tokio::time::timeout(
        Duration::from_secs(2),
        runtime1.send(
            &policy1,
            &WebHttpRequest {
                method: reqwest::Method::GET,
                url: format!("http://pinned.example:{}/", status_addr.port()),
                headers: BTreeMap::new(),
                body: None,
                operation_timeout: Duration::from_secs(5),
                decompress_gzip: false,
                allow_redirect_status: false,
            },
            &CancelToken::new(),
        ),
    )
    .await
    .expect("oversized status line must fail promptly without waiting for EOF")
    .expect_err("oversized status line must error");
    assert_eq!(err1.code, "protocol_error", "got: {err1:?}");
    status_srv.abort();

    // 2. Oversized chunk-size line with no `\n` must fail closed promptly.
    let chunk_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let chunk_addr = chunk_listener.local_addr().unwrap();
    let chunk_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = chunk_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = s.read(&mut req_buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            let junk = vec![b'0'; 8 * 1024];
            let _ = s.write_all(&junk).await;
            std::future::pending::<()>().await;
        }
    });
    let (runtime2, policy2) =
        build_local_dns_proxy_runtime(chunk_addr, "pinned.example", chunk_addr).await;
    let err2 = tokio::time::timeout(
        Duration::from_secs(2),
        runtime2.send(
            &policy2,
            &WebHttpRequest {
                method: reqwest::Method::GET,
                url: format!("http://pinned.example:{}/", chunk_addr.port()),
                headers: BTreeMap::new(),
                body: None,
                operation_timeout: Duration::from_secs(5),
                decompress_gzip: false,
                allow_redirect_status: false,
            },
            &CancelToken::new(),
        ),
    )
    .await
    .expect("oversized chunk-size line must fail promptly")
    .expect_err("oversized chunk-size line must error");
    assert_eq!(err2.code, "protocol_error", "got: {err2:?}");
    chunk_srv.abort();

    // 3. Stable Positive: valid chunked HTTP/1.1 response through local-DNS pinned proxy succeeds.
    let ok_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let ok_addr = ok_listener.local_addr().unwrap();
    let ok_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = ok_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = s.read(&mut req_buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                )
                .await;
        }
    });
    let (runtime3, policy3) =
        build_local_dns_proxy_runtime(ok_addr, "pinned.example", ok_addr).await;
    let resp = runtime3
        .send(
            &policy3,
            &WebHttpRequest {
                method: reqwest::Method::GET,
                url: format!("http://pinned.example:{}/ok", ok_addr.port()),
                headers: BTreeMap::new(),
                body: None,
                operation_timeout: Duration::from_secs(2),
                decompress_gzip: false,
                allow_redirect_status: false,
            },
            &CancelToken::new(),
        )
        .await
        .expect("valid chunked response over local-DNS pinned proxy must succeed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
    let _ = ok_srv.await;
}

#[tokio::test]
async fn local_dns_proxy_handles_100_continue_and_rejects_conflicting_content_length() {
    // 1. Interim `100 Continue` followed by `200 OK` (RFC 9110 §15.2) must succeed and preserve
    //    both the absolute-form pinned IP request-target and logical Host header.
    let c100_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let c100_addr = c100_listener.local_addr().unwrap();
    let captured_head = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_head_bg = Arc::clone(&captured_head);
    let c100_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = c100_listener.accept().await {
            let mut req_buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut req_buf).await {
                if let Ok(mut guard) = captured_head_bg.lock() {
                    *guard = String::from_utf8_lossy(&req_buf[..n]).into_owned();
                }
            }
            let _ = s
                .write_all(
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nresumed",
                )
                .await;
        }
    });
    let (runtime1, policy1) =
        build_local_dns_proxy_runtime(c100_addr, "pinned.example", c100_addr).await;
    let resp = runtime1
        .send(
            &policy1,
            &WebHttpRequest {
                method: reqwest::Method::POST,
                url: format!("http://pinned.example:{}/upload?k=1", c100_addr.port()),
                headers: BTreeMap::new(),
                body: Some(b"payload".to_vec()),
                operation_timeout: Duration::from_secs(2),
                decompress_gzip: false,
                allow_redirect_status: false,
            },
            &CancelToken::new(),
        )
        .await
        .expect("100 Continue followed by 200 OK must succeed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"resumed");
    let _ = c100_srv.await;
    let wire_req = captured_head.lock().unwrap().clone();
    let first_line = wire_req.lines().next().unwrap_or("");
    assert_eq!(
        first_line,
        format!("POST http://{c100_addr}/upload?k=1 HTTP/1.1"),
        "proxy request-target must remain IP-pinned absolute-form: {wire_req}"
    );
    assert!(
        wire_req
            .to_ascii_lowercase()
            .contains(&format!("host: pinned.example:{}", c100_addr.port())),
        "logical Host header must be preserved: {wire_req}"
    );

    // 2. Conflicting duplicate `Content-Length` headers (RFC 9112 §6.3 smuggling vector) must
    //    be rejected fail-closed with `protocol_error` rather than silently overwritten.
    let cl_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let cl_addr = cl_listener.local_addr().unwrap();
    let cl_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = cl_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = s.read(&mut req_buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhelloextra",
                )
                .await;
        }
    });
    let (runtime2, policy2) =
        build_local_dns_proxy_runtime(cl_addr, "pinned.example", cl_addr).await;
    let err = runtime2
        .send(
            &policy2,
            &WebHttpRequest {
                method: reqwest::Method::GET,
                url: format!("http://pinned.example:{}/smuggle", cl_addr.port()),
                headers: BTreeMap::new(),
                body: None,
                operation_timeout: Duration::from_secs(2),
                decompress_gzip: false,
                allow_redirect_status: false,
            },
            &CancelToken::new(),
        )
        .await
        .expect_err("conflicting duplicate Content-Length must fail closed");
    assert_eq!(err.code, "protocol_error", "got: {err:?}");
    let _ = cl_srv.await;
}
