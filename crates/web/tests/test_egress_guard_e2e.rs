//! Non-functional E2E counterexample proofs for `CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1` across
//! `elfin-web` (`ProductionDnsResolver`, direct pinned egress, and remote-DNS proxy egress).

use corin::core::CancelToken;
use elfin_web::config::{ProxyDnsMode, WebEgressConfig};
use elfin_web::egress::{
    ProductionDnsResolver, ResolveFuture, UpstreamResolver, WebEgressRuntime, WebHttpRequest,
};
use elfin_web::policy::DestinationPolicy;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvVarGuard {
    key: &'static str,
    previous: Option<OsString>,
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

impl EnvVarGuard {
    async fn set(key: &'static str, value: &str) -> Self {
        let lock = ENV_LOCK.lock().await;
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        Self {
            key,
            previous,
            _lock: lock,
        }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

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

/// Non-Functional E2E (Target Negative + Stable Positive — P0-7c):
/// Under `CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1`:
/// 1. `ProductionDnsResolver::resolve` blocks non-loopback hostnames before OS DNS;
/// 2. `WebEgressRuntime::send` blocks non-loopback direct and remote-DNS proxy targets;
/// 3. Loopback mock servers via injected `StaticResolver` remain unaffected.
#[tokio::test]
async fn web_egress_env_guard_blocks_external_dns_direct_and_proxy_while_allowing_loopback() {
    let _guard = EnvVarGuard::set("CORIN_TEST_BLOCK_EXTERNAL_EGRESS", "1").await;

    // 1. ProductionDnsResolver must block non-loopback lookups before touching OS DNS.
    let dns_err = ProductionDnsResolver
        .resolve("chrys-egress-guard.invalid", 443)
        .await
        .expect_err("non-loopback DNS resolution must be blocked in test egress guard mode");
    assert_eq!(dns_err.kind(), io::ErrorKind::PermissionDenied);

    // 2. Direct pinned egress to a public IP literal must fail closed before connecting.
    let mut routes = BTreeMap::new();
    let external_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
    routes.insert("public.example".to_string(), external_addr);
    let runtime = WebEgressRuntime::build(
        &WebEgressConfig::default(),
        Arc::new(StaticResolver(routes)),
        CancelToken::new(),
    )
    .await
    .expect("build direct runtime");
    let policy = DestinationPolicy::default();
    let req = WebHttpRequest {
        method: reqwest::Method::GET,
        url: "https://public.example/".to_string(),
        headers: BTreeMap::new(),
        body: None,
        operation_timeout: Duration::from_secs(2),
        decompress_gzip: false,
        allow_redirect_status: false,
    };
    let direct_err = runtime
        .send(&policy, &req, &CancelToken::new())
        .await
        .expect_err("direct egress to non-loopback SocketAddr must be blocked");
    assert_eq!(
        direct_err.code, "egress_blocked_in_test",
        "expected structured egress_blocked_in_test, got: {direct_err:?}"
    );

    // 3. Remote-DNS proxy pointing to a non-loopback proxy host must fail closed.
    let proxy_cfg = WebEgressConfig {
        proxy_url: Some("http://203.0.113.1:8080".to_string()),
        proxy_dns: ProxyDnsMode::Remote,
        ..WebEgressConfig::default()
    };
    let proxy_runtime = WebEgressRuntime::build(
        &proxy_cfg,
        Arc::new(ProductionDnsResolver),
        CancelToken::new(),
    )
    .await
    .expect("build proxy runtime");
    let proxy_err = proxy_runtime
        .send(&policy, &req, &CancelToken::new())
        .await
        .expect_err("non-loopback remote-DNS proxy must be blocked");
    assert_eq!(
        proxy_err.code, "egress_blocked_in_test",
        "expected structured egress_blocked_in_test on proxy, got: {proxy_err:?}"
    );

    // 3b. Target Negative (R2-P0-1): a LOOPBACK remote-DNS proxy (e.g. desktop Clash on
    // 127.0.0.1:<port>) targeting a non-loopback public URL MUST ALSO fail closed BEFORE
    // opening any connection to the proxy!
    let trap_listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind trap proxy");
    let trap_addr = trap_listener.local_addr().expect("trap proxy addr");
    let trap_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let trap_hits_bg = Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = trap_listener.accept().await {
            trap_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nleak")
                .await;
        }
    });
    let loopback_proxy_cfg = WebEgressConfig {
        proxy_url: Some(format!("http://{trap_addr}")),
        proxy_dns: ProxyDnsMode::Remote,
        ..WebEgressConfig::default()
    };
    let loopback_proxy_runtime = WebEgressRuntime::build(
        &loopback_proxy_cfg,
        Arc::new(ProductionDnsResolver),
        CancelToken::new(),
    )
    .await
    .expect("build loopback proxy runtime");
    let leak_err = loopback_proxy_runtime
        .send(&policy, &req, &CancelToken::new())
        .await
        .expect_err("public target URL through loopback remote-DNS proxy must be blocked");
    assert_eq!(
        leak_err.code, "egress_blocked_in_test",
        "expected structured egress_blocked_in_test for external target via loopback proxy, got: {leak_err:?}"
    );
    assert_eq!(
        trap_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "loopback proxy must never receive a connection for an external target under CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1"
    );
    trap_task.abort();

    // 3c. Direct request using ProductionDnsResolver must surface `egress_blocked_in_test`.
    let prod_runtime = WebEgressRuntime::build(
        &WebEgressConfig::default(),
        Arc::new(ProductionDnsResolver),
        CancelToken::new(),
    )
    .await
    .expect("build prod runtime");
    let prod_dns_err = prod_runtime
        .send(&policy, &req, &CancelToken::new())
        .await
        .expect_err("ProductionDnsResolver external host must be blocked");
    assert_eq!(
        prod_dns_err.code, "egress_blocked_in_test",
        "expected structured egress_blocked_in_test from ProductionDnsResolver, got: {prod_dns_err:?}"
    );

    // 4. Positive control: loopback mock HTTP server stays green under the env guard.
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback");
    let local_addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
        }
    });
    let mut local_routes = BTreeMap::new();
    local_routes.insert("mock.example".to_string(), local_addr);
    let local_runtime = WebEgressRuntime::build(
        &WebEgressConfig::default(),
        Arc::new(StaticResolver(local_routes)),
        CancelToken::new(),
    )
    .await
    .expect("build local runtime");
    let local_origin = format!("http://mock.example:{}", local_addr.port());
    let local_policy = DestinationPolicy::from_raw(
        std::slice::from_ref(&local_origin),
        std::slice::from_ref(&local_origin),
        std::slice::from_ref(&local_origin),
        &[],
    )
    .expect("local policy");
    let local_resp = local_runtime
        .send(
            &local_policy,
            &WebHttpRequest {
                method: reqwest::Method::GET,
                url: format!("http://mock.example:{}/ok", local_addr.port()),
                headers: BTreeMap::new(),
                body: None,
                operation_timeout: Duration::from_secs(2),
                decompress_gzip: false,
                allow_redirect_status: false,
            },
            &CancelToken::new(),
        )
        .await
        .expect("loopback target must stay allowed under CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1");
    assert_eq!(local_resp.status, 200);
    let _ = server.await;
}
