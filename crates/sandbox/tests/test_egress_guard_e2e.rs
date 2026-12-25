//! Non-functional E2E counterexample proofs for `CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1` across
//! `elfin-sandbox` (`ProductionDnsResolver`, `ReqwestHttpsTransport`, and `HostEgressProxy`).

use corin::core::App;
use elfin_sandbox::{
    BrokerUpstreamRequest, BrokerUpstreamTransport, EgressProxyPolicy, HostEgressProxy,
    ProductionDnsResolver, ReqwestHttpsTransport, ResolveFuture, UpstreamResolver,
};
use std::ffi::OsString;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
struct FixedPublicResolver(SocketAddr);

impl UpstreamResolver for FixedPublicResolver {
    fn resolve<'a>(&'a self, _host: &'a str, port: u16) -> ResolveFuture<'a> {
        let addr = SocketAddr::new(self.0.ip(), port);
        Box::pin(async move { Ok(vec![addr]) })
    }
}

/// Non-Functional E2E (Target Negative — P0-7c):
/// Under `CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1`:
/// 1. `ProductionDnsResolver::resolve` refuses external DNS before touching the OS resolver;
/// 2. `ReqwestHttpsTransport::send` refuses non-loopback pinned addresses;
/// 3. `HostEgressProxy` refuses CONNECT tunneling to a non-loopback resolved address.
#[tokio::test]
async fn sandbox_egress_env_guard_blocks_external_dns_broker_and_proxy_tunnel() {
    let _guard = EnvVarGuard::set("CORIN_TEST_BLOCK_EXTERNAL_EGRESS", "1").await;

    // 1. ProductionDnsResolver must block external DNS lookups before OS resolution.
    let dns_err = ProductionDnsResolver
        .resolve("chrys-egress-guard.invalid", 443)
        .await
        .expect_err("external DNS lookup must fail closed under CORIN_TEST_BLOCK_EXTERNAL_EGRESS");
    assert_eq!(dns_err.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        dns_err
            .to_string()
            .contains("CORIN_TEST_BLOCK_EXTERNAL_EGRESS"),
        "unexpected DNS error: {dns_err}"
    );

    // 2. ReqwestHttpsTransport must block non-loopback pinned targets before opening any socket.
    let transport = ReqwestHttpsTransport::new().expect("init transport");
    let broker_err = transport
        .send(BrokerUpstreamRequest {
            method: "GET".to_string(),
            url: "https://api.example.com/health".to_string(),
            host: "api.example.com".to_string(),
            resolved_addrs: vec!["93.184.216.34:443".parse().unwrap()],
            headers: vec![],
            body: vec![],
            timeout: Duration::from_secs(2),
            max_response_body_bytes: 1024,
        })
        .await
        .expect_err("non-loopback broker upstream must be blocked");
    assert!(
        broker_err.kind() == io::ErrorKind::PermissionDenied
            || broker_err
                .to_string()
                .contains("CORIN_TEST_BLOCK_EXTERNAL_EGRESS"),
        "unexpected broker error: {broker_err}"
    );

    // 3. HostEgressProxy CONNECT to an allowlisted domain resolving to a non-loopback IP fails closed.
    let app = App::new();
    let policy = EgressProxyPolicy::new().with_allowed_domains(["crates.io"]);
    let proxy = HostEgressProxy::start_with_hooks(
        policy,
        app.root_fiber(),
        None,
        Arc::new(FixedPublicResolver("93.184.216.34:443".parse().unwrap())),
        None,
    )
    .await
    .expect("start proxy");
    let mut client = TcpStream::connect(proxy.listen_addr())
        .await
        .expect("connect loopback proxy");
    client
        .write_all(b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n")
        .await
        .expect("write CONNECT");
    let mut resp = vec![0u8; 1024];
    let n = client.read(&mut resp).await.expect("read proxy response");
    let status_line = String::from_utf8_lossy(&resp[..n]);
    assert!(
        status_line.starts_with("HTTP/1.1 502") || status_line.starts_with("HTTP/1.1 403"),
        "proxy must reject non-loopback upstream under CORIN_TEST_BLOCK_EXTERNAL_EGRESS, got: {status_line}"
    );

    proxy.shutdown();
    app.close().await;
}
