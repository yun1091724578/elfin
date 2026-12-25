//! Non-functional E2E counterexample proofs for `CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1` on
//! `elfin-provider`'s default `ReqwestTransport::new()` (without `.with_loopback_only(true)`).

use elfin_ir::ProviderErrorKind;
use elfin_provider::{HttpRequest, HttpTransport, ReqwestTransport};
use std::collections::BTreeMap;
use std::ffi::OsString;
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

#[tokio::test]
async fn env_egress_guard_blocks_external_hosts_and_allows_loopback_without_explicit_opt_in() {
    let _guard = EnvVarGuard::set("CORIN_TEST_BLOCK_EXTERNAL_EGRESS", "1").await;
    let transport = ReqwestTransport::new().expect("init ReqwestTransport");

    for url in [
        "https://203.0.113.1/v1/chat/completions",
        "https://chrys-egress-guard.invalid/v1/chat/completions",
    ] {
        let err = match transport
            .send(HttpRequest {
                url: url.to_string(),
                headers: BTreeMap::new(),
                body: bytes::Bytes::from_static(b"{}"),
            })
            .await
        {
            Ok(resp) => panic!(
                "non-loopback request {url} must be blocked when CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1, got status {}",
                resp.status
            ),
            Err(err) => err,
        };
        assert_eq!(err.kind, ProviderErrorKind::Network);
        assert!(
            err.message.contains("loopback-only guard"),
            "unexpected error for {url}: {}",
            err.message
        );
    }

    // Positive control: ephemeral loopback server succeeds under the exact same env guard.
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let resp = transport
        .send(HttpRequest {
            url: format!("http://{addr}/v1/chat/completions"),
            headers: BTreeMap::new(),
            body: bytes::Bytes::from_static(b"{}"),
        })
        .await
        .expect("loopback host must remain allowed under CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1");
    assert_eq!(resp.status, 200);
    let _ = server.await;
}
