//! End-to-end integration tests for Phase 3B host-side egress proxy, SSOT SSRF guard,
//! zero-trust credential broker, reflected-secret redaction, and cross-OS `LoopbackProxy`
//! sandbox integration.

use corin::core::App;
#[cfg(windows)]
use elfin_ir::SandboxEnforcementLevel;
use elfin_ir::{SandboxNetworkMode, SecretString};
use elfin_sandbox::{
    build_bwrap_args, is_public_ip, render_sbpl_profile, BrokerEnvExport, BrokerTransportFuture,
    BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport, BwrapLaunchSpec,
    CredentialRoute, EgressProxyPolicy, HostEgressProxy, ProductionDnsResolver, ResolveFuture,
    SeatbeltPolicySpec, SensitiveTarget, SensitiveTargetKind, UpstreamResolver, WorkspaceGitKind,
    BROKER_REDACTED_MARKER,
};
#[cfg(windows)]
use elfin_sandbox::{
    cleanup_workspace_acls, CredentialPreset, InPlaceSandboxConfig, SandboxError, SandboxPlugin,
    ToolBoundary,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
struct StaticResolver {
    map: BTreeMap<String, Vec<SocketAddr>>,
    enforce_public: bool,
}

impl StaticResolver {
    fn allow_local(host: &str, addr: SocketAddr) -> Arc<Self> {
        let mut map = BTreeMap::new();
        map.insert(host.to_ascii_lowercase(), vec![addr]);
        Arc::new(Self {
            map,
            enforce_public: false,
        })
    }

    fn enforce_ssrf(host: &str, addr: SocketAddr) -> Arc<Self> {
        let mut map = BTreeMap::new();
        map.insert(host.to_ascii_lowercase(), vec![addr]);
        Arc::new(Self {
            map,
            enforce_public: true,
        })
    }
}

impl UpstreamResolver for StaticResolver {
    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> ResolveFuture<'a> {
        let key = host.to_ascii_lowercase();
        let entry = self.map.get(&key).cloned();
        let enforce = self.enforce_public;
        Box::pin(async move {
            let addrs = entry.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("test resolver has no entry for {key}"),
                )
            })?;
            if enforce {
                elfin_sandbox::validate_resolved_public_addrs(&key, &addrs)?;
            }
            Ok(addrs)
        })
    }
}

#[derive(Debug)]
struct RecordingBrokerTransport {
    recorded: Mutex<Vec<BrokerUpstreamRequest>>,
    response: BrokerUpstreamResponse,
}

impl RecordingBrokerTransport {
    fn new(response: BrokerUpstreamResponse) -> Arc<Self> {
        Arc::new(Self {
            recorded: Mutex::new(Vec::new()),
            response,
        })
    }

    fn take_recorded(&self) -> Vec<BrokerUpstreamRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

impl BrokerUpstreamTransport for RecordingBrokerTransport {
    fn send<'a>(&'a self, req: BrokerUpstreamRequest) -> BrokerTransportFuture<'a> {
        self.recorded.lock().unwrap().push(req);
        let resp = self.response.clone();
        Box::pin(async move { Ok(resp) })
    }
}

async fn send_raw_http(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn connect_allowlist_port_ssrf_and_smuggling_enforcement() {
    let app = App::new();

    // Start local echo TCP server standing in for an allowlisted TLS upstream.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let policy = EgressProxyPolicy::new()
        .with_allowed_domains(["api.example.test"])
        .with_max_header_bytes(1024);
    let resolver = StaticResolver::allow_local("api.example.test", echo_addr);
    let proxy = HostEgressProxy::start_with_hooks(policy, app.root_fiber(), None, resolver, None)
        .await
        .unwrap();

    // 1. CONNECT to allowlisted domain & port 443 succeeds and relays bytes bidirectionally.
    {
        let mut client = TcpStream::connect(proxy.listen_addr()).await.unwrap();
        client
            .write_all(
                b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_buf = vec![0u8; 128];
        let n = client.read(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 Connection Established\r\n\r\n"),
            "{resp_str:?}"
        );
        client.write_all(b"hello-tunnel-bytes").await.unwrap();
        let mut echoed = [0u8; 18];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello-tunnel-bytes");
    }
    echo_task.await.unwrap();

    // 2. Non-allowlisted domain returns 403 with X-Elfin-Sandbox-Block.
    let denied_domain = send_raw_http(
        proxy.listen_addr(),
        b"CONNECT evil.example.net:443 HTTP/1.1\r\nHost: evil.example.net:443\r\n\r\n",
    )
    .await;
    assert!(
        denied_domain.starts_with("HTTP/1.1 403 Forbidden"),
        "{denied_domain}"
    );
    assert!(
        denied_domain.contains("X-Elfin-Sandbox-Block: domain_not_allowed"),
        "{denied_domain}"
    );

    // 3. Disallowed ports (22, 80, 8443) return 403.
    for port in [22u16, 80, 8443] {
        let req = format!(
            "CONNECT api.example.test:{port} HTTP/1.1\r\nHost: api.example.test:{port}\r\n\r\n"
        );
        let resp = send_raw_http(proxy.listen_addr(), req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "port={port} {resp}"
        );
        assert!(
            resp.contains("X-Elfin-Sandbox-Block: port_not_allowed"),
            "{resp}"
        );
    }

    // 4. Smuggled Transfer-Encoding on CONNECT rejected with 400.
    let smuggled = send_raw_http(
        proxy.listen_addr(),
        b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .await;
    assert!(
        smuggled.starts_with("HTTP/1.1 400 Bad Request"),
        "{smuggled}"
    );

    // 5. Oversized header block rejected with 431.
    let big_val = "A".repeat(2048);
    let oversized = format!("CONNECT api.example.test:443 HTTP/1.1\r\nX-Big: {big_val}\r\n\r\n");
    let resp_431 = send_raw_http(proxy.listen_addr(), oversized.as_bytes()).await;
    assert!(
        resp_431.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
        "{resp_431}"
    );

    let stats = proxy.stats();
    assert_eq!(stats.connect_allowed, 1);
    assert_eq!(stats.connect_denied_domain, 1);
    assert_eq!(stats.connect_denied_port, 3);
    assert!(stats.malformed_requests >= 2);

    proxy.shutdown();
    app.close().await;
}

#[tokio::test]
async fn ssrf_guard_blocks_all_private_loopback_and_metadata_targets() {
    let prod = ProductionDnsResolver;
    for raw_ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let ip: IpAddr = raw_ip.parse().unwrap();
        assert!(!is_public_ip(ip), "is_public_ip must reject {raw_ip}");
        let err = prod
            .resolve(raw_ip, 443)
            .await
            .expect_err(&format!("ProductionDnsResolver must reject {raw_ip}"));
        assert_eq!(
            err.kind(),
            io::ErrorKind::PermissionDenied,
            "{raw_ip}: {err}"
        );
    }

    // Even if an allowlisted domain resolves to cloud metadata IP, CONNECT must return 403 ssrf_blocked.
    let app = App::new();
    let policy = EgressProxyPolicy::new().with_allowed_domains(["rebind.example.test"]);
    let resolver = StaticResolver::enforce_ssrf(
        "rebind.example.test",
        "169.254.169.254:443".parse().unwrap(),
    );
    let proxy = HostEgressProxy::start_with_hooks(policy, app.root_fiber(), None, resolver, None)
        .await
        .unwrap();

    let resp = send_raw_http(
        proxy.listen_addr(),
        b"CONNECT rebind.example.test:443 HTTP/1.1\r\nHost: rebind.example.test:443\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{resp}");
    assert!(
        resp.contains("X-Elfin-Sandbox-Block: ssrf_blocked"),
        "{resp}"
    );
    assert_eq!(proxy.stats().connect_denied_ssrf, 1);

    proxy.shutdown();
    app.close().await;
}

#[tokio::test]
async fn credential_broker_injects_secret_blocks_bad_tokens_and_redacts_reflected_variants() {
    let app = App::new();
    let real_secret = "ghp_RealSecret/Token+With=Chars99!";
    let pct_encoded = "ghp_RealSecret%2FToken%2BWith%3DChars99%21";
    // Standard base64 of `ghp_RealSecret/Token+With=Chars99!`
    let b64_std = "Z2hwX1JlYWxTZWNyZXQvVG9rZW4rV2l0aD1DaGFyczk5IQ==";

    let route = CredentialRoute::new(
        "github",
        "https://api.github.com",
        "Authorization",
        "Bearer ",
        SecretString::new(real_secret),
    )
    .with_env_exports(vec![BrokerEnvExport::token("GH_TOKEN")]);

    let transport = RecordingBrokerTransport::new(BrokerUpstreamResponse {
        status: 200,
        reason: "OK".to_string(),
        headers: vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Echoed-Auth".to_string(), format!("Bearer {real_secret}")),
            ("X-Echoed-B64".to_string(), b64_std.to_string()),
        ],
        body: format!(
            "{{\"raw\":\"{real_secret}\",\"pct\":\"{pct_encoded}\",\"b64\":\"{b64_std}\",\"ok\":true}}"
        )
        .into_bytes(),
    });

    let resolver: Arc<dyn UpstreamResolver> =
        StaticResolver::allow_local("api.github.com", "140.82.121.6:443".parse().unwrap());
    let policy = EgressProxyPolicy::new().with_credential_route(route);
    let proxy = HostEgressProxy::start_with_hooks(
        policy,
        app.root_fiber(),
        None,
        resolver,
        Some(Arc::clone(&transport) as Arc<dyn BrokerUpstreamTransport>),
    )
    .await
    .unwrap();

    let placeholder = proxy.broker_placeholder("github").unwrap().to_string();
    assert!(placeholder.starts_with("elfin_broker_"));
    assert_ne!(placeholder, real_secret);

    // Verify child_env_vars NEVER exposes the real secret.
    let child_envs = proxy.child_env_vars(&proxy.proxy_url());
    let env_dump = format!("{child_envs:?}");
    assert!(!env_dump.contains(real_secret), "{env_dump}");
    assert!(env_dump.contains(&placeholder), "{env_dump}");
    assert!(env_dump.contains("ELFIN_BROKER_URL_GITHUB"), "{env_dump}");
    assert!(env_dump.contains("ELFIN_BROKER_TOKEN_GITHUB"), "{env_dump}");
    assert!(env_dump.contains("GH_TOKEN"), "{env_dump}");

    // 1. Missing token -> 401, never hits upstream.
    let missing = send_raw_http(
        proxy.listen_addr(),
        b"GET /broker/github/user HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert!(
        missing.starts_with("HTTP/1.1 401 Unauthorized"),
        "{missing}"
    );
    assert!(transport.take_recorded().is_empty());

    // 2. Wrong token -> 403, never hits upstream.
    let wrong = send_raw_http(
        proxy.listen_addr(),
        b"GET /broker/github/user HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer elfin_broker_00000000000000000000000000000000\r\n\r\n",
    )
    .await;
    assert!(wrong.starts_with("HTTP/1.1 403 Forbidden"), "{wrong}");
    assert!(transport.take_recorded().is_empty());

    // 3. Unknown route -> 404.
    let unknown = send_raw_http(
        proxy.listen_addr(),
        format!("GET /broker/nonexistent/user HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Elfin-Broker-Token: {placeholder}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(unknown.starts_with("HTTP/1.1 404 Not Found"), "{unknown}");

    // 4. Path traversal (including P1 #7 WHATWG `\t` tab traversal) -> 400.
    for bad_path in [
        "/broker/github/../secret",
        "/broker/github/%2e%2e/secret",
        "/broker/github/.\t./tenant-b/secrets",
        "/broker/github//evil.com/x",
        "/broker/github/@evil.com/x",
    ] {
        let req = format!(
            "GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Elfin-Broker-Token: {placeholder}\r\n\r\n"
        );
        let resp = send_raw_http(proxy.listen_addr(), req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "path={bad_path:?} {resp}"
        );
    }
    assert!(transport.take_recorded().is_empty());

    // 4b. Duplicate Host header -> 400.
    let dup_host = send_raw_http(
        proxy.listen_addr(),
        format!(
            "GET /broker/github/user HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.example\r\nX-Elfin-Broker-Token: {placeholder}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        dup_host.starts_with("HTTP/1.1 400 Bad Request"),
        "{dup_host}"
    );
    assert!(transport.take_recorded().is_empty());

    // 5. Valid placeholder token via Bearer + client `Accept-Encoding: gzip` -> strips gzip,
    //    forces `Accept-Encoding: identity`, injects real secret, strips placeholder, scrubs echoed secret!
    let ok_req = format!(
        "GET /broker/github/user?tab=repos HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip, br\r\nAuthorization: Bearer {placeholder}\r\nX-Elfin-Broker-Token: {placeholder}\r\nX-Custom-Client: keep-me\r\n\r\n"
    );
    let ok_resp = send_raw_http(proxy.listen_addr(), ok_req.as_bytes()).await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "{ok_resp}");
    assert!(
        !ok_resp.contains(real_secret),
        "raw secret leaked: {ok_resp}"
    );
    assert!(
        !ok_resp.contains(pct_encoded),
        "percent-encoded secret leaked: {ok_resp}"
    );
    assert!(
        !ok_resp.contains(b64_std),
        "base64 secret leaked: {ok_resp}"
    );
    assert!(ok_resp.contains(BROKER_REDACTED_MARKER), "{ok_resp}");
    assert!(ok_resp.contains("\"ok\":true"), "{ok_resp}");

    let recorded = transport.take_recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].url, "https://api.github.com/user?tab=repos");
    // P0 #1 (a): Client `Accept-Encoding: gzip, br` stripped and replaced with `identity`.
    let ae_vals: Vec<&str> = recorded[0]
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(ae_vals, vec!["identity"], "{:?}", recorded[0].headers);
    assert!(recorded[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("authorization")
            && v == &format!("Bearer {real_secret}")));
    assert!(recorded[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-custom-client") && v == "keep-me"));
    assert!(!recorded[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-elfin-broker-token") || v.contains(&placeholder)));

    // 6. Virtual host `<route_id>.elfin.local` also routes cleanly.
    let vhost_req = format!(
        "GET /repos/elfin HTTP/1.1\r\nHost: github.elfin.local\r\nX-Elfin-Broker-Token: {placeholder}\r\n\r\n"
    );
    let vhost_resp = send_raw_http(proxy.listen_addr(), vhost_req.as_bytes()).await;
    assert!(vhost_resp.starts_with("HTTP/1.1 200 OK"), "{vhost_resp}");
    assert!(!vhost_resp.contains(real_secret));

    let stats = proxy.stats();
    assert_eq!(stats.broker_requests_allowed, 2);
    assert!(stats.broker_requests_denied >= 7);
    assert!(stats.broker_secrets_redacted >= 10);

    // 7. Invalid upstream origins rejected at startup.
    for bad_origin in [
        "http://api.github.com",
        "https://127.0.0.1",
        "https://user:pass@api.github.com",
    ] {
        let bad_policy = EgressProxyPolicy::new().with_credential_route(CredentialRoute::new(
            "bad",
            bad_origin,
            "Authorization",
            "Bearer ",
            SecretString::new("s"),
        ));
        assert!(
            HostEgressProxy::start(bad_policy, app.root_fiber(), None)
                .await
                .is_err(),
            "bad_origin={bad_origin} must fail"
        );
    }

    proxy.shutdown();
    app.close().await;
}

#[tokio::test]
async fn broker_rejects_compressed_upstream_handles_100_continue_and_scrubs_large_bodies() {
    let app = App::new();
    let real_secret = "ghp_CompressedBypassSecretToken99999!";

    // 1. P0 #1 (b): Upstream returning `Content-Encoding: gzip` MUST fail closed with 502 and ZERO secret bytes!
    let gzip_transport = RecordingBrokerTransport::new(BrokerUpstreamResponse {
        status: 200,
        reason: "OK".into(),
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Content-Encoding".into(), "gzip".into()),
        ],
        body: format!("simulated-gzip-payload-with-{real_secret}").into_bytes(),
    });
    let resolver: Arc<dyn UpstreamResolver> =
        StaticResolver::allow_local("api.github.com", "140.82.121.6:443".parse().unwrap());
    let policy = EgressProxyPolicy::new().with_credential_route(CredentialRoute::new(
        "github",
        "https://api.github.com",
        "Authorization",
        "Bearer ",
        SecretString::new(real_secret),
    ));
    let proxy = HostEgressProxy::start_with_hooks(
        policy.clone(),
        app.root_fiber(),
        None,
        Arc::clone(&resolver),
        Some(Arc::clone(&gzip_transport) as Arc<dyn BrokerUpstreamTransport>),
    )
    .await
    .unwrap();
    let ph = proxy.broker_placeholder("github").unwrap().to_string();

    let resp = send_raw_http(
        proxy.listen_addr(),
        format!(
            "GET /broker/github/user HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\nX-Elfin-Broker-Token: {ph}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway"), "{resp}");
    assert!(
        resp.contains("X-Elfin-Sandbox-Block: broker_compressed_response_rejected"),
        "{resp}"
    );
    assert!(!resp.contains(real_secret), "secret leaked in 502: {resp}");
    assert!(!resp.contains("simulated-gzip-payload"), "{resp}");
    assert_eq!(proxy.stats().broker_requests_denied, 1);
    assert_eq!(proxy.stats().broker_requests_allowed, 0);
    proxy.shutdown();

    // 2. P2: `Expect: 100-continue` replies `100 Continue`, strips `Expect` upstream, and large
    //    (> 64 KiB) upstream body redaction runs cleanly offloaded on blocking I/O pool!
    let large_body = format!("{}{real_secret}{}", "x".repeat(70_000), "y".repeat(4_096));
    let large_transport = RecordingBrokerTransport::new(BrokerUpstreamResponse {
        status: 200,
        reason: "OK".into(),
        headers: vec![("Content-Type".into(), "text/plain".into())],
        body: large_body.into_bytes(),
    });
    let proxy2 = HostEgressProxy::start_with_hooks(
        policy,
        app.root_fiber(),
        None,
        resolver,
        Some(Arc::clone(&large_transport) as Arc<dyn BrokerUpstreamTransport>),
    )
    .await
    .unwrap();
    let ph2 = proxy2.broker_placeholder("github").unwrap().to_string();

    let mut stream = TcpStream::connect(proxy2.listen_addr()).await.unwrap();
    let head = format!(
        "POST /broker/github/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 11\r\nX-Elfin-Broker-Token: {ph2}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut interim = [0u8; 25];
    stream.read_exact(&mut interim).await.unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");

    stream.write_all(b"hello-world").await.unwrap();
    stream.flush().await.unwrap();
    let mut final_buf = Vec::new();
    stream.read_to_end(&mut final_buf).await.unwrap();
    let final_str = String::from_utf8_lossy(&final_buf);
    assert!(final_str.starts_with("HTTP/1.1 200 OK"), "{final_str}");
    assert!(!final_str.contains(real_secret));
    assert!(final_str.contains(BROKER_REDACTED_MARKER));

    let rec = large_transport.take_recorded();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].body, b"hello-world");
    assert!(!rec[0]
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("expect")));

    proxy2.shutdown();
    app.close().await;
}

#[test]
fn cross_os_linux_bwrap_and_macos_sbpl_loopback_proxy_specs() {
    let bwrap = build_bwrap_args(&BwrapLaunchSpec {
        workspace_root: PathBuf::from("/home/dev/ws"),
        workspace_git: WorkspaceGitKind::Directory,
        private_tmp: PathBuf::from("/tmp/sbx/tmp"),
        denied_file_sentinel: PathBuf::from("/tmp/sbx/denied_file"),
        denied_dir_sentinel: PathBuf::from("/tmp/sbx/denied_dir"),
        home_dir: Some(PathBuf::from("/home/dev")),
        toolchain_dirs: vec![PathBuf::from("/home/dev/.cargo")],
        extra_read_dirs: Vec::new(),
        extra_write_dirs: Vec::new(),
        sensitive_targets: vec![SensitiveTarget {
            lexical_path: PathBuf::from("/home/dev/ws/.env"),
            canonical_path: Some(PathBuf::from("/home/dev/ws/.env")),
            kind: SensitiveTargetKind::File,
            escapes_workspace: false,
        }],
        network_mode: SandboxNetworkMode::LoopbackProxy {
            listen_addr: "127.0.0.1:41000".into(),
        },
        proxy_unix_socket: Some(PathBuf::from("/tmp/elfin-proxy/proxy.sock")),
        proxy_bridge_binary: Some(PathBuf::from("/opt/elfin/bin/elfin")),
        env: vec![
            (
                OsString::from("HTTP_PROXY"),
                OsString::from("http://127.0.0.1:41000"),
            ),
            (
                OsString::from("ELFIN_BROKER_TOKEN_GITHUB"),
                OsString::from("elfin_broker_0123456789abcdef0123456789abcdef"),
            ),
        ],
        cwd: PathBuf::from("/home/dev/ws"),
        program: OsString::from("cargo"),
        args: vec![OsString::from("test")],
    });
    let bwrap_str: Vec<String> = bwrap
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert!(bwrap_str.contains(&"--unshare-net".to_string()));
    assert!(bwrap_str.windows(3).any(|w| w
        == [
            "--bind",
            "/tmp/elfin-proxy/proxy.sock",
            "/tmp/elfin-proxy.sock"
        ]));
    assert!(bwrap_str.windows(5).any(|w| w
        == [
            "--",
            "/opt/elfin/bin/elfin",
            "--internal-proxy-bridge",
            "/tmp/elfin-proxy.sock",
            "--"
        ]));

    let sbpl = render_sbpl_profile(&SeatbeltPolicySpec {
        workspace_root: PathBuf::from("/Users/dev/ws"),
        workspace_git: WorkspaceGitKind::Directory,
        private_tmp: PathBuf::from("/private/tmp/sbx"),
        home_dir: Some(PathBuf::from("/Users/dev")),
        toolchain_dirs: vec![PathBuf::from("/Users/dev/.cargo")],
        extra_read_dirs: Vec::new(),
        extra_write_dirs: Vec::new(),
        sensitive_targets: vec![SensitiveTarget {
            lexical_path: PathBuf::from("/Users/dev/ws/.env"),
            canonical_path: Some(PathBuf::from("/Users/dev/ws/.env")),
            kind: SensitiveTargetKind::File,
            escapes_workspace: false,
        }],
        network_mode: SandboxNetworkMode::LoopbackProxy {
            listen_addr: "127.0.0.1:41000".into(),
        },
    })
    .unwrap();
    let deny_net = sbpl.find("(deny network*)").unwrap();
    let allow_port = sbpl
        .find("(allow network-outbound (remote ip \"localhost:41000\"))")
        .unwrap();
    let deny_env = sbpl
        .find("(deny file-read* file-write* (literal \"/Users/dev/ws/.env\"))")
        .unwrap();
    assert!(deny_net < allow_port);
    assert!(allow_port < deny_env);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_live_loopback_probe_strict_fail_closed_and_advisory_proxy_env_injection() {
    use elfin_fs::{create_private_dir_all, open_private_create_new, strip_verbatim_prefix};
    use elfin_sandbox::{is_workspace_loopback_exempt, workspace_appcontainer_sid_string};
    use elfin_tools::ShellStdio;
    use std::fs;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::time::{Duration, Instant};

    let parent = std::env::temp_dir().join(format!("elfin_p3b_win_proxy_{}", std::process::id()));
    let _ = fs::remove_dir_all(&parent);
    let ws = parent.join("ws");
    create_private_dir_all(&ws).unwrap();
    let ws = strip_verbatim_prefix(&ws.canonicalize().unwrap());
    fs::write(
        ws.join(".env"),
        "TOP_SECRET_ENV=never_readable_in_sandbox\n",
    )
    .unwrap();

    // 1. SID derivation and read-only WFP loopback exemption probe succeed cleanly.
    let sid_str = workspace_appcontainer_sid_string(&ws).unwrap();
    assert!(sid_str.starts_with("S-1-15-2-"), "{sid_str}");
    let exempt = is_workspace_loopback_exempt(&ws).unwrap();

    let app = App::new();
    let real_secret = "ghp_WindowsHostOnlySecretToken987654321";
    let policy = EgressProxyPolicy::new()
        .with_preset(CredentialPreset::Github)
        .with_credential_route(
            CredentialPreset::Github.default_credential_route(SecretString::new(real_secret)),
        );

    // 2. If unelevated & non-exempt, strict LoopbackProxy MUST fail closed with structured
    //    `SandboxError::WindowsLoopbackExemptionRequired` containing CheckNetIsolation guidance.
    if !exempt {
        match ToolBoundary::open_in_place_with_proxy(
            InPlaceSandboxConfig::new(ws.clone()),
            policy.clone(),
            app.root_fiber(),
        )
        .await
        {
            Ok(boundary) => {
                // Elevated runners can register this SID during open.
                assert!(is_workspace_loopback_exempt(&ws).unwrap());
                drop(boundary);
            }
            Err(strict_err) => {
                assert!(
                    matches!(
                        &strict_err,
                        SandboxError::WindowsLoopbackExemptionRequired { sid, command, .. }
                            if sid == &sid_str && command == &format!("CheckNetIsolation LoopbackExempt -a -p={sid_str}")
                    ),
                    "expected structured WindowsLoopbackExemptionRequired, got {strict_err:?}"
                );
                let strict_msg = strict_err.to_string();
                assert!(
                    strict_msg
                        .contains(&format!("CheckNetIsolation LoopbackExempt -a -p={sid_str}")),
                    "{strict_msg}"
                );
                assert!(
                    strict_msg.contains("--sandbox-enable-loopback"),
                    "{strict_msg}"
                );
                assert!(
                    strict_msg.contains("--sandbox-allow-advisory-proxy"),
                    "{strict_msg}"
                );
            }
        }
    }

    // 3. With allow_windows_advisory_proxy = true, ToolBoundary opens cleanly, reports honest
    //    enforcement level, injects HTTP_PROXY/HTTPS_PROXY + placeholder token (NEVER real secret),
    //    and still OS-blocks reading `.env`!
    let cfg = InPlaceSandboxConfig::new(ws.clone()).with_allow_windows_advisory_proxy(true);
    let boundary = ToolBoundary::open_in_place_with_proxy(cfg, policy, app.root_fiber())
        .await
        .expect("advisory LoopbackProxy must open cleanly");

    // Verify `ToolBoundary::remote` forwards proxy + `ELFIN_BROKER_*` vars into shell_env_allowlist.
    let remote_cfg = boundary.remote(elfin_tools::ToolsPluginConfig::default());
    assert!(
        remote_cfg
            .tools
            .shell_env_allowlist
            .iter()
            .any(|v| v == "HTTP_PROXY"),
        "{:?}",
        remote_cfg.tools.shell_env_allowlist
    );
    assert!(
        remote_cfg
            .tools
            .shell_env_allowlist
            .iter()
            .any(|v| v == "ELFIN_BROKER_*"),
        "{:?}",
        remote_cfg.tools.shell_env_allowlist
    );

    let report = boundary.status_report();
    if !is_workspace_loopback_exempt(&ws).unwrap() {
        assert_eq!(report.enforcement, SandboxEnforcementLevel::Partial);
        assert!(!report.network_isolated);
        assert_eq!(
            report.gaps,
            vec![
                "windows_loopback_exemption_unavailable".to_string(),
                "network_proxy_advisory_only".to_string(),
            ]
        );
    } else {
        assert_eq!(report.enforcement, SandboxEnforcementLevel::Full);
        assert!(report.network_isolated);
        assert_eq!(
            report.gaps,
            vec!["windows_loopback_exemption_all_ports".to_string()]
        );
    }

    let proxy_addr = boundary.proxy_addr().expect("proxy addr present");
    let expected_proxy_url = format!("http://{proxy_addr}");
    let placeholder = boundary
        .proxy()
        .unwrap()
        .broker_placeholder("github")
        .unwrap()
        .to_string();

    let shell = boundary.shell_sandbox().expect("shell sandbox");
    let out_path = parent.join("child_out.txt");
    let err_path = parent.join("child_err.txt");
    let comspec = std::env::var_os("COMSPEC").unwrap_or_else(|| OsString::from("cmd.exe"));
    let mut cmd = Command::new(comspec);
    cmd.current_dir(&ws)
        .args(["/D", "/S", "/C"])
        .raw_arg("\"echo HTTP=%HTTP_PROXY% HTTPS=%HTTPS_PROXY% TOK=%ELFIN_BROKER_TOKEN_GITHUB% GH=%GH_TOKEN% && type .env\"");

    let mut child = shell
        .spawn_shell(
            &mut cmd,
            ShellStdio {
                stdin: None,
                stdout: open_private_create_new(&out_path).unwrap(),
                stderr: open_private_create_new(&err_path).unwrap(),
            },
        )
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "sandboxed child timed out");
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    let stdout = fs::read_to_string(&out_path).unwrap_or_default();
    assert!(
        !status.success(),
        "reading .env inside advisory proxy sandbox must still fail at OS layer: {stdout:?}"
    );
    assert!(
        stdout.contains(&format!("HTTP={expected_proxy_url}")),
        "{stdout:?}"
    );
    assert!(
        stdout.contains(&format!("HTTPS={expected_proxy_url}")),
        "{stdout:?}"
    );
    assert!(stdout.contains(&format!("TOK={placeholder}")), "{stdout:?}");
    assert!(stdout.contains(&format!("GH={placeholder}")), "{stdout:?}");
    assert!(
        !stdout.contains(real_secret),
        "real secret leaked to child: {stdout:?}"
    );
    assert!(
        !stdout.contains("never_readable_in_sandbox"),
        ".env contents leaked to child: {stdout:?}"
    );

    assert!(boundary.proxy_stats().is_some());
    let plugin = SandboxPlugin::new(Arc::new(boundary));
    let _sbx_fiber = app
        .plugin(Arc::new(plugin.clone()), corin::core::Config::Null)
        .await
        .expect("mount SandboxPlugin");
    assert!(plugin.boundary().is_some());
    app.close().await;

    let _ = cleanup_workspace_acls(&ws);
    let _ = fs::remove_dir_all(&parent);
}
