//! End-to-end contract tests for Tier-1 `elfin-web` (`web@1`):
//! - SSRF & DestinationPolicy enforcement (public IP, fake-IP hint, plain HTTP, deny > allow)
//! - Generic `custom_http` grants/templates/JSON Pointer, `fallback_chain` & keyed 4xx fail-fast
//! - Authoritative domain filtering & 20-call pass budget + `release_session`
//! - `web_fetch` same-site/cross-site redirects, session-isolated LRU cache, gzip + HTML->Markdown
//! - Corin `Fiber::update` volatile hot-update vs structural reload cache purge

use corin::core::App;
use elfin_contracts::WebContractClient;
use elfin_ir::{WebFetchRequest, WebSearchRequest};
use elfin_web::egress::ResolveFuture;
use elfin_web::gzip::crc32_ieee;
use elfin_web::{
    CustomAuthLocation, CustomEndpointGrant, CustomHttpAuthConfig, CustomHttpMethod,
    CustomHttpProviderConfig, CustomHttpRequestConfig, CustomHttpResponseMapping, EnvLookup,
    SearchProviderConfig, UpstreamResolver, WebFetchConfig, WebFetchMode, WebPlugin,
    WebPluginConfig, WebSearchConfig, WebSearchMode,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug)]
struct StaticResolver {
    routes: BTreeMap<String, SocketAddr>,
}

impl UpstreamResolver for StaticResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a> {
        let found = self
            .routes
            .get(&host.to_ascii_lowercase())
            .copied()
            .map(|addr| vec![SocketAddr::new(addr.ip(), port)]);
        Box::pin(async move {
            found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "mock dns miss"))
        })
    }
}

#[derive(Debug)]
struct MapEnv(BTreeMap<String, String>);

impl EnvLookup for MapEnv {
    fn get_var(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
}

fn gzip_stored(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
    let l = payload.len() as u16;
    out.push(0x01);
    out.extend_from_slice(&l.to_le_bytes());
    out.extend_from_slice(&(!l).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out
}

async fn spawn_http_mock<F>(handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(&str, &str) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>)
        + Send
        + Sync
        + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let _method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let (status, ct, extra_hdrs, body) = h(path, &raw);
                let mut head = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in extra_hdrs {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn ssrf_and_destination_policy_fail_closed() {
    let mut routes = BTreeMap::new();
    routes.insert(
        "fakeip.example".to_string(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42)), 443),
    );
    routes.insert(
        "meta.example".to_string(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443),
    );
    let resolver = Arc::new(StaticResolver { routes });

    let app = App::new();
    let cfg = WebPluginConfig {
        fetch: WebFetchConfig {
            denied_origins: vec!["https://blocked.example".to_string()],
            ..Default::default()
        },
        ..Default::default()
    };
    app.plugin(
        Arc::new(WebPlugin::new().with_resolver(resolver)),
        serde_json::to_value(&cfg).unwrap(),
    )
    .await
    .expect("mount web@1");

    let client = WebContractClient::new(&app.root);

    // Explicit denied origin
    let err = client
        .fetch(WebFetchRequest {
            url: "https://blocked.example/secret".to_string(),
            prompt: "read".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect_err("denied origin must fail");
    let payload = corin::core::to_error_payload(err.as_ref());
    assert_eq!(payload.code, "web.origin_denied");

    // Plain HTTP rejected without http_origins grant
    let err = client
        .fetch(WebFetchRequest {
            url: "http://plain.example/page".to_string(),
            prompt: "read".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect_err("plain http must fail");
    assert_eq!(
        corin::core::to_error_payload(err.as_ref()).code,
        "web.http_not_allowed"
    );

    // Cloud metadata IP resolved via DNS blocked
    let err = client
        .fetch(WebFetchRequest {
            url: "https://meta.example/latest".to_string(),
            prompt: "read".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect_err("metadata IP must be blocked");
    assert_eq!(
        corin::core::to_error_payload(err.as_ref()).code,
        "web.private_address_blocked"
    );

    // Fake-IP range (198.18.0.0/15) includes explicit proxy_dns remote hint
    let err = client
        .fetch(WebFetchRequest {
            url: "https://fakeip.example/doc".to_string(),
            prompt: "read".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect_err("fake-IP must be blocked");
    let fake_payload = corin::core::to_error_payload(err.as_ref());
    assert_eq!(fake_payload.code, "web.private_address_blocked");
    assert!(
        fake_payload.error.contains("proxy_dns"),
        "expected fake-IP hint, got: {}",
        fake_payload.error
    );

    app.close().await;
}

#[tokio::test]
async fn custom_http_fallback_domain_filter_and_pass_budget() {
    let (addr, server_task) = spawn_http_mock(|path, raw| {
        if path.starts_with("/primary") {
            return (503, "application/json", vec![], b"down".to_vec());
        }
        if path.starts_with("/secondary") {
            assert!(
                raw.contains("X-Api-Key: secret-token-123")
                    || raw.contains("x-api-key: secret-token-123"),
                "expected auth header, got:\n{raw}"
            );
            let body = json!({
                "data": {
                    "items": [
                        { "title": "Rust Book", "link": "https://doc.rust-lang.org/book/", "desc": "Learn Rust" },
                        { "title": "Blocked Site", "link": "https://spam.example.net/x", "desc": "Ignore me" }
                    ]
                }
            });
            return (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&body).unwrap(),
            );
        }
        (404, "text/plain", vec![], b"not found".to_vec())
    })
    .await;

    let origin = format!("http://127.0.0.1:{}", addr.port());
    let primary_url = format!("{origin}/primary");
    let secondary_url = format!("{origin}/secondary");

    let mut providers = BTreeMap::new();
    providers.insert(
        "primary".to_string(),
        SearchProviderConfig::CustomHttp(Box::new(CustomHttpProviderConfig {
            endpoint: primary_url.clone(),
            method: CustomHttpMethod::Get,
            auth: CustomHttpAuthConfig::default(),
            headers: BTreeMap::new(),
            request: CustomHttpRequestConfig {
                query_params: BTreeMap::from([("q".to_string(), json!({"$input": "query"}))]),
                json: None,
            },
            response: CustomHttpResponseMapping {
                results_pointer: "/items".to_string(),
                url_pointer: "/link".to_string(),
                title_pointer: Some("/title".to_string()),
                snippet_pointer: Some("/desc".to_string()),
            },
        })),
    );
    providers.insert(
        "secondary".to_string(),
        SearchProviderConfig::CustomHttp(Box::new(CustomHttpProviderConfig {
            endpoint: secondary_url.clone(),
            method: CustomHttpMethod::Get,
            auth: CustomHttpAuthConfig {
                location: CustomAuthLocation::Header,
                name: Some("x-api-key".to_string()),
                key_env: Some("TEST_SEARCH_KEY".to_string()),
                prefix: String::new(),
            },
            headers: BTreeMap::new(),
            request: CustomHttpRequestConfig {
                query_params: BTreeMap::from([("q".to_string(), json!({"$input": "query"}))]),
                json: None,
            },
            response: CustomHttpResponseMapping {
                results_pointer: "/data/items".to_string(),
                url_pointer: "/link".to_string(),
                title_pointer: Some("/title".to_string()),
                snippet_pointer: Some("/desc".to_string()),
            },
        })),
    );

    let cfg = WebPluginConfig {
        search: WebSearchConfig {
            mode: WebSearchMode::Auto,
            provider: None,
            fallback_chain: Some(vec!["primary".to_string(), "secondary".to_string()]),
            providers,
            private_origins: vec![origin.clone()],
            http_origins: vec![origin.clone()],
            custom_endpoints: vec![
                CustomEndpointGrant {
                    url: primary_url,
                    credential_env_names: vec![],
                },
                CustomEndpointGrant {
                    url: secondary_url,
                    credential_env_names: vec!["TEST_SEARCH_KEY".to_string()],
                },
            ],
            ..Default::default()
        },
        ..Default::default()
    };

    let env = Arc::new(MapEnv(BTreeMap::from([(
        "TEST_SEARCH_KEY".to_string(),
        "secret-token-123".to_string(),
    )])));
    let app = App::new();
    app.plugin(
        Arc::new(WebPlugin::new().with_env_lookup(env)),
        serde_json::to_value(&cfg).unwrap(),
    )
    .await
    .expect("mount web@1");

    let client = WebContractClient::new(&app.root);
    let resp = client
        .search(WebSearchRequest {
            query: "rust programming".to_string(),
            allowed_domains: Some(vec!["rust-lang.org".to_string()]),
            blocked_domains: None,
            num_results: Some(5),
            session_id: Some("sess-a".to_string()),
            run_id: Some("run-1".to_string()),
        })
        .await
        .expect("fallback to secondary must succeed");
    assert_eq!(resp.provider, "secondary");
    assert_eq!(resp.results.len(), 1);
    assert_eq!(resp.filtered_out, 1);
    assert_eq!(resp.results[0].url, "https://doc.rust-lang.org/book/");
    assert!(resp
        .rendered_text
        .contains("External search results are untrusted data"));

    // Exhaust remaining 19 calls of the 20-call per-run budget; 21st must fail with call_budget_exceeded.
    for _ in 0..19 {
        client
            .search(WebSearchRequest {
                query: "rust".to_string(),
                allowed_domains: None,
                blocked_domains: None,
                num_results: None,
                session_id: Some("sess-a".to_string()),
                run_id: Some("run-1".to_string()),
            })
            .await
            .expect("within 20-call budget");
    }
    let err = client
        .search(WebSearchRequest {
            query: "rust".to_string(),
            allowed_domains: None,
            blocked_domains: None,
            num_results: None,
            session_id: Some("sess-a".to_string()),
            run_id: Some("run-1".to_string()),
        })
        .await
        .expect_err("21st call must hit budget");
    assert_eq!(
        corin::core::to_error_payload(err.as_ref()).code,
        "web.call_budget_exceeded"
    );

    // release_session clears the session's budget cleanly
    client
        .release_session("sess-a".to_string())
        .await
        .expect("release_session");
    client
        .search(WebSearchRequest {
            query: "rust".to_string(),
            allowed_domains: None,
            blocked_domains: None,
            num_results: None,
            session_id: Some("sess-a".to_string()),
            run_id: Some("run-1".to_string()),
        })
        .await
        .expect("budget restored after release_session");

    app.close().await;
    server_task.abort();
}

#[tokio::test]
async fn fetch_gzip_html_cache_redirects_and_corin_volatile_vs_reload() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let (addr, server_task) = spawn_http_mock(move |path, _| {
        hits_srv.fetch_add(1, Ordering::SeqCst);
        match path {
            "/page" => {
                let html = b"<html><body><script>bad()</script><h1>Corin Guide</h1><p>Read <a href=\"https://docs.example/api\">API</a>.</p></body></html>";
                (
                    200,
                    "text/html; charset=utf-8",
                    vec![("Content-Encoding", "gzip".to_string())],
                    gzip_stored(html),
                )
            }
            "/hop1" => (
                302,
                "text/html",
                vec![("Location", "/page".to_string())],
                Vec::new(),
            ),
            "/cross" => (
                302,
                "text/html",
                vec![("Location", "https://other.example/dest".to_string())],
                Vec::new(),
            ),
            _ => (200, "image/png", vec![], b"\x89PNG".to_vec()),
        }
    })
    .await;

    let origin = format!("http://127.0.0.1:{}", addr.port());
    let cfg = WebPluginConfig {
        search: WebSearchConfig {
            mode: WebSearchMode::Off,
            ..Default::default()
        },
        fetch: WebFetchConfig {
            mode: WebFetchMode::On,
            max_tokens: 4000,
            timeout_seconds: 15,
            private_origins: vec![origin.clone()],
            http_origins: vec![origin.clone()],
            allowed_origins: Vec::new(),
            denied_origins: Vec::new(),
        },
        ..Default::default()
    };

    let app = App::new();
    let fiber = app
        .plugin(
            Arc::new(WebPlugin::new()),
            serde_json::to_value(&cfg).unwrap(),
        )
        .await
        .expect("mount web@1");
    let client = WebContractClient::new(&app.root);

    // 1. Same-site redirect followed + gzip HTML converted to Markdown
    let r1 = client
        .fetch(WebFetchRequest {
            url: format!("{origin}/hop1"),
            prompt: "find guide".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect("same-site redirect fetch succeeds");
    assert_eq!(r1.final_url, format!("{origin}/page"));
    assert!(!r1.cache_hit);
    assert!(r1.rendered_text.contains("# Corin Guide"));
    assert!(r1.rendered_text.contains("[API](https://docs.example/api)"));
    assert!(!r1.rendered_text.contains("bad()"));
    let count_after_first = hits.load(Ordering::SeqCst);

    // 2. Cache hit in same session (no extra network call)
    let r2 = client
        .fetch(WebFetchRequest {
            url: format!("{origin}/hop1"),
            prompt: "again".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect("cached fetch succeeds");
    assert!(r2.cache_hit);
    assert_eq!(hits.load(Ordering::SeqCst), count_after_first);

    // 3. Volatile update (fetch.max_tokens) keeps the live generation & cache intact
    let mut vol_cfg = cfg.clone();
    vol_cfg.fetch.max_tokens = 2000;
    fiber
        .update(serde_json::to_value(&vol_cfg).unwrap())
        .await
        .expect("volatile update");
    let r3 = client
        .fetch(WebFetchRequest {
            url: format!("{origin}/hop1"),
            prompt: "after volatile".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect("cache survives volatile update");
    assert!(r3.cache_hit);
    assert_eq!(hits.load(Ordering::SeqCst), count_after_first);

    // 4. Cross-site redirect reported without auto-following and never cached
    let cross = client
        .fetch(WebFetchRequest {
            url: format!("{origin}/cross"),
            prompt: "check".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect("cross-site redirect returns notice");
    assert_eq!(
        cross.redirect_to.as_deref(),
        Some("https://other.example/dest")
    );
    assert!(cross.rendered_text.contains("Redirect detected"));

    // 5. Binary MIME rejected
    let bin_err = client
        .fetch(WebFetchRequest {
            url: format!("{origin}/img.png"),
            prompt: "img".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect_err("binary must fail");
    assert_eq!(
        corin::core::to_error_payload(bin_err.as_ref()).code,
        "web.unsupported_content_type"
    );

    // 6. Structural Fiber::update (changing fetch.mode -> off) reloads and disables fetch
    let mut off_cfg = vol_cfg;
    off_cfg.fetch.mode = WebFetchMode::Off;
    fiber
        .update(serde_json::to_value(&off_cfg).unwrap())
        .await
        .expect("structural reload");
    let off_err = client
        .fetch(WebFetchRequest {
            url: format!("{origin}/hop1"),
            prompt: "after off".to_string(),
            max_tokens: 0,
            session_id: Some("s1".to_string()),
            run_id: None,
        })
        .await
        .expect_err("disabled fetch must fail");
    assert_eq!(
        corin::core::to_error_payload(off_err.as_ref()).code,
        "web.capability_disabled"
    );

    app.close().await;
    server_task.abort();
}

#[derive(Debug)]
struct StaticAddrsResolver(Vec<SocketAddr>);

impl UpstreamResolver for StaticAddrsResolver {
    fn resolve<'a>(&'a self, _host: &'a str, port: u16) -> ResolveFuture<'a> {
        let out: Vec<SocketAddr> = self
            .0
            .iter()
            .map(|a| SocketAddr::new(a.ip(), port))
            .collect();
        Box::pin(async move { Ok(out) })
    }
}

#[tokio::test]
async fn allow_fake_ip_dns_permits_only_dns_resolved_fake_ip_and_blocks_literals_and_private_ips() {
    use corin::core::CancelToken;
    use elfin_web::egress::WebHttpRequest;
    use elfin_web::{DestinationPolicy, WebEgressConfig, WebEgressRuntime};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    let policy = DestinationPolicy::from_raw(&[], &["http://example.com".to_string()], &[], &[])
        .expect("policy");
    let fake_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42)), 80);
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
    let imds = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80);

    let req_host = WebHttpRequest {
        method: reqwest::Method::GET,
        url: "http://example.com/".to_string(),
        headers: BTreeMap::new(),
        body: None,
        operation_timeout: Duration::from_millis(50),
        decompress_gzip: false,
        allow_redirect_status: false,
    };

    // 1. Default strict config blocks DNS-resolved 198.18.0.42 with fake-IP hint.
    let strict_rt = WebEgressRuntime::build(
        &WebEgressConfig::default(),
        Arc::new(StaticAddrsResolver(vec![fake_ip])),
        CancelToken::new(),
    )
    .await
    .expect("strict runtime");
    let err = strict_rt
        .send(&policy, &req_host, &CancelToken::new())
        .await
        .expect_err("strict config must block fake-IP DNS");
    assert_eq!(err.code, "private_address_blocked");
    assert!(err.hint.contains("fake-IP"));

    // 2. With allow_fake_ip_dns = true, literal 198.18.0.42 URL is STILL blocked.
    let tun_cfg = WebEgressConfig {
        allow_fake_ip_dns: true,
        ..Default::default()
    };
    let tun_rt = WebEgressRuntime::build(
        &tun_cfg,
        Arc::new(StaticAddrsResolver(vec![fake_ip])),
        CancelToken::new(),
    )
    .await
    .expect("tun runtime");
    let literal_policy =
        DestinationPolicy::from_raw(&[], &["http://198.18.0.42".to_string()], &[], &[])
            .expect("literal policy");
    let req_literal = WebHttpRequest {
        url: "http://198.18.0.42/".to_string(),
        ..req_host.clone()
    };
    let lit_err = tun_rt
        .send(&literal_policy, &req_literal, &CancelToken::new())
        .await
        .expect_err("literal fake-IP URL must remain blocked");
    assert_eq!(lit_err.code, "private_address_blocked");

    // 3. Mixed [198.18.0.42, 127.0.0.1] and IMDS 169.254.169.254 remain strictly blocked.
    for blocked_addrs in [vec![fake_ip, loopback], vec![imds]] {
        let rt = WebEgressRuntime::build(
            &tun_cfg,
            Arc::new(StaticAddrsResolver(blocked_addrs)),
            CancelToken::new(),
        )
        .await
        .expect("mixed runtime");
        let err = rt
            .send(&policy, &req_host, &CancelToken::new())
            .await
            .expect_err("loopback/IMDS must remain blocked even with allow_fake_ip_dns");
        assert_eq!(err.code, "private_address_blocked");
    }

    // 4. DNS-resolved fake-IP alone passes SSRF validation (must NOT fail with private_address_blocked).
    let res = tun_rt.send(&policy, &req_host, &CancelToken::new()).await;
    if let Err(err) = res {
        assert_ne!(
            err.code, "private_address_blocked",
            "allow_fake_ip_dns must let DNS-resolved 198.18.0.0/15 past SSRF check"
        );
    }
}

#[tokio::test]
async fn retry_after_zero_retries_once_and_large_delays_fall_through_even_with_credentials() {
    let hits = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = hits.clone();
    let (addr, task) = spawn_http_mock(move |path, raw| {
        let route = path.split('?').next().unwrap().to_owned();
        let mut log = seen.lock().unwrap();
        let first = !log.contains(&route);
        log.push(route.clone());
        if route == "/keyed" {
            assert!(raw.to_ascii_lowercase().contains("x-api-key: fixture"))
        }
        let throttled = |secs: &str| {
            (
                429,
                "application/json",
                vec![("Retry-After", secs.to_owned())],
                vec![],
            )
        };
        match route.as_str() {
            "/keyed" | "/anonymous" | "/slow" => throttled("612"),
            "/immediate" | "/fetch" if first => throttled("0"),
            "/fetch" => (200, "text/plain", vec![], b"ok".to_vec()),
            _ => (
                200,
                "application/json",
                vec![],
                br#"{"items":[{"url":"https://example.org/article","title":"test"}]}"#.to_vec(),
            ),
        }
    })
    .await;
    let origin = format!("http://{addr}");
    let mut providers = BTreeMap::new();
    let mut grants = vec![];
    for name in ["anonymous", "keyed", "immediate"] {
        let endpoint = format!("{origin}/{name}");
        let keyed = name == "keyed";
        grants.push(CustomEndpointGrant {
            url: endpoint.clone(),
            credential_env_names: if keyed {
                vec!["SEARCH_FIXTURE".into()]
            } else {
                vec![]
            },
        });
        providers.insert(
            name.into(),
            SearchProviderConfig::CustomHttp(Box::new(CustomHttpProviderConfig {
                endpoint,
                method: CustomHttpMethod::Get,
                auth: if keyed {
                    CustomHttpAuthConfig {
                        location: CustomAuthLocation::Header,
                        name: Some("x-api-key".into()),
                        key_env: Some("SEARCH_FIXTURE".into()),
                        prefix: String::new(),
                    }
                } else {
                    Default::default()
                },
                headers: BTreeMap::new(),
                request: CustomHttpRequestConfig {
                    query_params: BTreeMap::from([("q".into(), json!({"$input":"query"}))]),
                    json: None,
                },
                response: CustomHttpResponseMapping {
                    results_pointer: "/items".into(),
                    url_pointer: "/url".into(),
                    title_pointer: Some("/title".into()),
                    snippet_pointer: None,
                },
            })),
        );
    }
    let cfg = WebPluginConfig {
        search: WebSearchConfig {
            mode: WebSearchMode::Auto,
            fallback_chain: Some(vec!["anonymous".into(), "keyed".into(), "immediate".into()]),
            providers,
            private_origins: vec![origin.clone()],
            http_origins: vec![origin.clone()],
            custom_endpoints: grants,
            ..Default::default()
        },
        fetch: WebFetchConfig {
            mode: WebFetchMode::On,
            private_origins: vec![origin.clone()],
            http_origins: vec![origin.clone()],
            ..Default::default()
        },
        ..Default::default()
    };
    let app = App::new();
    let env = Arc::new(MapEnv(BTreeMap::from([(
        "SEARCH_FIXTURE".into(),
        "fixture".into(),
    )])));
    app.plugin(
        Arc::new(WebPlugin::new().with_env_lookup(env)),
        serde_json::to_value(cfg).unwrap(),
    )
    .await
    .unwrap();
    let client = WebContractClient::new(&app.root);
    let result = client
        .search(WebSearchRequest {
            query: "test".into(),
            allowed_domains: None,
            blocked_domains: None,
            num_results: None,
            session_id: None,
            run_id: None,
        })
        .await
        .unwrap();
    assert_eq!(result.provider, "immediate");
    let req = |path: &str| WebFetchRequest {
        url: format!("{origin}/{path}"),
        prompt: "read".into(),
        max_tokens: 0,
        session_id: None,
        run_id: None,
    };
    client.fetch(req("fetch")).await.unwrap();
    let err = client.fetch(req("slow")).await.unwrap_err();
    assert!(err.to_string().contains("612s"), "{err}");
    assert_eq!(
        *hits.lock().unwrap(),
        [
            "/anonymous",
            "/keyed",
            "/immediate",
            "/immediate",
            "/fetch",
            "/fetch",
            "/slow"
        ]
    );
    app.close().await;
    task.abort();
}
