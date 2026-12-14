//! Zero-Trust Host Credential Broker (Phase 3B).
//!
//! Sandboxed children NEVER receive real API tokens or registry credentials. Instead, the host
//! generates a per-session 128-bit CSPRNG placeholder token (`elfin_broker_<32hex>`) per route and
//! exposes it alongside the local broker URL. Incoming requests to `/broker/<route_id>/<path>`
//! (or `Host: <route_id>.elfin.local`) are constant-time authenticated, stripped of placeholder
//! and hop-by-hop headers, pinned to the validated HTTPS upstream origin via [`UpstreamResolver`],
//! injected with the real [`elfin_ir::SecretString`] header, and scrubbed for reflected secrets in
//! BOTH response headers and body before returning to the child.

use super::config::{BrokerEnvExport, BrokerEnvValue, CredentialRoute, BROKER_LOCAL_HOST_SUFFIX};
use super::http::{
    base64_decode, collect_connection_nominated, find_header, is_hop_by_hop, is_http_token_byte,
    redact_all_secrets,
};
use super::ssrf::{is_public_ip, UpstreamResolver};
use elfin_ir::catalog::{extract_safe_https_host, is_safe_https_default_origin};
use elfin_ir::SecretString;
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Client, Method, Url};
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

const PLACEHOLDER_PREFIX: &str = "elfin_broker_";
const MAX_ROUTE_ID_LEN: usize = 32;

const RESERVED_ENV_NAMES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "PATH",
    "TEMP",
    "TMP",
    "TMPDIR",
];

/// Outgoing HTTPS request dispatched by [`CredentialBroker`] to a pinned upstream origin.
#[derive(Debug, Clone)]
pub struct BrokerUpstreamRequest {
    pub method: String,
    pub url: String,
    pub host: String,
    pub resolved_addrs: Vec<SocketAddr>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub max_response_body_bytes: usize,
}

/// Raw upstream HTTP response returned by [`BrokerUpstreamTransport`].
#[derive(Debug, Clone)]
pub struct BrokerUpstreamResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Boxed future returned by [`BrokerUpstreamTransport::send`].
pub type BrokerTransportFuture<'a> =
    Pin<Box<dyn Future<Output = io::Result<BrokerUpstreamResponse>> + Send + 'a>>;

/// Pluggable HTTPS transport used by [`CredentialBroker`].
///
/// Production uses [`ReqwestHttpsTransport`] (`.no_proxy().https_only(true).redirect(Policy::none())`
/// pinned via `.resolve_to_addrs`). Tests may inject a deterministic offline mock transport.
pub trait BrokerUpstreamTransport: Send + Sync + std::fmt::Debug {
    fn send<'a>(&'a self, req: BrokerUpstreamRequest) -> BrokerTransportFuture<'a>;
}

/// Production HTTPS transport backed by `reqwest::Client` with strict origin pinning and no redirects.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReqwestHttpsTransport;

impl BrokerUpstreamTransport for ReqwestHttpsTransport {
    fn send<'a>(&'a self, req: BrokerUpstreamRequest) -> BrokerTransportFuture<'a> {
        Box::pin(async move {
            let method = Method::from_bytes(req.method.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid HTTP method `{}`", req.method),
                )
            })?;
            let url = Url::parse(&req.url).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid broker upstream URL")
            })?;
            if url.scheme() != "https" {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "credential broker refuses non-HTTPS upstream transport",
                ));
            }
            let client = Client::builder()
                .no_proxy()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(req.timeout)
                .timeout(req.timeout)
                .resolve_to_addrs(&req.host, &req.resolved_addrs)
                .build()
                .map_err(|e| io::Error::other(format!("broker HTTPS client init failed: {e}")))?;

            let mut builder = client.request(method, url);
            for (k, v) in &req.headers {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    builder = builder.header(name, val);
                }
            }
            if !req.body.is_empty() {
                builder = builder.body(req.body);
            }

            let mut resp = builder
                .send()
                .await
                .map_err(|e| io::Error::other(format!("broker upstream HTTPS failed: {e}")))?;
            if resp
                .content_length()
                .is_some_and(|len| len > req.max_response_body_bytes as u64)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "broker upstream response exceeds max_broker_body_bytes",
                ));
            }

            let status = resp.status();
            let reason = status.canonical_reason().unwrap_or("OK").to_string();
            let headers = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|s| (k.as_str().to_string(), s.to_string()))
                })
                .collect();

            let mut body = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| io::Error::other(format!("broker upstream body read failed: {e}")))?
            {
                if body.len().saturating_add(chunk.len()) > req.max_response_body_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "broker upstream response body exceeded max_broker_body_bytes",
                    ));
                }
                body.extend_from_slice(&chunk);
            }

            Ok(BrokerUpstreamResponse {
                status: status.as_u16(),
                reason,
                headers,
                body,
            })
        })
    }
}

/// Incoming HTTP request forwarded from the proxy server into [`CredentialBroker`].
#[derive(Debug, Clone)]
pub struct BrokerRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// HTTP response produced by [`CredentialBroker`] after authentication and secret scrubbing.
#[derive(Debug, Clone)]
pub struct BrokerResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub allowed: bool,
    pub redactions: u64,
}

impl BrokerResponse {
    fn error(status: u16, reason: &str, block_code: &str, message: &str) -> Self {
        Self {
            status,
            reason: reason.to_string(),
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                ),
                ("X-Elfin-Sandbox-Block".to_string(), block_code.to_string()),
            ],
            body: message.as_bytes().to_vec(),
            allowed: false,
            redactions: 0,
        }
    }
}

#[derive(Debug)]
struct CompiledRoute {
    id: String,
    env_suffix: String,
    upstream_origin: String,
    upstream_host: String,
    auth_header: String,
    auth_prefix: String,
    secret: SecretString,
    placeholder: String,
    env_exports: Vec<BrokerEnvExport>,
}

/// Host-side Zero-Trust Credential Broker holding real secrets exclusively in host memory.
#[derive(Debug)]
pub struct CredentialBroker {
    routes: BTreeMap<String, CompiledRoute>,
}

impl CredentialBroker {
    /// Validate and compile `routes`, generating a fresh 128-bit CSPRNG placeholder token per route.
    pub fn new(routes: &[CredentialRoute]) -> io::Result<Self> {
        let mut compiled = BTreeMap::new();
        for route in routes {
            let entry = compile_route(route)?;
            if compiled.contains_key(&entry.id) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("duplicate credential broker route id `{}`", entry.id),
                ));
            }
            compiled.insert(entry.id.clone(), entry);
        }
        Ok(Self { routes: compiled })
    }

    /// Returns `true` if no credential routes are registered.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Look up the per-session placeholder token for `route_id` (NEVER returns the real secret).
    pub fn placeholder_for(&self, route_id: &str) -> Option<&str> {
        self.routes.get(route_id).map(|r| r.placeholder.as_str())
    }

    /// Build the child environment variables for all registered broker routes without exposing secrets.
    pub fn child_env_vars(&self, proxy_base_url: &str) -> Vec<(String, String)> {
        let base = proxy_base_url.trim_end_matches('/');
        let mut out = Vec::new();
        for route in self.routes.values() {
            let route_url = format!("{base}/broker/{}", route.id);
            out.push((
                format!("ELFIN_BROKER_URL_{}", route.env_suffix),
                route_url.clone(),
            ));
            out.push((
                format!("ELFIN_BROKER_TOKEN_{}", route.env_suffix),
                route.placeholder.clone(),
            ));
            for export in &route.env_exports {
                let value = match &export.value {
                    BrokerEnvValue::PlaceholderToken => route.placeholder.clone(),
                    BrokerEnvValue::BrokerBaseUrl => route_url.clone(),
                    BrokerEnvValue::Template(tmpl) => tmpl
                        .replace("{url}", &route_url)
                        .replace("{token}", &route.placeholder),
                };
                out.push((export.env_name.clone(), value));
            }
        }
        out
    }

    /// Extract `(route_id, relative_path_and_query)` if an incoming HTTP request targets the broker
    /// via `/broker/<route_id>/...` or `Host: <route_id>.elfin.local`.
    pub fn parse_broker_target(
        target: &str,
        host_header: Option<&str>,
    ) -> Option<(String, String)> {
        if let Some(host_raw) = host_header {
            let host_only = strip_optional_port(host_raw).to_ascii_lowercase();
            if let Some(route_id) = host_only.strip_suffix(BROKER_LOCAL_HOST_SUFFIX) {
                if !route_id.is_empty() && !route_id.contains('.') {
                    return Some((route_id.to_string(), extract_path_and_query(target)));
                }
            }
        }
        if let Some(rest) = strip_http_scheme_ci(target) {
            let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
            let authority = &rest[..auth_end];
            if !authority.contains('@') {
                let host_only = strip_optional_port(authority).to_ascii_lowercase();
                if let Some(route_id) = host_only.strip_suffix(BROKER_LOCAL_HOST_SUFFIX) {
                    if !route_id.is_empty() && !route_id.contains('.') {
                        let tail = &rest[auth_end..];
                        let path_q = if tail.is_empty() { "/" } else { tail };
                        return Some((route_id.to_string(), path_q.to_string()));
                    }
                }
                // Only match absolute-form `/broker/<route_id>` when the authority targets
                // loopback; external `http://example.com/broker/...` requests must NOT be hijacked
                // into the credential broker.
                if !is_loopback_host(&host_only) {
                    return None;
                }
            } else {
                return None;
            }
        }
        let path_and_query = extract_path_and_query(target);
        let after_prefix = path_and_query.strip_prefix("/broker/")?;
        let route_end = after_prefix.find(['/', '?']).unwrap_or(after_prefix.len());
        let route_id = &after_prefix[..route_end];
        if route_id.is_empty() {
            return Some((String::new(), String::new()));
        }
        let remainder = &after_prefix[route_end..];
        let norm = if remainder.is_empty() {
            "/".to_string()
        } else if remainder.starts_with('?') {
            format!("/{remainder}")
        } else {
            remainder.to_string()
        };
        Some((route_id.to_ascii_lowercase(), norm))
    }

    /// Authenticate, forward, and redact one broker request end-to-end.
    pub async fn handle_request(
        &self,
        req: BrokerRequest,
        resolver: &dyn UpstreamResolver,
        transport: &dyn BrokerUpstreamTransport,
        timeout: Duration,
        max_response_body_bytes: usize,
    ) -> BrokerResponse {
        let host_hdr = find_header(&req.headers, "host");
        let Some((route_id, rel_path_query)) = Self::parse_broker_target(&req.target, host_hdr)
        else {
            return BrokerResponse::error(
                400,
                "Bad Request",
                "broker_invalid_target",
                "invalid credential broker request target",
            );
        };
        if !is_valid_route_id(&route_id) {
            return BrokerResponse::error(
                400,
                "Bad Request",
                "broker_invalid_route_id",
                "invalid credential broker route identifier",
            );
        }
        let Some(route) = self.routes.get(&route_id) else {
            return BrokerResponse::error(
                404,
                "Not Found",
                "broker_unknown_route",
                "unknown credential broker route",
            );
        };
        let upstream_url = match build_pinned_upstream_url(route, &rel_path_query) {
            Ok(url) => url,
            Err(msg) => {
                return BrokerResponse::error(400, "Bad Request", "broker_invalid_path", &msg);
            }
        };
        match verify_request_placeholder(route, &req.headers) {
            PlaceholderAuth::Valid => {}
            PlaceholderAuth::Missing => {
                return BrokerResponse::error(
                    401,
                    "Unauthorized",
                    "broker_auth_missing",
                    "missing credential broker placeholder token",
                );
            }
            PlaceholderAuth::Invalid => {
                return BrokerResponse::error(
                    403,
                    "Forbidden",
                    "broker_auth_invalid",
                    "invalid credential broker placeholder token",
                );
            }
        }

        let resolved_addrs = match resolver.resolve(&route.upstream_host, 443).await {
            Ok(addrs) if !addrs.is_empty() => addrs,
            Ok(_) => {
                return BrokerResponse::error(
                    502,
                    "Bad Gateway",
                    "broker_resolve_empty",
                    "upstream resolved to zero addresses",
                );
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return BrokerResponse::error(
                    403,
                    "Forbidden",
                    "ssrf_blocked",
                    "broker upstream blocked by SSRF guard",
                );
            }
            Err(_) => {
                return BrokerResponse::error(
                    502,
                    "Bad Gateway",
                    "broker_resolve_failed",
                    "failed to resolve broker upstream host",
                );
            }
        };

        let mut forwarded_headers = strip_forwarded_headers(&req.headers, &route.auth_header);
        forwarded_headers.push((
            route.auth_header.clone(),
            format!("{}{}", route.auth_prefix, route.secret.expose()),
        ));

        let upstream_resp = match transport
            .send(BrokerUpstreamRequest {
                method: req.method,
                url: upstream_url,
                host: route.upstream_host.clone(),
                resolved_addrs,
                headers: forwarded_headers,
                body: req.body,
                timeout,
                max_response_body_bytes,
            })
            .await
        {
            Ok(resp) => resp,
            Err(_) => {
                return BrokerResponse::error(
                    502,
                    "Bad Gateway",
                    "broker_upstream_failed",
                    "broker upstream HTTPS request failed",
                );
            }
        };

        let all_secrets: Vec<&str> = self
            .routes
            .values()
            .map(|r| r.secret.expose())
            .filter(|s| !s.is_empty())
            .collect();

        let mut total_redactions: u64 = 0;
        let mut clean_headers = Vec::with_capacity(upstream_resp.headers.len());
        let conn_nominated = collect_connection_nominated(&upstream_resp.headers);
        for (name, val) in upstream_resp.headers {
            let lower = name.to_ascii_lowercase();
            if is_hop_by_hop(&lower) || lower == "content-length" || conn_nominated.contains(&lower)
            {
                continue;
            }
            let (scrubbed_bytes, count) = redact_all_secrets(val.as_bytes(), &all_secrets);
            total_redactions = total_redactions.saturating_add(count as u64);
            clean_headers.push((name, String::from_utf8_lossy(&scrubbed_bytes).into_owned()));
        }

        let (scrubbed_body, body_count) = redact_all_secrets(&upstream_resp.body, &all_secrets);
        total_redactions = total_redactions.saturating_add(body_count as u64);

        BrokerResponse {
            status: upstream_resp.status,
            reason: upstream_resp.reason,
            headers: clean_headers,
            body: scrubbed_body,
            allowed: true,
            redactions: total_redactions,
        }
    }
}

fn compile_route(route: &CredentialRoute) -> io::Result<CompiledRoute> {
    if !is_valid_route_id(&route.id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid broker route id `{}`: must match [a-z0-9_-]{{1,32}}",
                route.id
            ),
        ));
    }
    if !is_safe_https_default_origin(&route.upstream_origin) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid broker upstream_origin `{}`: must be canonical https:// on port 443 without userinfo or local hosts",
                route.upstream_origin
            ),
        ));
    }
    let upstream_host = extract_safe_https_host(&route.upstream_origin).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "cannot extract safe HTTPS host from `{}`",
                route.upstream_origin
            ),
        )
    })?;
    let host_unbracketed = upstream_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&upstream_host);
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid broker upstream_origin `{}`: non-public IP literal {ip} is forbidden",
                    route.upstream_origin
                ),
            ));
        }
    }
    let parsed_url = Url::parse(&route.upstream_origin).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unparseable broker upstream_origin `{}`",
                route.upstream_origin
            ),
        )
    })?;
    if parsed_url.scheme() != "https"
        || parsed_url.port_or_known_default() != Some(443)
        || !parsed_url.username().is_empty()
        || parsed_url.password().is_some()
        || parsed_url.query().is_some()
        || parsed_url.fragment().is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid broker upstream_origin `{}`: query, fragment, userinfo, and non-443 ports are forbidden",
                route.upstream_origin
            ),
        ));
    }
    validate_auth_header(&route.auth_header)?;
    if route.auth_prefix.contains(['\r', '\n', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "broker auth_prefix must not contain CR, LF, or NUL",
        ));
    }
    let secret_str = route.secret.expose();
    if secret_str.is_empty() || secret_str.contains(['\r', '\n', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "broker route secret must be non-empty and must not contain CR, LF, or NUL",
        ));
    }
    for export in &route.env_exports {
        validate_env_export_name(&export.env_name)?;
    }

    Ok(CompiledRoute {
        id: route.id.clone(),
        env_suffix: route.env_suffix(),
        upstream_origin: route.upstream_origin.trim_end_matches('/').to_string(),
        upstream_host: host_unbracketed.to_string(),
        auth_header: route.auth_header.clone(),
        auth_prefix: route.auth_prefix.clone(),
        secret: route.secret.clone(),
        placeholder: generate_session_placeholder()?,
        env_exports: route.env_exports.clone(),
    })
}

fn is_valid_route_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ROUTE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn validate_auth_header(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > 128 || !name.bytes().all(is_http_token_byte) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid broker auth_header `{name}`"),
        ));
    }
    let lower = name.to_ascii_lowercase();
    if is_hop_by_hop(&lower) || matches!(lower.as_str(), "host" | "content-length") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("broker auth_header `{name}` cannot be a hop-by-hop or framing header"),
        ));
    }
    Ok(())
}

fn validate_env_export_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || name.as_bytes()[0].is_ascii_digit()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid broker env export name `{name}`"),
        ));
    }
    if RESERVED_ENV_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("broker env export `{name}` collides with reserved sandbox variable"),
        ));
    }
    Ok(())
}

fn generate_session_placeholder() -> io::Result<String> {
    let mut raw = [0u8; 16];
    fill_os_random_bytes(&mut raw)?;
    let mut out = String::with_capacity(PLACEHOLDER_PREFIX.len() + 32);
    out.push_str(PLACEHOLDER_PREFIX);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in raw {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

#[cfg(windows)]
fn fill_os_random_bytes(buf: &mut [u8]) -> io::Result<()> {
    crate::inplace::windows_acl::fill_os_random(buf)
}

#[cfg(unix)]
fn fill_os_random_bytes(buf: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")?;
    f.read_exact(buf)
}

#[cfg(not(any(windows, unix)))]
fn fill_os_random_bytes(_buf: &mut [u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS CSPRNG unavailable on this target",
    ))
}

fn strip_optional_port(authority: &str) -> &str {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        return rest.find(']').map_or(trimmed, |end| &trimmed[..=end + 1]);
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => trimmed,
    }
}

fn strip_http_scheme_ci(target: &str) -> Option<&str> {
    let prefix = target.get(..7)?;
    prefix
        .eq_ignore_ascii_case("http://")
        .then_some(&target[7..])
}

fn is_loopback_host(lower_host: &str) -> bool {
    let unbracketed = lower_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(lower_host);
    unbracketed == "localhost"
        || unbracketed
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn extract_path_and_query(target: &str) -> String {
    if let Some(rest) = strip_http_scheme_ci(target) {
        let start = rest.find(['/', '?']).unwrap_or(rest.len());
        let tail = &rest[start..];
        return if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_string()
        };
    }
    if target.is_empty() {
        "/".to_string()
    } else {
        target.to_string()
    }
}

fn build_pinned_upstream_url(
    route: &CompiledRoute,
    rel_path_query: &str,
) -> Result<String, String> {
    if rel_path_query.contains(['\r', '\n', '\0', '\\', '#']) {
        return Err("forbidden character in broker request path".to_string());
    }
    let (raw_path, raw_query) = match rel_path_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rel_path_query, None),
    };
    if !raw_path.starts_with('/') || raw_path.starts_with("//") || raw_path.contains('@') {
        return Err("invalid broker request path prefix or authority".to_string());
    }
    let lower_path = raw_path.to_ascii_lowercase();
    if lower_path.contains("%2f") || lower_path.contains("%5c") || lower_path.contains("%00") {
        return Err("encoded path separator or NUL rejected in broker request path".to_string());
    }
    for seg in raw_path.split('/') {
        let decoded = percent_decode_basic(seg);
        if decoded == "." || decoded == ".." {
            return Err("path traversal segment rejected in broker request path".to_string());
        }
    }

    let mut combined = String::with_capacity(route.upstream_origin.len() + rel_path_query.len());
    combined.push_str(&route.upstream_origin);
    combined.push_str(raw_path);
    if let Some(q) = raw_query {
        combined.push('?');
        combined.push_str(q);
    }

    let parsed =
        Url::parse(&combined).map_err(|_| "malformed combined upstream URL".to_string())?;
    let actual_host = parsed
        .host_str()
        .map(|h| {
            h.strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h)
        })
        .unwrap_or("");
    if parsed.scheme() != "https"
        || !actual_host.eq_ignore_ascii_case(&route.upstream_host)
        || parsed.port_or_known_default() != Some(443)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("broker target escaped pinned upstream origin".to_string());
    }
    Ok(parsed.into())
}

fn percent_decode_basic(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaceholderAuth {
    Valid,
    Missing,
    Invalid,
}

fn verify_request_placeholder(
    route: &CompiledRoute,
    headers: &[(String, String)],
) -> PlaceholderAuth {
    let expected = route.placeholder.as_bytes();
    let mut saw_any = false;
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower == "x-elfin-broker-token" {
            saw_any = true;
            if constant_time_eq(value.trim().as_bytes(), expected) {
                return PlaceholderAuth::Valid;
            }
        } else if lower == "authorization" {
            saw_any = true;
            let trimmed = value.trim();
            if let Some(rest) =
                strip_prefix_ci(trimmed, "bearer ").or_else(|| strip_prefix_ci(trimmed, "token "))
            {
                if constant_time_eq(rest.trim().as_bytes(), expected) {
                    return PlaceholderAuth::Valid;
                }
            } else if let Some(rest) = strip_prefix_ci(trimmed, "basic ") {
                if let Some(dec) = base64_decode(rest.trim()) {
                    if let Ok(text) = std::str::from_utf8(&dec) {
                        let ok = match text.split_once(':') {
                            Some((u, p)) => {
                                constant_time_eq(u.as_bytes(), expected)
                                    || constant_time_eq(p.as_bytes(), expected)
                            }
                            None => constant_time_eq(text.as_bytes(), expected),
                        };
                        if ok {
                            return PlaceholderAuth::Valid;
                        }
                    }
                }
            } else if constant_time_eq(trimmed.as_bytes(), expected) {
                return PlaceholderAuth::Valid;
            }
        } else if lower == route.auth_header.to_ascii_lowercase() {
            saw_any = true;
            let trimmed = value.trim();
            let candidate = if !route.auth_prefix.is_empty() {
                strip_prefix_ci(trimmed, &route.auth_prefix).unwrap_or(trimmed)
            } else {
                trimmed
            };
            if constant_time_eq(candidate.trim().as_bytes(), expected) {
                return PlaceholderAuth::Valid;
            }
        }
    }
    if saw_any {
        PlaceholderAuth::Invalid
    } else {
        PlaceholderAuth::Missing
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then_some(&s[prefix.len()..])
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn strip_forwarded_headers(
    headers: &[(String, String)],
    route_auth_header: &str,
) -> Vec<(String, String)> {
    let conn_nominated = collect_connection_nominated(headers);
    let route_auth_lower = route_auth_header.to_ascii_lowercase();
    headers
        .iter()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !(is_hop_by_hop(&lower)
                || conn_nominated.contains(&lower)
                || lower == "host"
                || lower == "content-length"
                || lower == "authorization"
                || lower == "x-elfin-broker-token"
                || lower == route_auth_lower)
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_validation_rejects_unsafe_origins_bad_ids_and_hop_by_hop_headers() {
        for bad_origin in [
            "http://api.github.com",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://192.168.1.5",
            "https://169.254.169.254",
            "https://localhost",
            "https://user:pass@api.github.com",
            "https://api.github.com:8443",
            "https://api.github.com/v1?x=1",
        ] {
            let route = CredentialRoute::new(
                "github",
                bad_origin,
                "Authorization",
                "Bearer ",
                SecretString::new("real_secret"),
            );
            assert!(CredentialBroker::new(&[route]).is_err(), "{bad_origin}");
        }
        for bad_id in ["", "UPPER", "bad/id", "bad.id", "a".repeat(33).as_str()] {
            let route = CredentialRoute::new(
                bad_id,
                "https://api.github.com",
                "Authorization",
                "Bearer ",
                SecretString::new("real_secret"),
            );
            assert!(CredentialBroker::new(&[route]).is_err(), "{bad_id}");
        }
        for bad_header in ["Transfer-Encoding", "Host", "Bad\r\nHeader", "Connection"] {
            let route = CredentialRoute::new(
                "github",
                "https://api.github.com",
                bad_header,
                "Bearer ",
                SecretString::new("real_secret"),
            );
            assert!(CredentialBroker::new(&[route]).is_err(), "{bad_header}");
        }
    }

    #[test]
    fn placeholder_tokens_are_random_128_bit_hex_and_never_equal_real_secret() {
        let broker = CredentialBroker::new(&[
            CredentialRoute::new(
                "github",
                "https://api.github.com",
                "Authorization",
                "Bearer ",
                SecretString::new("ghp_real_secret_value"),
            ),
            CredentialRoute::new(
                "npm",
                "https://registry.npmjs.org",
                "Authorization",
                "Bearer ",
                SecretString::new("npm_real_secret_value"),
            ),
        ])
        .unwrap();
        let ph_a = broker.placeholder_for("github").unwrap();
        let ph_b = broker.placeholder_for("npm").unwrap();
        assert!(ph_a.starts_with("elfin_broker_"));
        assert_eq!(ph_a.len(), "elfin_broker_".len() + 32);
        assert_ne!(ph_a, ph_b);
        let envs = format!("{:?}", broker.child_env_vars("http://127.0.0.1:45555"));
        assert!(!envs.contains("ghp_real_secret_value"));
        assert!(!envs.contains("npm_real_secret_value"));
        assert!(envs.contains(ph_a));
    }

    #[test]
    fn parse_broker_target_never_hijacks_external_forward_http_broker_paths() {
        assert_eq!(
            CredentialBroker::parse_broker_target("/broker/github/user", Some("127.0.0.1:8080")),
            Some(("github".to_string(), "/user".to_string()))
        );
        assert_eq!(
            CredentialBroker::parse_broker_target(
                "http://127.0.0.1:8080/broker/github/user",
                Some("127.0.0.1:8080")
            ),
            Some(("github".to_string(), "/user".to_string()))
        );
        assert_eq!(
            CredentialBroker::parse_broker_target(
                "Http://github.elfin.local/user",
                Some("github.elfin.local")
            ),
            Some(("github".to_string(), "/user".to_string()))
        );
        assert_eq!(
            CredentialBroker::parse_broker_target(
                "http://example.com/broker/github/user",
                Some("example.com")
            ),
            None
        );
        assert_eq!(
            CredentialBroker::parse_broker_target(
                "Http://169.254.169.254/broker/github/user",
                Some("169.254.169.254")
            ),
            None
        );
    }
}
