//! Strict, validated configuration schema for `elfin-web` (`web@1`).
//!
//! Supported search providers:
//! - Anonymous (keyless): `exa_mcp` + `keenable` fallback (default in `auto` mode)
//! - Official keyed JSON APIs: `tavily`, `brave`, `exa`
//! - Generic declarative `custom_http` (no built-in paid/self-hosted presets; requires explicit
//!   `custom_endpoints` grant binding endpoint URL -> allowed credential env var names)
//!
//! Resolved secrets are NEVER stored in these serializable configuration structs.

use crate::error::{WebError, WebResult};
use crate::policy::parse_origin_set;
use crate::url_norm::{normalize_origin, normalize_url, url_origin, DEFAULT_URL_LIMIT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

pub const EXA_MCP_ENDPOINT: &str = "https://mcp.exa.ai/mcp";
pub const KEENABLE_ENDPOINT: &str = "https://api.keenable.ai/v1/search/public";
pub const TAVILY_ENDPOINT: &str = "https://api.tavily.com/search";
pub const BRAVE_ENDPOINT: &str = "https://api.search.brave.com/res/v1/web/search";
pub const EXA_API_ENDPOINT: &str = "https://api.exa.ai/search";

pub const DEFAULT_SEARCH_NUM_RESULTS: usize = 8;
pub const MAX_SEARCH_NUM_RESULTS: usize = 20;
pub const DEFAULT_SEARCH_TIMEOUT_SECONDS: u64 = 30;
pub const MAX_TIMEOUT_SECONDS: u64 = 120;
pub const DEFAULT_FETCH_MAX_TOKENS: usize = 16_000;
pub const MAX_FETCH_MAX_TOKENS: usize = 64_000;
pub const DEFAULT_FETCH_TIMEOUT_SECONDS: u64 = 60;
pub const MAX_FALLBACK_CHAIN_LEN: usize = 5;

const ALLOWED_INPUT_MARKERS: &[&str] = &["query", "limit", "allowed_domains", "blocked_domains"];
const ALLOWED_CUSTOM_HEADERS: &[&str] = &[
    "accept",
    "content-type",
    "authorization",
    "x-api-key",
    "x-subscription-token",
];

/// Volatile runtime knobs safe for zero-restart `Fiber::update` (never alter security policies,
/// destination grants, credentials, or cached origin validity).
pub const WEB_VOLATILE_PATHS: &[&str] = &[
    "search.num_results",
    "search.timeout_seconds",
    "fetch.max_tokens",
    "fetch.timeout_seconds",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyDnsMode {
    #[default]
    Local,
    Remote,
}

impl ProxyDnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebEgressConfig {
    /// Optional explicit proxy origin (`http(s)://host[:port]`, no credentials or path).
    #[serde(default)]
    pub proxy_url: Option<String>,
    /// DNS resolution policy when `proxy_url` is set (`local` or `remote`).
    #[serde(default)]
    pub proxy_dns: ProxyDnsMode,
    /// Whether desktop hosts (e.g. `elfin-cli`) may inherit ambient/OS HTTP proxy settings
    /// (`HTTPS_PROXY`/`HTTP_PROXY` or Windows System Proxy) when `proxy_url` is unset.
    /// `None` lets the host decide (`elfin-cli` enables auto-detection; embedded/server hosts
    /// stay strictly direct). Set `false` to force direct egress even when a system proxy exists.
    #[serde(default)]
    pub system_proxy: Option<bool>,
    /// When `true` and `proxy_url` is unset, allow DNS-resolved RFC 2544 `198.18.0.0/15`
    /// addresses handed out by transparent fake-IP TUN proxies (Clash/Mihomo/sing-box/Surge).
    /// Literal `198.18.0.0/15` IP URLs and all loopback/LAN/link-local/IMDS ranges remain
    /// unconditionally blocked.
    #[serde(default)]
    pub allow_fake_ip_dns: bool,
    /// Optional enterprise PEM CA bundle path (inherited from Elfin's `--ca-cert` / `ELFIN_CA_CERT`).
    #[serde(default)]
    pub ca_cert_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebSearchMode {
    Off,
    #[default]
    Auto,
    Provider,
}

impl WebSearchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Provider => "provider",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebFetchMode {
    Off,
    #[default]
    On,
}

impl WebFetchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CustomHttpMethod {
    #[default]
    Get,
    Post,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomAuthLocation {
    #[default]
    None,
    Header,
    Query,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomHttpAuthConfig {
    pub location: CustomAuthLocation,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub key_env: Option<String>,
    #[serde(default)]
    pub prefix: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct CustomHttpRequestConfig {
    #[serde(default)]
    pub query_params: BTreeMap<String, Value>,
    /// Presence of `Some(Value::Null)` sends literal JSON `null`, matching iCode's `send_body`.
    #[serde(default)]
    pub json: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct CustomHttpResponseMapping {
    pub results_pointer: String,
    pub url_pointer: String,
    #[serde(default)]
    pub title_pointer: Option<String>,
    #[serde(default)]
    pub snippet_pointer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomEndpointGrant {
    pub url: String,
    #[serde(default)]
    pub credential_env_names: Vec<String>,
}

/// Validated configuration body for a generic declarative `custom_http` search provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomHttpProviderConfig {
    pub endpoint: String,
    #[serde(default)]
    pub method: CustomHttpMethod,
    #[serde(default)]
    pub auth: CustomHttpAuthConfig,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub request: CustomHttpRequestConfig,
    pub response: CustomHttpResponseMapping,
}

/// Validated search provider wire mapping, before credential resolution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchProviderConfig {
    ExaMcp,
    Keenable,
    Tavily { api_key_env: String },
    Brave { api_key_env: String },
    Exa { api_key_env: String },
    CustomHttp(Box<CustomHttpProviderConfig>),
}

impl SearchProviderConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::ExaMcp => "exa_mcp",
            Self::Keenable => "keenable",
            Self::Tavily { .. } => "tavily",
            Self::Brave { .. } => "brave",
            Self::Exa { .. } => "exa",
            Self::CustomHttp { .. } => "custom_http",
        }
    }

    pub fn is_anonymous(&self) -> bool {
        matches!(self, Self::ExaMcp | Self::Keenable)
    }

    pub fn url(&self) -> &str {
        match self {
            Self::ExaMcp => EXA_MCP_ENDPOINT,
            Self::Keenable => KEENABLE_ENDPOINT,
            Self::Tavily { .. } => TAVILY_ENDPOINT,
            Self::Brave { .. } => BRAVE_ENDPOINT,
            Self::Exa { .. } => EXA_API_ENDPOINT,
            Self::CustomHttp(cfg) => cfg.endpoint.as_str(),
        }
    }

    /// Collect every environment variable name referenced by this provider's auth or templates.
    pub fn credential_names(&self) -> WebResult<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        match self {
            Self::ExaMcp | Self::Keenable => {}
            Self::Tavily { api_key_env }
            | Self::Brave { api_key_env }
            | Self::Exa { api_key_env } => {
                validate_env_name(api_key_env)?;
                names.insert(api_key_env.clone());
            }
            Self::CustomHttp(cfg) => {
                if cfg.auth.location != CustomAuthLocation::None {
                    if let Some(env_name) = cfg.auth.key_env.as_deref() {
                        validate_env_name(env_name)?;
                        names.insert(env_name.to_string());
                    }
                }
                for val in cfg.request.query_params.values() {
                    collect_template_envs(val, true, 0, &mut names)?;
                }
                if let Some(body) = &cfg.request.json {
                    collect_template_envs(body, false, 0, &mut names)?;
                }
            }
        }
        Ok(names)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebSearchConfig {
    pub mode: WebSearchMode,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub fallback_chain: Option<Vec<String>>,
    #[serde(default)]
    pub providers: BTreeMap<String, SearchProviderConfig>,
    pub num_results: usize,
    pub timeout_seconds: u64,
    #[serde(default)]
    pub private_origins: Vec<String>,
    #[serde(default)]
    pub http_origins: Vec<String>,
    #[serde(default)]
    pub custom_endpoints: Vec<CustomEndpointGrant>,
}

impl Default for WebSearchConfig {
    fn default() -> Self {
        Self {
            mode: WebSearchMode::Auto,
            provider: None,
            fallback_chain: None,
            providers: BTreeMap::new(),
            num_results: DEFAULT_SEARCH_NUM_RESULTS,
            timeout_seconds: DEFAULT_SEARCH_TIMEOUT_SECONDS,
            private_origins: Vec::new(),
            http_origins: Vec::new(),
            custom_endpoints: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebFetchConfig {
    pub mode: WebFetchMode,
    pub max_tokens: usize,
    pub timeout_seconds: u64,
    #[serde(default)]
    pub private_origins: Vec<String>,
    #[serde(default)]
    pub http_origins: Vec<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub denied_origins: Vec<String>,
}

impl Default for WebFetchConfig {
    fn default() -> Self {
        Self {
            mode: WebFetchMode::On,
            max_tokens: DEFAULT_FETCH_MAX_TOKENS,
            timeout_seconds: DEFAULT_FETCH_TIMEOUT_SECONDS,
            private_origins: Vec::new(),
            http_origins: Vec::new(),
            allowed_origins: Vec::new(),
            denied_origins: Vec::new(),
        }
    }
}

/// Complete `elfin-web` Corin plugin configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct WebPluginConfig {
    pub egress: WebEgressConfig,
    pub search: WebSearchConfig,
    pub fetch: WebFetchConfig,
}

impl WebPluginConfig {
    /// Disabled preset (`search: off`, `fetch: off`).
    pub fn disabled() -> Self {
        Self {
            egress: WebEgressConfig::default(),
            search: WebSearchConfig {
                mode: WebSearchMode::Off,
                ..Default::default()
            },
            fetch: WebFetchConfig {
                mode: WebFetchMode::Off,
                ..Default::default()
            },
        }
    }
}

pub fn is_valid_provider_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

pub fn validate_env_name(name: &str) -> WebResult<()> {
    let bytes = name.as_bytes();
    let ok = !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !ok {
        return Err(WebError::config(format!(
            "Invalid environment variable name `{name}`"
        )));
    }
    Ok(())
}

pub fn validate_json_pointer(ptr: &str) -> WebResult<()> {
    if !ptr.is_empty() && !ptr.starts_with('/') {
        return Err(WebError::config(format!("Invalid JSON Pointer `{ptr}`")));
    }
    let bytes = ptr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'~' {
            match bytes.get(i + 1) {
                Some(b'0' | b'1') => i += 2,
                _ => return Err(WebError::config(format!("Invalid JSON Pointer `{ptr}`"))),
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn collect_template_envs(
    value: &Value,
    query: bool,
    depth: usize,
    out: &mut BTreeSet<String>,
) -> WebResult<()> {
    if depth > 20 {
        return Err(WebError::config("Request template is too deeply nested"));
    }
    match value {
        Value::Object(map) => {
            if map.contains_key("$env") || map.contains_key("$input") {
                if map.len() != 1 {
                    return Err(WebError::config(
                        "Dynamic markers must occupy the entire node",
                    ));
                }
                if let Some(env_val) = map.get("$env") {
                    let env_str = env_val
                        .as_str()
                        .ok_or_else(|| WebError::config("Expected an environment variable name"))?;
                    validate_env_name(env_str)?;
                    out.insert(env_str.to_string());
                    return Ok(());
                }
                if let Some(input_val) = map.get("$input") {
                    let input_str = input_val
                        .as_str()
                        .ok_or_else(|| WebError::config("Unknown request input marker"))?;
                    if !ALLOWED_INPUT_MARKERS.contains(&input_str) {
                        return Err(WebError::config(format!(
                            "Unknown request input marker `{input_str}`"
                        )));
                    }
                    return Ok(());
                }
            }
            if query {
                return Err(WebError::config(
                    "Query parameter values cannot contain objects",
                ));
            }
            for (k, v) in map {
                if k.starts_with('$') {
                    return Err(WebError::config(format!(
                        "Invalid request template key `{k}`"
                    )));
                }
                collect_template_envs(v, false, depth + 1, out)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                if query && (item.is_object() || item.is_array()) {
                    return Err(WebError::config(
                        "Query parameters require scalar list items",
                    ));
                }
                collect_template_envs(item, query, depth + 1, out)?;
            }
            Ok(())
        }
        Value::Null if query => Err(WebError::config("Query parameters cannot be null")),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

/// Parse and validate `custom_endpoints` grants: normalized endpoint URL -> allowed env var names.
pub fn parse_custom_endpoint_grants(
    grants: &[CustomEndpointGrant],
) -> WebResult<BTreeMap<String, BTreeSet<String>>> {
    let mut map = BTreeMap::new();
    for entry in grants {
        let url = normalize_url(&entry.url, DEFAULT_URL_LIMIT, true).map_err(|_| {
            WebError::config(format!("Invalid custom endpoint grant URL `{}`", entry.url))
        })?;
        if map.contains_key(&url) {
            return Err(WebError::config(format!(
                "Duplicate custom endpoint grant `{url}`"
            )));
        }
        let mut envs = BTreeSet::new();
        for env_name in &entry.credential_env_names {
            validate_env_name(env_name)?;
            envs.insert(env_name.clone());
        }
        map.insert(url, envs);
    }
    Ok(map)
}

/// Validate a single provider mapping (including auth headers, templates, pointers, and size caps).
pub fn validate_provider_config(provider_id: &str, cfg: &SearchProviderConfig) -> WebResult<()> {
    if !is_valid_provider_id(provider_id) {
        return Err(WebError::config(format!(
            "Invalid search provider ID `{provider_id}`"
        )));
    }
    match cfg {
        SearchProviderConfig::ExaMcp | SearchProviderConfig::Keenable => Ok(()),
        SearchProviderConfig::Tavily { api_key_env }
        | SearchProviderConfig::Brave { api_key_env }
        | SearchProviderConfig::Exa { api_key_env } => validate_env_name(api_key_env),
        SearchProviderConfig::CustomHttp(custom) => {
            let CustomHttpProviderConfig {
                endpoint,
                method,
                auth,
                headers,
                request,
                response,
            } = custom.as_ref();
            let _ = normalize_url(endpoint, DEFAULT_URL_LIMIT, true).map_err(|_| {
                WebError::config(format!(
                    "Search provider `{provider_id}` has invalid endpoint URL `{endpoint}`"
                ))
            })?;
            match auth.location {
                CustomAuthLocation::None => {
                    if auth.name.is_some() || auth.key_env.is_some() || !auth.prefix.is_empty() {
                        return Err(WebError::config(format!(
                            "Unauthenticated provider `{provider_id}` cannot specify auth fields"
                        )));
                    }
                }
                CustomAuthLocation::Header | CustomAuthLocation::Query => {
                    let key_env = auth.key_env.as_deref().ok_or_else(|| {
                        WebError::config(format!("Provider `{provider_id}` auth requires key_env"))
                    })?;
                    validate_env_name(key_env)?;
                    let field_name = auth.name.as_deref().ok_or_else(|| {
                        WebError::config(format!("Provider `{provider_id}` auth requires name"))
                    })?;
                    if field_name.is_empty()
                        || !field_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    {
                        return Err(WebError::config(format!(
                            "Provider `{provider_id}` has invalid authentication field name"
                        )));
                    }
                    if auth.prefix.contains(['\r', '\n']) {
                        return Err(WebError::config(format!(
                            "Provider `{provider_id}` has invalid authentication prefix"
                        )));
                    }
                }
            }
            let mut seen_headers = BTreeSet::new();
            for (k, v) in headers {
                let lower = k.to_ascii_lowercase();
                if !ALLOWED_CUSTOM_HEADERS.contains(&lower.as_str())
                    || !seen_headers.insert(lower.clone())
                {
                    return Err(WebError::config(format!(
                        "Provider `{provider_id}` has unsupported or duplicate header `{k}`"
                    )));
                }
                if v.contains(['\r', '\n']) {
                    return Err(WebError::config(format!(
                        "Provider `{provider_id}` has invalid header value for `{k}`"
                    )));
                }
                if lower != "accept" && lower != "content-type" {
                    return Err(WebError::config(format!(
                        "Credential header `{k}` must use auth with an environment variable"
                    )));
                }
                if lower == "content-type" && !v.eq_ignore_ascii_case("application/json") {
                    return Err(WebError::config(
                        "POST content-type must be application/json",
                    ));
                }
            }
            if auth.location == CustomAuthLocation::Header {
                let name_lower = auth.name.as_deref().unwrap_or("").to_ascii_lowercase();
                if !ALLOWED_CUSTOM_HEADERS.contains(&name_lower.as_str())
                    || seen_headers.contains(&name_lower)
                {
                    return Err(WebError::config(format!(
                        "Provider `{provider_id}` has unsupported or conflicting auth header"
                    )));
                }
            }
            if *method == CustomHttpMethod::Get && request.json.is_some() {
                return Err(WebError::config(format!(
                    "Provider `{provider_id}` GET request cannot contain a JSON body"
                )));
            }
            let mut envs = BTreeSet::new();
            for v in request.query_params.values() {
                collect_template_envs(v, true, 0, &mut envs)?;
            }
            if let Some(body) = &request.json {
                collect_template_envs(body, false, 0, &mut envs)?;
            }
            if auth.location == CustomAuthLocation::Query {
                let qname = auth.name.as_deref().unwrap_or("");
                if request.query_params.contains_key(qname) {
                    return Err(WebError::config(format!(
                        "Provider `{provider_id}` query auth conflicts with query_params `{qname}`"
                    )));
                }
            }
            if response.results_pointer.is_empty() || response.url_pointer.is_empty() {
                return Err(WebError::config(format!(
                    "Provider `{provider_id}` response mapping requires results_pointer and url_pointer"
                )));
            }
            validate_json_pointer(&response.results_pointer)?;
            validate_json_pointer(&response.url_pointer)?;
            if let Some(tp) = response.title_pointer.as_deref() {
                validate_json_pointer(tp)?;
            }
            if let Some(sp) = response.snippet_pointer.as_deref() {
                validate_json_pointer(sp)?;
            }
            let req_bytes = serde_json::to_vec(request)
                .map(|b| b.len())
                .unwrap_or(usize::MAX);
            let hdr_bytes = serde_json::to_vec(headers)
                .map(|b| b.len())
                .unwrap_or(usize::MAX);
            if req_bytes > 300 * 1024 || hdr_bytes > 16 * 1024 {
                return Err(WebError::config(format!(
                    "Provider `{provider_id}` HTTP configuration exceeds size limit"
                )));
            }
            Ok(())
        }
    }
}

/// Resolve the selected provider ID chain and configs for `WebSearchConfig` (before credential lookup).
pub fn resolve_selected_search_chain(
    cfg: &WebSearchConfig,
) -> WebResult<Vec<(String, SearchProviderConfig)>> {
    if cfg.mode == WebSearchMode::Off {
        return Ok(Vec::new());
    }
    let (chain, configured): (Vec<String>, BTreeMap<String, SearchProviderConfig>) = match cfg.mode
    {
        WebSearchMode::Off => return Ok(Vec::new()),
        WebSearchMode::Provider => {
            let Some(ref selected) = cfg.provider else {
                return Err(WebError::config(
                    "web.search mode `provider` requires `provider` and no `fallback_chain`",
                ));
            };
            if cfg.fallback_chain.is_some() {
                return Err(WebError::config(
                    "web.search mode `provider` requires `provider` and no `fallback_chain`",
                ));
            }
            (vec![selected.clone()], cfg.providers.clone())
        }
        WebSearchMode::Auto => {
            if cfg.provider.is_none() && cfg.fallback_chain.is_none() && cfg.providers.is_empty() {
                let mut defaults = BTreeMap::new();
                defaults.insert("exa".to_string(), SearchProviderConfig::ExaMcp);
                defaults.insert("keenable".to_string(), SearchProviderConfig::Keenable);
                (vec!["exa".to_string(), "keenable".to_string()], defaults)
            } else {
                let Some(ref chain) = cfg.fallback_chain else {
                    return Err(WebError::config(
                        "web.search mode `auto` requires a non-empty `fallback_chain` (and no `provider`) when providers are configured",
                    ));
                };
                if cfg.provider.is_some() || chain.is_empty() {
                    return Err(WebError::config(
                        "web.search mode `auto` requires a non-empty `fallback_chain` (and no `provider`) when providers are configured",
                    ));
                }
                (chain.clone(), cfg.providers.clone())
            }
        }
    };

    let grants = parse_custom_endpoint_grants(&cfg.custom_endpoints)?;
    let http_origins = parse_origin_set(&cfg.http_origins)?;
    let mut selected = Vec::with_capacity(chain.len());

    for id in chain {
        let Some(p_cfg) = configured.get(&id) else {
            return Err(WebError::config(format!(
                "web.search selects provider `{id}`, which is not defined in `providers`"
            )));
        };
        validate_provider_config(&id, p_cfg)?;
        let cred_names = p_cfg.credential_names()?;
        let normalized_endpoint = normalize_url(p_cfg.url(), DEFAULT_URL_LIMIT, true)?;
        if matches!(p_cfg, SearchProviderConfig::CustomHttp(_)) {
            let Some(granted_envs) = grants.get(&normalized_endpoint) else {
                return Err(WebError::config(format!(
                    "Search provider `{id}` endpoint `{normalized_endpoint}` is not granted in `web.search.custom_endpoints`"
                )));
            };
            let ungranted: Vec<String> = cred_names.difference(granted_envs).cloned().collect();
            if !ungranted.is_empty() {
                return Err(WebError::config(format!(
                    "Search provider `{id}` uses credential(s) {}, which its `custom_endpoints` grant does not list",
                    ungranted.join(", ")
                )));
            }
        }
        let parsed = Url::parse(&normalized_endpoint).map_err(|_| WebError::new("invalid_url"))?;
        let origin = url_origin(&normalized_endpoint)?;
        if parsed.scheme() != "https" && !http_origins.contains(&origin) {
            return Err(WebError::config(format!(
                "Search provider `{id}` uses plain HTTP; grant `{origin}` in `web.search.http_origins`"
            )));
        }
        let normalized_cfg = match p_cfg {
            SearchProviderConfig::CustomHttp(custom) => {
                let mut cloned = (**custom).clone();
                cloned.endpoint = normalized_endpoint;
                SearchProviderConfig::CustomHttp(Box::new(cloned))
            }
            other => other.clone(),
        };
        selected.push((id, normalized_cfg));
    }
    Ok(selected)
}

/// Validate a full [`WebPluginConfig`], returning all schema/policy issues.
pub fn validate_config(cfg: &WebPluginConfig) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();

    if let Some(proxy) = cfg.egress.proxy_url.as_deref() {
        let trimmed = proxy.trim();
        if !trimmed.is_empty() {
            if let Err(e) = normalize_origin(trimmed) {
                issues.push(format!("egress.proxy_url: {e}"));
            }
        }
    }
    if let Some(ca) = cfg.egress.ca_cert_path.as_deref() {
        if ca.trim().is_empty() {
            issues.push("egress.ca_cert_path must not be blank when set".to_string());
        }
    }

    if !(1..=MAX_SEARCH_NUM_RESULTS).contains(&cfg.search.num_results) {
        issues.push(format!(
            "search.num_results must be between 1 and {MAX_SEARCH_NUM_RESULTS}"
        ));
    }
    if !(1..=MAX_TIMEOUT_SECONDS).contains(&cfg.search.timeout_seconds) {
        issues.push(format!(
            "search.timeout_seconds must be between 1 and {MAX_TIMEOUT_SECONDS}"
        ));
    }
    if let Some(ref pid) = cfg.search.provider {
        if !is_valid_provider_id(pid) {
            issues.push(format!("search.provider: invalid provider ID `{pid}`"));
        }
    }
    if let Some(ref chain) = cfg.search.fallback_chain {
        if chain.len() > MAX_FALLBACK_CHAIN_LEN {
            issues.push(format!(
                "search.fallback_chain may contain at most {MAX_FALLBACK_CHAIN_LEN} providers"
            ));
        }
        let mut seen = BTreeSet::new();
        for id in chain {
            if !is_valid_provider_id(id) || !seen.insert(id.as_str()) {
                issues.push(format!(
                    "search.fallback_chain contains invalid or duplicate provider ID `{id}`"
                ));
            }
        }
    }
    for (id, p_cfg) in &cfg.search.providers {
        if let Err(e) = validate_provider_config(id, p_cfg) {
            issues.push(format!("search.providers.{id}: {e}"));
        }
    }
    if let Err(e) = parse_origin_set(&cfg.search.private_origins) {
        issues.push(format!("search.private_origins: {e}"));
    }
    if let Err(e) = parse_origin_set(&cfg.search.http_origins) {
        issues.push(format!("search.http_origins: {e}"));
    }
    if let Err(e) = parse_custom_endpoint_grants(&cfg.search.custom_endpoints) {
        issues.push(format!("search.custom_endpoints: {e}"));
    }
    if issues.is_empty() {
        if let Err(e) = resolve_selected_search_chain(&cfg.search) {
            issues.push(e.to_string());
        }
    }

    if !(1..=MAX_FETCH_MAX_TOKENS).contains(&cfg.fetch.max_tokens) {
        issues.push(format!(
            "fetch.max_tokens must be between 1 and {MAX_FETCH_MAX_TOKENS}"
        ));
    }
    if !(1..=MAX_TIMEOUT_SECONDS).contains(&cfg.fetch.timeout_seconds) {
        issues.push(format!(
            "fetch.timeout_seconds must be between 1 and {MAX_TIMEOUT_SECONDS}"
        ));
    }
    for (label, list) in [
        ("fetch.private_origins", &cfg.fetch.private_origins),
        ("fetch.http_origins", &cfg.fetch.http_origins),
        ("fetch.allowed_origins", &cfg.fetch.allowed_origins),
        ("fetch.denied_origins", &cfg.fetch.denied_origins),
    ] {
        if let Err(e) = parse_origin_set(list) {
            issues.push(format!("{label}: {e}"));
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

/// JSON Schema (2020-12) for [`WebPluginConfig`].
pub fn web_config_schema() -> String {
    let origin_array = json!({ "type": "array", "items": { "type": "string" } });
    let mut root_props = Map::new();
    root_props.insert(
        "egress".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "proxy_url": { "type": ["string", "null"] },
                "proxy_dns": { "type": "string", "enum": ["local", "remote"] },
                "system_proxy": { "type": ["boolean", "null"] },
                "allow_fake_ip_dns": { "type": "boolean" },
                "ca_cert_path": { "type": ["string", "null"] }
            }
        }),
    );
    root_props.insert(
        "search".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "mode": { "type": "string", "enum": ["off", "auto", "provider"] },
                "provider": { "type": ["string", "null"] },
                "fallback_chain": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": MAX_FALLBACK_CHAIN_LEN },
                "providers": { "type": "object" },
                "num_results": { "type": "integer", "minimum": 1, "maximum": MAX_SEARCH_NUM_RESULTS },
                "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT_SECONDS },
                "private_origins": origin_array,
                "http_origins": origin_array,
                "custom_endpoints": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["url"],
                        "properties": {
                            "url": { "type": "string" },
                            "credential_env_names": { "type": "array", "items": { "type": "string" } }
                        }
                    }
                }
            }
        }),
    );
    root_props.insert(
        "fetch".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "mode": { "type": "string", "enum": ["off", "on"] },
                "max_tokens": { "type": "integer", "minimum": 1, "maximum": MAX_FETCH_MAX_TOKENS },
                "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT_SECONDS },
                "private_origins": origin_array,
                "http_origins": origin_array,
                "allowed_origins": origin_array,
                "denied_origins": origin_array
            }
        }),
    );
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "WebPluginConfig",
        "type": "object",
        "additionalProperties": false,
        "properties": Value::Object(root_props)
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_auto_mode_selects_exa_mcp_with_keenable_fallback() {
        let cfg = WebPluginConfig::default();
        assert!(validate_config(&cfg).is_ok());
        let chain = resolve_selected_search_chain(&cfg.search).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].0, "exa");
        assert_eq!(chain[0].1, SearchProviderConfig::ExaMcp);
        assert_eq!(chain[1].0, "keenable");
        assert_eq!(chain[1].1, SearchProviderConfig::Keenable);
    }

    #[test]
    fn rejects_ungranted_custom_http_endpoint_and_credentials() {
        let mut cfg = WebPluginConfig::default();
        cfg.search.mode = WebSearchMode::Provider;
        cfg.search.provider = Some("corp".to_string());
        cfg.search.providers.insert(
            "corp".to_string(),
            SearchProviderConfig::CustomHttp(Box::new(CustomHttpProviderConfig {
                endpoint: "https://search.corp.example/api".to_string(),
                method: CustomHttpMethod::Get,
                auth: CustomHttpAuthConfig {
                    location: CustomAuthLocation::Header,
                    name: Some("Authorization".to_string()),
                    key_env: Some("CORP_SEARCH_KEY".to_string()),
                    prefix: "Bearer ".to_string(),
                },
                headers: BTreeMap::new(),
                request: CustomHttpRequestConfig {
                    query_params: BTreeMap::from([("q".to_string(), json!({"$input": "query"}))]),
                    json: None,
                },
                response: CustomHttpResponseMapping {
                    results_pointer: "/items".to_string(),
                    url_pointer: "/url".to_string(),
                    title_pointer: Some("/title".to_string()),
                    snippet_pointer: Some("/snippet".to_string()),
                },
            })),
        );
        assert!(validate_config(&cfg).is_err());

        cfg.search.custom_endpoints.push(CustomEndpointGrant {
            url: "https://search.corp.example/api".to_string(),
            credential_env_names: vec![],
        });
        assert!(validate_config(&cfg).is_err());

        cfg.search.custom_endpoints[0]
            .credential_env_names
            .push("CORP_SEARCH_KEY".to_string());
        assert!(validate_config(&cfg).is_ok());
    }
}
