use crate::error::{ProviderError, ProviderErrorKind, Result};
use crate::secret::SecretString;
use crate::transport::{
    is_forbidden_global_extra_auth_header, is_forbidden_global_extra_header,
    is_reserved_transport_header, redact_headers, redact_url,
};
use crate::types::{Api, Model, ModelCost, OpenAiCompat, RetryConfig, StreamLimits, TimeoutConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Configuration schema accepted by `ProviderPlugin` via Corin `Config`.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderPluginConfig {
    /// Named provider definitions (base_url, api_key, default headers, compat).
    pub providers: BTreeMap<String, ProviderEntryConfig>,
    /// Named model aliases mapping to `(provider, model_id, overrides)`.
    pub models: BTreeMap<String, ModelEntryConfig>,
    /// Optional default model alias used when callers omit a model.
    pub default_model: Option<String>,
    pub default_timeouts: Option<TimeoutConfig>,
    pub default_retry: Option<RetryConfig>,
    /// Optional default streaming memory/framing limits for all requests on this service.
    pub default_limits: Option<StreamLimits>,
    /// Optional path to a PEM CA certificate bundle (single or multi-cert) for corporate
    /// TLS-inspection proxies or private LLM gateways. Supports `${ENV_VAR}` interpolation;
    /// falls back to `ELFIN_CA_CERT` / `SSL_CERT_FILE` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    /// Optional global extra HTTP headers applied to outbound provider requests (lowest
    /// precedence, overridden by provider/model/request headers; redacted in logs/errors).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
}

impl fmt::Debug for ProviderPluginConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderPluginConfig")
            .field("providers", &self.providers)
            .field("models", &self.models)
            .field("default_model", &self.default_model)
            .field("default_timeouts", &self.default_timeouts)
            .field("default_retry", &self.default_retry)
            .field("default_limits", &self.default_limits)
            .field("ca_cert_path", &self.ca_cert_path)
            .field("extra_headers", &redact_headers(&self.extra_headers))
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEntryConfig {
    pub api: Api,
    pub base_url: String,
    /// Supports `${ENV_VAR}` interpolation (strict: fails config load if unset).
    #[serde(default)]
    pub api_key: Option<String>,
    /// Optional environment variable name resolved lazily at request time when `api_key` is
    /// omitted. Bound to this provider's canonical HTTPS origin (port 443, no URL userinfo).
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub compat: Option<OpenAiCompat>,
}

impl fmt::Debug for ProviderEntryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderEntryConfig")
            .field("api", &self.api)
            .field("base_url", &redact_url(&self.base_url))
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("api_key_env", &self.api_key_env)
            .field("headers", &redact_headers(&self.headers))
            .field("compat", &self.compat)
            .finish()
    }
}

/// Partial model-level compatibility overrides merged field-by-field onto the provider's
/// [`OpenAiCompat`] (or `OpenAiCompat::default()` when the provider declared none).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenAiCompatOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_store: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_developer_role: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_reasoning_effort: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_usage_in_streaming: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens_field: Option<crate::types::MaxTokensField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thinking_format: Option<crate::types::ThinkingFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_strict_tools: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_image_input: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_temperature: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id_header: Option<String>,
    /// Optional provider-specific body parameter name (e.g. `"enable_thinking"`) used to
    /// toggle reasoning/thinking on or off on OpenAI-compatible endpoints.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thinking_enable_param: Option<String>,
}

impl OpenAiCompatOverride {
    /// Merge any specified override fields onto `base` (or `OpenAiCompat::default()`).
    pub fn merge_onto(&self, base: Option<&OpenAiCompat>) -> OpenAiCompat {
        let mut out = base.cloned().unwrap_or_default();
        if let Some(v) = self.supports_store {
            out.supports_store = v;
        }
        if let Some(v) = self.supports_developer_role {
            out.supports_developer_role = v;
        }
        if let Some(v) = self.supports_reasoning_effort {
            out.supports_reasoning_effort = v;
        }
        if let Some(v) = self.supports_usage_in_streaming {
            out.supports_usage_in_streaming = v;
        }
        if let Some(v) = self.max_tokens_field {
            out.max_tokens_field = v;
        }
        if let Some(v) = self.thinking_format {
            out.thinking_format = v;
        }
        if let Some(v) = self.supports_strict_tools {
            out.supports_strict_tools = v;
        }
        if let Some(v) = self.supports_image_input {
            out.supports_image_input = v;
        }
        if let Some(v) = self.supports_temperature {
            out.supports_temperature = v;
        }
        if let Some(v) = &self.session_id_header {
            out.session_id_header = Some(v.clone());
        }
        if let Some(v) = &self.thinking_enable_param {
            out.thinking_enable_param = Some(v.clone());
        }
        out
    }

    /// Resolve effective model `OpenAiCompat` from optional model overrides and provider defaults.
    pub fn resolve(own: Option<&Self>, provider: Option<&OpenAiCompat>) -> Option<OpenAiCompat> {
        match (own, provider) {
            (Some(ov), base) => Some(ov.merge_onto(base)),
            (None, Some(base)) => Some(base.clone()),
            (None, None) => None,
        }
    }
}

impl From<OpenAiCompat> for OpenAiCompatOverride {
    fn from(c: OpenAiCompat) -> Self {
        Self {
            supports_store: Some(c.supports_store),
            supports_developer_role: Some(c.supports_developer_role),
            supports_reasoning_effort: Some(c.supports_reasoning_effort),
            supports_usage_in_streaming: Some(c.supports_usage_in_streaming),
            max_tokens_field: Some(c.max_tokens_field),
            thinking_format: Some(c.thinking_format),
            supports_strict_tools: Some(c.supports_strict_tools),
            supports_image_input: Some(c.supports_image_input),
            supports_temperature: Some(c.supports_temperature),
            session_id_header: c.session_id_header,
            thinking_enable_param: c.thinking_enable_param,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEntryConfig {
    /// Wire model ID (defaults to the map key if omitted).
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    /// Name of a provider in `ProviderPluginConfig::providers`.
    pub provider: String,
    #[serde(default)]
    pub api: Option<Api>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub reasoning: Option<bool>,
    #[serde(default)]
    pub context_window: Option<u32>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub cost: ModelCost,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub compat: Option<OpenAiCompatOverride>,
}

impl fmt::Debug for ModelEntryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelEntryConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("provider", &self.provider)
            .field("api", &self.api)
            .field("base_url", &self.base_url.as_deref().map(redact_url))
            .field("reasoning", &self.reasoning)
            .field("context_window", &self.context_window)
            .field("max_tokens", &self.max_tokens)
            .field("cost", &self.cost)
            .field("headers", &redact_headers(&self.headers))
            .field("compat", &self.compat)
            .finish()
    }
}

/// Static structural and range validation shared by `Plugin::validate` and
/// `ProviderService::apply_config` (including incremental config deltas).
/// Returns a list of human-readable issues with field paths without echoing raw secret values.
pub fn validate_config_static(cfg: &ProviderPluginConfig) -> std::result::Result<(), Vec<String>> {
    let mut issues = Vec::new();

    if let Some(timeouts) = cfg.default_timeouts {
        if let Err(err) = crate::executor_policy::validate_timeouts(timeouts) {
            issues.push(format!("default_timeouts: {}", err.message));
        }
    }

    if let Some(retry) = cfg.default_retry {
        if let Err(err) = crate::executor_policy::validate_retry(retry) {
            issues.push(format!("default_retry.{}", err.message));
        }
    }

    if let Some(limits) = cfg.default_limits {
        if let Err(err) = crate::executor_policy::validate_limits(limits) {
            issues.push(format!("default_limits: {}", err.message));
        }
    }

    if let Some(ca_path) = &cfg.ca_cert_path {
        let trimmed = ca_path.trim();
        if trimmed.is_empty() {
            issues.push("ca_cert_path: must not be empty".to_string());
        } else if let Err(msg) = validate_env_placeholder_syntax(trimmed) {
            issues.push(format!("ca_cert_path: {msg}"));
        } else if has_control_chars_outside_placeholders(trimmed) {
            issues.push("ca_cert_path: contains invalid control characters".to_string());
        }
    }

    validate_global_extra_headers(&cfg.extra_headers, "extra_headers", &mut issues);

    for (prov_name, prov) in &cfg.providers {
        if !is_valid_http_base_url(&prov.base_url) {
            issues.push(format!(
                "providers.{prov_name}.base_url: must be a non-empty http:// or https:// URL"
            ));
        }
        if let Some(raw_key) = &prov.api_key {
            if let Err(msg) = validate_env_placeholder_syntax(raw_key) {
                issues.push(format!("providers.{prov_name}.api_key: {msg}"));
            } else if has_control_chars_outside_placeholders(raw_key)
                || (!raw_key.contains("${")
                    && reqwest::header::HeaderValue::from_str(raw_key).is_err())
            {
                issues.push(format!(
                    "providers.{prov_name}.api_key: contains invalid HTTP header characters"
                ));
            }
        }
        if let Some(env_var) = &prov.api_key_env {
            let trimmed = env_var.trim();
            if trimmed.is_empty()
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                issues.push(format!(
                    "providers.{prov_name}.api_key_env: must be a valid ASCII environment variable name"
                ));
            }
        }
        if let Some(hdr) = prov
            .compat
            .as_ref()
            .and_then(|c| c.session_id_header.as_deref())
        {
            if let Err(err) = crate::adapters::validate_custom_header(hdr, "session") {
                issues.push(format!(
                    "providers.{prov_name}.compat.session_id_header: {}",
                    err.message
                ));
            }
        }
        if let Some(param) = prov
            .compat
            .as_ref()
            .and_then(|c| c.thinking_enable_param.as_deref())
        {
            validate_thinking_enable_param(
                param,
                &format!("providers.{prov_name}.compat.thinking_enable_param"),
                &mut issues,
            );
        }
        validate_config_headers(
            &prov.headers,
            &format!("providers.{prov_name}.headers"),
            &mut issues,
        );
    }

    for (alias, m) in &cfg.models {
        if let Some(url) = &m.base_url {
            if !is_valid_http_base_url(url) {
                issues.push(format!(
                    "models.{alias}.base_url: must be a non-empty http:// or https:// URL"
                ));
            }
        }
        if m.context_window == Some(0) {
            issues.push(format!("models.{alias}.context_window: must be > 0"));
        }
        if m.max_tokens == Some(0) {
            issues.push(format!("models.{alias}.max_tokens: must be > 0"));
        }
        validate_model_cost(&m.cost, &format!("models.{alias}.cost"), &mut issues);
        if let Some(hdr) = m
            .compat
            .as_ref()
            .and_then(|c| c.session_id_header.as_deref())
        {
            if let Err(err) = crate::adapters::validate_custom_header(hdr, "session") {
                issues.push(format!(
                    "models.{alias}.compat.session_id_header: {}",
                    err.message
                ));
            }
        }
        if let Some(param) = m
            .compat
            .as_ref()
            .and_then(|c| c.thinking_enable_param.as_deref())
        {
            validate_thinking_enable_param(
                param,
                &format!("models.{alias}.compat.thinking_enable_param"),
                &mut issues,
            );
        }
        validate_config_headers(&m.headers, &format!("models.{alias}.headers"), &mut issues);

        let prov = cfg.providers.get(&m.provider);
        if prov.is_none() {
            if m.api.is_none() {
                issues.push(format!(
                    "models.{alias}.provider: references unknown provider `{}` without specifying `api`",
                    m.provider
                ));
            }
            if m.base_url.is_none() {
                issues.push(format!(
                    "models.{alias}.provider: references unknown provider `{}` without specifying `base_url`",
                    m.provider
                ));
            }
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

/// Complete standalone config validation used by `ProviderPlugin::validate` (where there is no
/// pre-existing registry state). Enforces all static rules plus `default_model` existence and
/// intra-config credential-to-endpoint binding so invalid configs fail before fiber restart.
pub fn validate_config_complete(
    cfg: &ProviderPluginConfig,
) -> std::result::Result<(), Vec<String>> {
    let mut issues = match validate_config_static(cfg) {
        Ok(()) => Vec::new(),
        Err(v) => v,
    };

    if let Some(dm) = &cfg.default_model {
        if !cfg.models.contains_key(dm) {
            issues.push(format!(
                "default_model: references unknown model alias `{dm}`"
            ));
        }
    }

    for (alias, m) in &cfg.models {
        if let Some(prov) = cfg.providers.get(&m.provider) {
            let has_creds_or_headers =
                prov.api_key.is_some() || prov.api_key_env.is_some() || !prov.headers.is_empty();
            if has_creds_or_headers {
                if let Some(override_url) = &m.base_url {
                    let prov_ep = canonical_endpoint(&prov.base_url);
                    let model_ep = canonical_endpoint(override_url);
                    if prov_ep.is_some() && model_ep.is_some() && prov_ep != model_ep {
                        issues.push(format!(
                            "models.{alias}.base_url: endpoint differs from provider `{}` credential/header endpoint",
                            m.provider
                        ));
                    }
                }
            }
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

fn validate_model_cost(cost: &ModelCost, prefix: &str, issues: &mut Vec<String>) {
    for (field, val) in [
        ("input", cost.input),
        ("output", cost.output),
        ("cache_read", cost.cache_read),
        ("cache_write", cost.cache_write),
    ] {
        if !val.is_finite() || val < 0.0 {
            issues.push(format!(
                "{prefix}.{field}: must be a finite non-negative number"
            ));
        }
    }
}

fn validate_thinking_enable_param(param: &str, path: &str, issues: &mut Vec<String>) {
    let trimmed = param.trim();
    if trimmed.is_empty() {
        issues.push(format!("{path}: must not be empty"));
    } else if crate::executor_policy::RESERVED_EXTRA_BODY_KEYS.contains(&trimmed) {
        issues.push(format!(
            "{path}: cannot overwrite protocol-reserved field `{trimmed}`"
        ));
    }
}

fn validate_config_headers(
    headers: &BTreeMap<String, String>,
    prefix: &str,
    issues: &mut Vec<String>,
) {
    validate_config_headers_inner(headers, prefix, false, issues);
}

fn validate_global_extra_headers(
    headers: &BTreeMap<String, String>,
    prefix: &str,
    issues: &mut Vec<String>,
) {
    validate_config_headers_inner(headers, prefix, true, issues);
}

fn validate_config_headers_inner(
    headers: &BTreeMap<String, String>,
    prefix: &str,
    forbid_auth: bool,
    issues: &mut Vec<String>,
) {
    for (k, v) in headers {
        if is_reserved_transport_header(k) {
            issues.push(format!(
                "{prefix}.{k}: cannot overwrite reserved transport header"
            ));
            continue;
        }
        if forbid_auth && is_forbidden_global_extra_auth_header(k) {
            issues.push(format!(
                "{prefix}.{k}: global extra_headers cannot set auth header `{k}`"
            ));
            continue;
        }
        if reqwest::header::HeaderName::from_bytes(k.as_bytes()).is_err() {
            issues.push(format!("{prefix}.{k}: invalid HTTP header name"));
            continue;
        }
        if let Err(msg) = validate_env_placeholder_syntax(v) {
            issues.push(format!("{prefix}.{k}: {msg}"));
        } else if has_control_chars_outside_placeholders(v)
            || (!v.contains("${") && reqwest::header::HeaderValue::from_str(v).is_err())
        {
            issues.push(format!(
                "{prefix}.{k}: contains invalid HTTP header value characters"
            ));
        }
    }
}

fn has_control_chars_outside_placeholders(input: &str) -> bool {
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        let prefix = &rest[..start];
        if prefix.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return true;
        }
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return true;
        };
        rest = &after[end + 1..];
    }
    rest.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Validate `${VAR}` interpolation syntax without reading environment variables or echoing values.
pub fn validate_env_placeholder_syntax(input: &str) -> std::result::Result<(), &'static str> {
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return Err("unclosed env placeholder `${` in config value");
        };
        if after[..end].is_empty() {
            return Err("empty env placeholder `${}` in config");
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

pub(crate) fn is_valid_http_base_url(url: &str) -> bool {
    // Reject any leading, trailing, or embedded whitespace (ASCII or Unicode), control
    // characters (C0/DEL/C1), or BOM (U+FEFF) on the RAW string (without `.trim()`), so
    // stored `base_url`, WHATWG URL parsing, and `redact_url` always interpret scheme and
    // authority boundaries identically.
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\u{FEFF}')
    {
        return false;
    }
    // Require explicit canonical `http://` or `https://` prefix (reject WHATWG-canonicalized
    // quirks like `http:user:pass@host`, `https:/host`, `https:///host`, or `http:\\host` so
    // config validation and URL redaction always agree on authority boundaries).
    let Some(rest) = url
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &url[7..])
        .or_else(|| {
            url.get(..8)
                .filter(|p| p.eq_ignore_ascii_case("https://"))
                .map(|_| &url[8..])
        })
    else {
        return false;
    };
    if rest.starts_with('/') {
        return false;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if rest[..authority_end].contains('\\') {
        return false;
    }
    reqwest::Url::parse(url)
        .map(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
        .unwrap_or(false)
}

/// Canonical endpoint key `(scheme, lower-host, effective-port, trimmed-path)` with userinfo,
/// query, and fragment stripped. Used to bind provider API keys to their configured endpoint.
pub(crate) fn canonical_endpoint(url: &str) -> Option<String> {
    if !is_valid_http_base_url(url) {
        return None;
    }
    let parsed = reqwest::Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    let path = parsed.path().trim_end_matches('/');
    Some(format!("{}://{}:{}{}", parsed.scheme(), host, port, path))
}

/// Expand `${VAR}` placeholders and validate a custom header map (lowercased keys,
/// non-reserved names, safe HTTP header values without echoing raw secrets in errors).
pub(crate) fn expand_and_validate_headers(
    headers: &BTreeMap<String, String>,
    label: &str,
) -> Result<BTreeMap<String, String>> {
    let mut expanded = BTreeMap::new();
    for (k, v) in headers {
        let val = expand_env_vars(v)?;
        crate::adapters::validate_custom_header(k, &val).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("{label} header error: {}", e.message),
            )
        })?;
        expanded.insert(k.to_ascii_lowercase(), val);
    }
    Ok(expanded)
}

/// Expand `${VAR}` placeholders and validate a global `extra_headers` map (lowercased keys,
/// non-reserved transport & non-auth header names, safe HTTP header values).
pub(crate) fn expand_and_validate_global_extra_headers(
    headers: &BTreeMap<String, String>,
    label: &str,
) -> Result<BTreeMap<String, String>> {
    let mut expanded = BTreeMap::new();
    for (k, v) in headers {
        if is_forbidden_global_extra_header(k) {
            return Err(ProviderError::new(
                ProviderErrorKind::Config,
                format!(
                    "{label} header error: global extra_headers cannot set reserved transport or auth header `{k}`"
                ),
            ));
        }
        let val = expand_env_vars(v)?;
        crate::adapters::validate_custom_header(k, &val).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("{label} header error: {}", e.message),
            )
        })?;
        expanded.insert(k.to_ascii_lowercase(), val);
    }
    Ok(expanded)
}

/// Merge header layers in ascending precedence: global extra headers < provider headers < model own headers.
/// Never allows auth/reserved headers from `global` to leak into `model.headers` or overwrite provider auth.
pub(crate) fn merge_header_layers(
    global: &BTreeMap<String, String>,
    provider: Option<&BTreeMap<String, String>>,
    own: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut merged: BTreeMap<String, String> = global
        .iter()
        .filter(|(k, _)| !is_forbidden_global_extra_header(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(p) = provider {
        merged.extend(p.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    if let Some(o) = own {
        merged.extend(o.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    merged
}

/// Cohesive per-provider registry entry (replacing parallel provider-indexed `BTreeMap`s).
#[derive(Clone, Default)]
pub(crate) struct RegisteredProvider {
    pub(crate) api: Option<Api>,
    pub(crate) base_url: Option<String>,
    pub(crate) compat: Option<OpenAiCompat>,
    /// Lowercased, env-expanded headers configured on this provider.
    pub(crate) headers: BTreeMap<String, String>,
    /// Canonical endpoint (`scheme://host:port/path`) for `base_url`.
    pub(crate) endpoint: Option<String>,
    /// Resolved secret API key (from expanded `api_key` or programmatic `register_api_key`).
    pub(crate) api_key: Option<SecretString>,
    /// Lazy env-var name configured via `api_key_env`.
    pub(crate) api_key_env: Option<String>,
    /// Canonical endpoint bound to `api_key` / `api_key_env` (`None` only for explicit
    /// programmatic `register_api_key` with no endpoint binding).
    pub(crate) bound_endpoint: Option<String>,
}

impl RegisteredProvider {
    pub(crate) fn effective_key_endpoint(&self) -> Option<&str> {
        if self.api_key.is_some() || self.api_key_env.is_some() {
            self.bound_endpoint.as_deref()
        } else {
            None
        }
    }

    pub(crate) fn effective_headers_endpoint(&self) -> Option<&str> {
        if !self.headers.is_empty() {
            self.endpoint.as_deref()
        } else {
            None
        }
    }

    pub(crate) fn effective_credential_or_header_endpoint(&self) -> Option<&str> {
        self.effective_key_endpoint()
            .or_else(|| self.effective_headers_endpoint())
    }
}

/// Cohesive per-model registry entry (replacing parallel model-indexed `BTreeMap`s).
#[derive(Clone)]
pub(crate) struct RegisteredModel {
    pub(crate) model: Model,
    /// Model-specific headers declared directly on this alias (excluding global/provider layers).
    pub(crate) own_headers: BTreeMap<String, String>,
    /// Model-specific `compat` override (`None` = inherit provider).
    pub(crate) own_compat: Option<OpenAiCompatOverride>,
    /// Model-specific `api` override (`None` = inherit provider).
    pub(crate) own_api: Option<Api>,
    /// Model-specific `base_url` override (`None` = inherit provider).
    pub(crate) own_base_url: Option<String>,
}

pub(crate) struct StagedConfig {
    pub(crate) global_headers: BTreeMap<String, String>,
    pub(crate) providers: BTreeMap<String, RegisteredProvider>,
    pub(crate) models: BTreeMap<String, RegisteredModel>,
}

/// Validate and stage a `ProviderPluginConfig` (expanding `${ENV_VAR}` placeholders) into pure
/// registry entries without mutating any live service state.
pub(crate) fn stage_config(cfg: &ProviderPluginConfig) -> Result<StagedConfig> {
    if let Err(issues) = validate_config_static(cfg) {
        return Err(ProviderError::new(
            ProviderErrorKind::Config,
            format!("invalid provider config: {}", issues.join("; ")),
        ));
    }
    let global_headers =
        expand_and_validate_global_extra_headers(&cfg.extra_headers, "extra_headers")?;
    let mut providers = BTreeMap::new();

    for (prov_name, prov) in &cfg.providers {
        let endpoint = canonical_endpoint(&prov.base_url).ok_or_else(|| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("provider `{prov_name}` has invalid base_url"),
            )
        })?;
        let expanded_headers =
            expand_and_validate_headers(&prov.headers, &format!("provider `{prov_name}`"))?;
        let api_key = if let Some(raw_key) = &prov.api_key {
            let expanded = expand_env_vars(raw_key)?;
            if reqwest::header::HeaderValue::from_str(&expanded).is_err() {
                return Err(ProviderError::new(
                    ProviderErrorKind::Config,
                    format!(
                        "provider `{prov_name}` api_key contains invalid HTTP header characters"
                    ),
                ));
            }
            Some(SecretString::new(expanded))
        } else {
            None
        };
        let api_key_env = prov
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        let bound_endpoint = (api_key.is_some() || api_key_env.is_some()).then(|| endpoint.clone());
        providers.insert(
            prov_name.clone(),
            RegisteredProvider {
                api: Some(prov.api.clone()),
                base_url: Some(prov.base_url.clone()),
                compat: prov.compat.clone(),
                headers: expanded_headers,
                endpoint: Some(endpoint),
                api_key,
                api_key_env,
                bound_endpoint,
            },
        );
    }

    let mut models = BTreeMap::new();

    for (alias, m) in &cfg.models {
        let prov = providers.get(&m.provider);
        let api = m
            .api
            .clone()
            .or_else(|| prov.and_then(|p| p.api.clone()))
            .ok_or_else(|| {
                ProviderError::new(
                    ProviderErrorKind::Config,
                    format!(
                        "model `{alias}` references unknown provider `{}` without specifying `api`",
                        m.provider
                    ),
                )
            })?;
        let base_url = m
            .base_url
            .clone()
            .or_else(|| prov.and_then(|p| p.base_url.clone()))
            .ok_or_else(|| {
                ProviderError::new(
                    ProviderErrorKind::Config,
                    format!(
                        "model `{alias}` references unknown provider `{}` without specifying `base_url`",
                        m.provider
                    ),
                )
            })?;

        let own_headers = expand_and_validate_headers(&m.headers, &format!("model `{alias}`"))?;
        let headers = merge_header_layers(
            &global_headers,
            prov.map(|p| &p.headers),
            Some(&own_headers),
        );

        let compat =
            OpenAiCompatOverride::resolve(m.compat.as_ref(), prov.and_then(|p| p.compat.as_ref()));
        let wire_id = m.id.clone().unwrap_or_else(|| alias.clone());
        let name = m.name.clone().unwrap_or_else(|| wire_id.clone());

        let known = elfin_ir::catalog::lookup_known_model(&wire_id)
            .or_else(|| elfin_ir::catalog::lookup_known_model(alias));
        let default_reasoning = known
            .map(|spec| spec.reasoning)
            .unwrap_or_else(|| matches!(api, Api::AnthropicMessages));
        let default_ctx_window = known.map(|spec| spec.context_window).unwrap_or(match api {
            Api::AnthropicMessages => 200_000,
            _ => 128_000,
        });
        let default_max_tokens = known.map(|spec| spec.max_tokens).unwrap_or(8_192);

        let model = Model {
            id: wire_id,
            name,
            api,
            provider: m.provider.clone(),
            base_url,
            reasoning: m.reasoning.unwrap_or(default_reasoning),
            context_window: m.context_window.unwrap_or(default_ctx_window),
            max_tokens: m.max_tokens.unwrap_or(default_max_tokens),
            cost: m.cost,
            headers,
            compat,
        };
        models.insert(
            alias.clone(),
            RegisteredModel {
                model,
                own_headers,
                own_compat: m.compat.clone(),
                own_api: m.api.clone(),
                own_base_url: m.base_url.clone(),
            },
        );
    }

    Ok(StagedConfig {
        global_headers,
        providers,
        models,
    })
}

/// Expand `${VAR}` references using `std::env::var`.
/// Returns an error if a referenced variable is unset or empty.
pub fn expand_env_vars(input: &str) -> Result<String> {
    expand_env_vars_with(input, |name| std::env::var(name).ok())
}

pub fn expand_env_vars_with<F>(input: &str, mut lookup: F) -> Result<String>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return Err(ProviderError::new(
                ProviderErrorKind::Config,
                "unclosed env placeholder `${` in config value",
            ));
        };
        let var_name = &after[..end];
        if var_name.is_empty() {
            return Err(ProviderError::new(
                ProviderErrorKind::Config,
                "empty env placeholder `${}` in config",
            ));
        }
        let val = lookup(var_name).filter(|v| !v.is_empty()).ok_or_else(|| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!(
                    "environment variable `{var_name}` referenced in config is not set or empty"
                ),
            )
        })?;
        out.push_str(&val);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Resolve the API key with precedence:
/// 1. Request-level `StreamOptions::api_key`
/// 2. Configured provider `api_key` (with `${ENV_VAR}` expansion, endpoint-bound)
/// 3. Configured provider `api_key_env` (resolved lazily from environment only when `model.base_url`
///    satisfies [`is_safe_https_default_origin`] and matches the provider's bound endpoint).
///
/// Tier-1 `elfin-provider` never hardcodes vendor domains or vendor env-var tables; application
/// hosts declare `api_key_env` from their own config/catalog.
pub fn resolve_api_key(
    request_key: Option<&SecretString>,
    configured_key: Option<&SecretString>,
    configured_env_var: Option<&str>,
    model: &Model,
) -> Option<SecretString> {
    if let Some(k) = request_key.filter(|k| !k.is_empty()) {
        return Some(k.clone());
    }
    if let Some(k) = configured_key.filter(|k| !k.is_empty()) {
        return Some(k.clone());
    }
    let env_name = configured_env_var
        .map(str::trim)
        .filter(|v| !v.is_empty())?;
    if !is_safe_https_default_origin(&model.base_url) {
        return None;
    }
    std::env::var(env_name)
        .ok()
        .filter(|v| !v.is_empty())
        .map(SecretString::new)
}

/// Single source of truth for safe default-origin HTTPS validation (re-exported from `elfin-ir`).
pub use elfin_ir::catalog::is_safe_https_default_origin;
