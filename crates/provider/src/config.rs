use crate::error::{ProviderError, ProviderErrorKind, Result};
use crate::secret::SecretString;
use crate::transport::{redact_headers, redact_url};
use crate::types::{Api, Model, ModelCost, OpenAiCompat, RetryConfig, TimeoutConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Configuration schema accepted by `ProviderPlugin` via Cordis `Config`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEntryConfig {
    pub api: Api,
    pub base_url: String,
    /// Supports `${ENV_VAR}` interpolation.
    #[serde(default)]
    pub api_key: Option<String>,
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
            .field("headers", &redact_headers(&self.headers))
            .field("compat", &self.compat)
            .finish()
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
    pub compat: Option<OpenAiCompat>,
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
/// `ProviderService::apply_config`. Returns a list of human-readable issues with field paths.
pub fn validate_config_static(cfg: &ProviderPluginConfig) -> std::result::Result<(), Vec<String>> {
    let mut issues = Vec::new();

    if let Some(timeouts) = cfg.default_timeouts {
        if let Err(err) = crate::executor::validate_timeouts(timeouts) {
            issues.push(format!("default_timeouts: {}", err.message));
        }
    }

    if let Some(retry) = cfg.default_retry {
        let max_safe = std::time::Duration::from_secs(365 * 24 * 3600);
        if retry.initial_backoff > max_safe {
            issues.push(
                "default_retry.initial_backoff: exceeds maximum supported duration".to_string(),
            );
        }
        if retry.max_backoff > max_safe {
            issues
                .push("default_retry.max_backoff: exceeds maximum supported duration".to_string());
        }
        if retry.initial_backoff > retry.max_backoff {
            issues.push(
                "default_retry.initial_backoff: must be less than or equal to max_backoff"
                    .to_string(),
            );
        }
    }

    for (prov_name, prov) in &cfg.providers {
        if !is_valid_http_base_url(&prov.base_url) {
            issues.push(format!(
                "providers.{prov_name}.base_url: must be a non-empty http:// or https:// URL"
            ));
        }
    }

    for (alias, m) in &cfg.models {
        if let Some(url) = &m.base_url {
            if !is_valid_http_base_url(url) {
                issues.push(format!(
                    "models.{alias}.base_url: must be a non-empty http:// or https:// URL"
                ));
            }
        }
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

fn is_valid_http_base_url(url: &str) -> bool {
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
        let val = lookup(var_name).ok_or_else(|| {
            ProviderError::new(
                ProviderErrorKind::Config,
                format!("environment variable `{var_name}` referenced in config is not set"),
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
/// 2. Configured provider `api_key` (with `${ENV_VAR}` expansion)
/// 3. Official-host-only environment variable fallback (`api.openai.com` -> `OPENAI_API_KEY`,
///    `api.anthropic.com` -> `ANTHROPIC_API_KEY`, `api.deepseek.com` -> `DEEPSEEK_API_KEY`,
///    `openrouter.ai` -> `OPENROUTER_API_KEY`). Custom/third-party gateways never inherit
///    official host environment keys automatically.
pub fn resolve_api_key(
    request_key: Option<&SecretString>,
    configured_key: Option<&SecretString>,
    model: &Model,
) -> Option<SecretString> {
    if let Some(k) = request_key.filter(|k| !k.is_empty()) {
        return Some(k.clone());
    }
    if let Some(k) = configured_key.filter(|k| !k.is_empty()) {
        return Some(k.clone());
    }
    let env_name = official_env_var_for_base_url(&model.base_url)?;
    std::env::var(env_name)
        .ok()
        .filter(|v| !v.is_empty())
        .map(SecretString::new)
}

/// Only allow automatic host env-var key fallback when `base_url` targets a known official host.
pub fn official_env_var_for_base_url(base_url: &str) -> Option<&'static str> {
    let parsed = reqwest::Url::parse(base_url).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    match host.as_str() {
        "api.openai.com" => Some("OPENAI_API_KEY"),
        "api.anthropic.com" => Some("ANTHROPIC_API_KEY"),
        "api.deepseek.com" => Some("DEEPSEEK_API_KEY"),
        "openrouter.ai" | "api.openrouter.ai" => Some("OPENROUTER_API_KEY"),
        _ => None,
    }
}
