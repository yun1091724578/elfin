//! Tier-0 declarative model and provider-preset catalog loaded from `catalog/models.json`.
//!
//! Single source of truth shared across `elfin-cli`, `elfin-eval`, and any downstream consumer so
//! vendor presets, pricing, context windows, and compatibility profiles never drift across crates.
//! Pure value/lookup module: zero I/O, zero async, zero HTTP/reqwest, zero Corin dependencies.

use crate::types::ModelCost;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const EMBEDDED_CATALOG_JSON: &str = include_str!("../../../catalog/models.json");

fn default_true() -> bool {
    true
}

fn default_context_window() -> u32 {
    128_000
}

/// Declarative provider preset entry from `catalog/models.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderPresetSpec {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub official_hosts: Vec<String>,
    #[serde(default)]
    pub model_prefixes: Vec<String>,
    pub default_api: String,
    #[serde(default)]
    pub default_base_url: String,
    #[serde(default)]
    pub default_model: String,
    pub default_api_key_env: String,
    #[serde(default = "default_context_window")]
    pub default_context_window: u32,
    #[serde(default)]
    pub preload_models: Vec<String>,
    #[serde(default)]
    pub picker_models: Vec<String>,
    #[serde(default)]
    pub compat_by_api: BTreeMap<String, Value>,
    #[serde(default)]
    pub per_model_image_input_compat_apis: Vec<String>,
    #[serde(default = "default_true")]
    pub unknown_model_image_input: bool,
    /// Precomputed `${DEFAULT_API_KEY_ENV}` placeholder string for config templates.
    #[serde(skip)]
    pub api_key_placeholder: String,
}

/// Declarative well-known model specification from `catalog/models.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownModelSpec {
    pub id: String,
    pub reasoning: bool,
    pub context_window: u32,
    pub max_tokens: u32,
    pub cost: ModelCost,
    #[serde(default = "default_true")]
    pub supports_image_input: bool,
    #[serde(default = "default_true")]
    pub supports_temperature: bool,
}

/// Parsed declarative catalog containing all provider presets and known model specifications.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelCatalog {
    #[serde(default)]
    pub providers: Vec<ProviderPresetSpec>,
    #[serde(default)]
    pub models: Vec<KnownModelSpec>,
}

/// Parse and validate a declarative catalog JSON document, populating derived fields such as
/// [`ProviderPresetSpec::api_key_placeholder`].
pub fn parse_catalog_json(raw: &str) -> std::result::Result<ModelCatalog, String> {
    let mut parsed: ModelCatalog =
        serde_json::from_str(raw).map_err(|err| format!("failed to parse catalog JSON: {err}"))?;
    if parsed.providers.is_empty() {
        return Err("catalog JSON contains zero provider presets".to_string());
    }
    if parsed.models.is_empty() {
        return Err("catalog JSON contains zero known models".to_string());
    }
    let mut seen_providers = BTreeSet::new();
    for p in &mut parsed.providers {
        let key = p.name.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err("catalog JSON contains provider preset with empty name".to_string());
        }
        if !seen_providers.insert(key.clone()) {
            return Err(format!(
                "catalog JSON contains duplicate provider preset `{key}`"
            ));
        }
        if !p.default_api_key_env.trim().is_empty() {
            p.api_key_placeholder = format!("${{{}}}", p.default_api_key_env.trim());
        }
    }
    let mut seen_models = BTreeSet::new();
    for m in &parsed.models {
        let key = m.id.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err("catalog JSON contains model spec with empty id".to_string());
        }
        if !seen_models.insert(key.clone()) {
            return Err(format!("catalog JSON contains duplicate model id `{key}`"));
        }
        if m.context_window == 0 || m.max_tokens == 0 {
            return Err(format!(
                "catalog JSON model `{}` must have non-zero context_window and max_tokens",
                m.id
            ));
        }
    }
    Ok(parsed)
}

/// Return the embedded SSOT catalog parsed from `catalog/models.json`.
///
/// Fails loudly if the compile-time embedded `catalog/models.json` is corrupt rather than
/// silently returning an empty catalog.
pub fn catalog() -> &'static ModelCatalog {
    static CACHE: OnceLock<ModelCatalog> = OnceLock::new();
    CACHE.get_or_init(|| match parse_catalog_json(EMBEDDED_CATALOG_JSON) {
        Ok(parsed) => parsed,
        Err(err) => panic!("embedded catalog/models.json is invalid: {err}"),
    })
}

/// Return all declarative provider presets in catalog order.
pub fn all_provider_presets() -> &'static [ProviderPresetSpec] {
    &catalog().providers
}

/// Return all known model specifications in catalog order.
pub fn all_known_models() -> &'static [KnownModelSpec] {
    &catalog().models
}

/// Look up a declarative provider preset by case-insensitive name (e.g. `deepseek`, `openai`,
/// `anthropic`, `openrouter`, `moonshot`).
pub fn lookup_provider_preset(name: &str) -> Option<&'static ProviderPresetSpec> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    catalog()
        .providers
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(trimmed))
}

/// Returns `true` when `host` equals `domain` or is a strict subdomain (`*.domain`),
/// comparing case-insensitively.
pub fn host_matches(host: &str, domain: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let d = domain.trim().to_ascii_lowercase();
    if h.is_empty() || d.is_empty() {
        return false;
    }
    h == d || (h.len() > d.len() && h.ends_with(&d) && h.as_bytes()[h.len() - d.len() - 1] == b'.')
}

/// Look up a declarative provider preset whose `official_hosts` matches `host`
/// (exact host or subdomain match).
pub fn lookup_provider_by_host(host: &str) -> Option<&'static ProviderPresetSpec> {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    catalog().providers.iter().find(|p| {
        p.official_hosts
            .iter()
            .any(|domain| host_matches(&lower, domain))
    })
}

/// Look up a declarative provider preset whose `model_prefixes` matches `model`
/// (case-insensitive prefix match).
pub fn lookup_provider_by_model(model: &str) -> Option<&'static ProviderPresetSpec> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    catalog().providers.iter().find(|p| {
        p.model_prefixes
            .iter()
            .any(|prefix| lower.starts_with(&prefix.to_ascii_lowercase()))
    })
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Extract the lowercase host from `base_url` only when it is a canonical HTTPS URL on the
/// default port (implicit or `:443`) with no whitespace, control characters, backslashes, or
/// embedded URL userinfo (`user:pass@`).
fn extract_safe_https_host(base_url: &str) -> Option<String> {
    if base_url.is_empty()
        || base_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\u{FEFF}')
    {
        return None;
    }
    let prefix = base_url.get(..8)?;
    if !prefix.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = &base_url[8..];
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('\\') || authority.contains('@') {
        return None;
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let ipv6 = &after_open[..close];
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let trailing = &after_open[close + 1..];
        let port = if trailing.is_empty() {
            None
        } else {
            Some(trailing.strip_prefix(':')?)
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.contains(':') {
            return None;
        }
        if !is_valid_hostname(h) {
            return None;
        }
        (h.to_ascii_lowercase(), Some(p))
    } else {
        if !is_valid_hostname(authority) {
            return None;
        }
        (authority.to_ascii_lowercase(), None)
    };
    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().ok() != Some(443)
        {
            return None;
        }
    }
    Some(host)
}

/// Returns `true` only when `base_url` uses canonical HTTPS on the standard port (443 or implicit)
/// without embedded URL credentials (`user:pass@`), making it safe for ambient env-var key lookup.
pub fn is_safe_https_default_origin(base_url: &str) -> bool {
    extract_safe_https_host(base_url).is_some()
}

/// Returns `true` when `base_url` uses a safe default HTTPS origin whose host matches one of
/// `spec.official_hosts` (exact host or subdomain match).
pub fn matches_official_host(spec: &ProviderPresetSpec, base_url: &str) -> bool {
    let Some(host) = extract_safe_https_host(base_url) else {
        return false;
    };
    spec.official_hosts
        .iter()
        .any(|allowed| host_matches(&host, allowed))
}

/// Look up catalog metadata for a known model ID (case-insensitive).
pub fn lookup_known_model(model_id: &str) -> Option<&'static KnownModelSpec> {
    let trimmed = model_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    catalog()
        .models
        .iter()
        .find(|spec| spec.id.eq_ignore_ascii_case(trimmed))
}

/// Resolve default `max_tokens` for a model ID using the catalog, falling back to `16_384`
/// for reasoning models and `8_192` otherwise.
pub fn default_max_tokens_for_model(model_id: &str, reasoning: bool) -> u32 {
    if let Some(spec) = lookup_known_model(model_id) {
        return spec.max_tokens;
    }
    if reasoning {
        16_384
    } else {
        8_192
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_parses_all_presets_and_frontier_models() {
        let cat = catalog();
        assert!(cat.providers.len() >= 5);
        assert!(cat.models.len() >= 18);

        for name in ["deepseek", "openai", "anthropic", "openrouter", "moonshot"] {
            let preset = lookup_provider_preset(name).expect("preset must exist");
            assert!(
                !preset.default_base_url.is_empty(),
                "{name} must declare default_base_url"
            );
            assert!(
                !preset.default_model.is_empty(),
                "{name} must declare default_model"
            );
            assert_eq!(
                preset.api_key_placeholder,
                format!("${{{}}}", preset.default_api_key_env)
            );
        }

        // TOP-14: Moonshot kimi-k2.5 thinking_format + explicit model spec.
        let moonshot = lookup_provider_preset("moonshot").expect("moonshot");
        let moonshot_compat = moonshot
            .compat_by_api
            .get("openai-completions")
            .expect("moonshot openai-completions compat");
        assert_eq!(
            moonshot_compat
                .get("thinking_format")
                .and_then(Value::as_str),
            Some("reasoning_content")
        );
        assert_eq!(
            moonshot_compat
                .get("supports_temperature")
                .and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            moonshot_compat
                .get("thinking_enable_param")
                .and_then(Value::as_str),
            Some("thinking")
        );
        let kimi = lookup_known_model("kimi-k2.5").expect("kimi-k2.5");
        assert!(kimi.reasoning);
        assert_eq!(kimi.context_window, 262_144);
        assert_eq!(kimi.max_tokens, 32_768);
        assert!(!kimi.supports_temperature);

        // TOP-14: Anthropic Sonnet 4 / 3.7 max_tokens fixed to 64000.
        for id in [
            "claude-sonnet-4-20250514",
            "claude-3-7-sonnet-20250219",
            "claude-sonnet-4-5",
            "claude-opus-4-5",
        ] {
            let spec = lookup_known_model(id).expect(id);
            assert_eq!(spec.max_tokens, 64_000, "{id} max_tokens");
            assert!(spec.reasoning, "{id} reasoning");
        }

        // OpenAI preset wires per-model supports_image_input so o3-mini's false is honored.
        let openai = lookup_provider_preset("openai").expect("openai");
        assert!(openai
            .per_model_image_input_compat_apis
            .iter()
            .any(|a| a == "openai-responses"));
        assert!(openai
            .per_model_image_input_compat_apis
            .iter()
            .any(|a| a == "openai-completions"));
        assert!(openai.unknown_model_image_input);
        let o3_mini = lookup_known_model("o3-mini").expect("o3-mini");
        assert!(!o3_mini.supports_image_input);
        assert!(!o3_mini.supports_temperature);

        // Frontier OpenAI models.
        let gpt5 = lookup_known_model("gpt-5").expect("gpt-5");
        assert!(gpt5.reasoning);
        assert!(!gpt5.supports_temperature);
        assert_eq!(gpt5.context_window, 400_000);
        let o3 = lookup_known_model("o3").expect("o3");
        assert!(o3.reasoning);
        assert!(!o3.supports_temperature);
        assert_eq!(
            lookup_provider_by_model("o3").map(|p| p.name.as_str()),
            Some("openai")
        );
        assert_eq!(
            lookup_provider_by_model("kimi-k2.5").map(|p| p.name.as_str()),
            Some("moonshot")
        );
    }

    #[test]
    fn host_and_safe_origin_matching_rejects_unsafe_urls() {
        let openai = lookup_provider_preset("openai").expect("openai");
        assert!(is_safe_https_default_origin("https://api.openai.com/v1"));
        assert!(is_safe_https_default_origin(
            "https://api.openai.com:443/v1"
        ));
        assert!(matches_official_host(openai, "https://api.openai.com/v1"));
        assert!(matches_official_host(
            openai,
            "https://sub.api.openai.com:443/v1"
        ));
        assert!(!matches_official_host(openai, "http://api.openai.com/v1"));
        assert!(!matches_official_host(
            openai,
            "https://api.openai.com:8443/v1"
        ));
        assert!(!matches_official_host(
            openai,
            "https://user:pass@api.openai.com/v1"
        ));
        assert!(!matches_official_host(openai, "https://evil-openai.com/v1"));
        assert!(!is_safe_https_default_origin("https:///api.openai.com/v1"));
        assert!(!is_safe_https_default_origin("https://api.openai.com\\v1"));
        assert_eq!(
            lookup_provider_by_host("api.deepseek.com").map(|p| p.name.as_str()),
            Some("deepseek")
        );
        assert_eq!(
            lookup_provider_by_host("openrouter.ai").map(|p| p.name.as_str()),
            Some("openrouter")
        );
        assert_eq!(
            lookup_provider_by_host("api.moonshot.ai").map(|p| p.name.as_str()),
            Some("moonshot")
        );
    }

    #[test]
    fn parse_catalog_json_fails_loudly_on_corrupt_or_duplicate_input() {
        assert!(parse_catalog_json("not valid json").is_err());
        assert!(parse_catalog_json(r#"{"providers":[],"models":[]}"#).is_err());
        let dup = r#"{
            "providers": [
                {"name":"p","default_api":"openai-completions","default_api_key_env":"K"},
                {"name":"P","default_api":"openai-completions","default_api_key_env":"K"}
            ],
            "models": [
                {"id":"m","reasoning":false,"context_window":1000,"max_tokens":100,"cost":{}}
            ]
        }"#;
        assert!(parse_catalog_json(dup).is_err());
    }
}
