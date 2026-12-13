//! Declarative model and provider-preset catalog loaded from `catalog/models.json`.
//!
//! Concrete model IDs, pricing, context windows, and vendor presets live strictly at the
//! application layer (`elfin-cli` / `elfin-eval`) rather than Tier-0 `elfin-ir` or Tier-1
//! `elfin-provider`.

use elfin_ir::ModelCost;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const EMBEDDED_CATALOG_JSON: &str = include_str!("../../../catalog/models.json");

/// Declarative provider preset entry from `catalog/models.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ProviderPresetSpec {
    pub name: String,
    #[serde(default)]
    pub official_hosts: Vec<String>,
    pub default_api: String,
    pub default_base_url: String,
    pub default_model: String,
    pub default_api_key_env: String,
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
}

fn default_true() -> bool {
    true
}

/// Declarative well-known model specification from `catalog/models.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct KnownModelSpec {
    pub id: String,
    pub reasoning: bool,
    pub context_window: u32,
    pub max_tokens: u32,
    pub cost: ModelCost,
    #[serde(default = "default_true")]
    pub supports_image_input: bool,
}

#[derive(Debug, Default, Deserialize)]
struct RawCatalog {
    #[serde(default)]
    providers: Vec<ProviderPresetSpec>,
    #[serde(default)]
    models: Vec<KnownModelSpec>,
}

fn catalog() -> &'static RawCatalog {
    static CACHE: OnceLock<RawCatalog> = OnceLock::new();
    CACHE.get_or_init(|| serde_json::from_str(EMBEDDED_CATALOG_JSON).unwrap_or_default())
}

/// Look up a declarative provider preset by lowercase name (e.g. `deepseek`, `openai`, `anthropic`).
pub fn lookup_provider_preset(name: &str) -> Option<&'static ProviderPresetSpec> {
    let trimmed = name.trim();
    catalog()
        .providers
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(trimmed))
}

/// Returns `true` when `base_url` uses a safe default HTTPS origin whose host matches one of
/// `spec.official_hosts` (exact host or subdomain match).
pub fn matches_official_host(spec: &ProviderPresetSpec, base_url: &str) -> bool {
    if !elfin_provider::config::is_safe_https_default_origin(base_url) {
        return false;
    }
    let Some(host) = extract_https_host(base_url) else {
        return false;
    };
    spec.official_hosts.iter().any(|allowed| {
        let a = allowed.to_ascii_lowercase();
        host == a || host.ends_with(&format!(".{a}"))
    })
}

fn extract_https_host(url: &str) -> Option<String> {
    let rest = url.trim().strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next()?.trim().to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Look up catalog metadata for a known model ID (case-insensitive).
pub fn lookup_known_model(model_id: &str) -> Option<&'static KnownModelSpec> {
    let trimmed = model_id.trim();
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
    fn embedded_catalog_parses_all_presets_and_known_models() {
        let parsed: RawCatalog =
            serde_json::from_str(EMBEDDED_CATALOG_JSON).expect("catalog/models.json must parse");
        assert!(parsed.providers.len() >= 3);
        assert!(parsed.models.len() >= 13);
        assert!(lookup_provider_preset("deepseek").is_some());
        assert!(lookup_provider_preset("openai").is_some());
        assert!(lookup_provider_preset("anthropic").is_some());
        assert!(
            lookup_known_model("deepseek-v4.1-flash")
                .expect("deepseek-v4.1-flash")
                .supports_image_input
        );
    }
}
