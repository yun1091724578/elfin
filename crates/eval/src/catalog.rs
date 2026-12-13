//! Declarative provider-preset and model catalog loaded from `catalog/models.json` for `elfin-eval`.

use elfin_ir::ModelCost;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const EMBEDDED_CATALOG_JSON: &str = include_str!("../../../catalog/models.json");

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ProviderPresetSpec {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) display_name: String,
    #[serde(default)]
    pub(crate) official_hosts: Vec<String>,
    #[serde(default)]
    pub(crate) model_prefixes: Vec<String>,
    pub(crate) default_api: String,
    pub(crate) default_api_key_env: String,
    #[serde(default = "default_context_window")]
    pub(crate) default_context_window: u32,
    #[serde(default)]
    pub(crate) compat_by_api: BTreeMap<String, Value>,
    #[serde(default)]
    pub(crate) per_model_image_input_compat_apis: Vec<String>,
    #[serde(default = "default_true")]
    pub(crate) unknown_model_image_input: bool,
    #[serde(skip)]
    pub(crate) api_key_placeholder: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct KnownModelSpec {
    pub(crate) id: String,
    pub(crate) reasoning: bool,
    pub(crate) context_window: u32,
    pub(crate) max_tokens: u32,
    pub(crate) cost: ModelCost,
    #[serde(default = "default_true")]
    pub(crate) supports_image_input: bool,
}

fn default_true() -> bool {
    true
}

fn default_context_window() -> u32 {
    128_000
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
    CACHE.get_or_init(|| {
        let mut parsed: RawCatalog =
            serde_json::from_str(EMBEDDED_CATALOG_JSON).unwrap_or_default();
        for p in &mut parsed.providers {
            p.api_key_placeholder = format!("${{{}}}", p.default_api_key_env);
        }
        parsed
    })
}

fn host_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

pub(crate) fn lookup_provider_by_host(host: &str) -> Option<&'static ProviderPresetSpec> {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    catalog().providers.iter().find(|p| {
        p.official_hosts
            .iter()
            .any(|domain| host_matches(&lower, &domain.to_ascii_lowercase()))
    })
}

pub(crate) fn lookup_provider_by_model(model: &str) -> Option<&'static ProviderPresetSpec> {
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

pub(crate) fn lookup_known_model(model_id: &str) -> Option<&'static KnownModelSpec> {
    let trimmed = model_id.trim();
    catalog()
        .models
        .iter()
        .find(|spec| spec.id.eq_ignore_ascii_case(trimmed))
}

pub(crate) fn default_max_tokens_for_model(model_id: &str, reasoning: bool) -> u32 {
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
    fn embedded_catalog_parses_cleanly() {
        let parsed: RawCatalog =
            serde_json::from_str(EMBEDDED_CATALOG_JSON).expect("catalog/models.json must parse");
        assert!(parsed.providers.len() >= 5);
        assert!(parsed.models.len() >= 13);
        assert!(lookup_known_model("deepseek-v4.1-flash").is_some());
        assert_eq!(
            lookup_provider_by_host("api.deepseek.com").map(|p| p.name.as_str()),
            Some("deepseek")
        );
        assert_eq!(
            lookup_provider_by_host("openrouter.ai").map(|p| p.name.as_str()),
            Some("openrouter")
        );
    }
}
