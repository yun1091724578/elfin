//! Declarative provider-preset and model catalog re-exported from Tier-0 SSOT (`elfin_ir::catalog`).

#[allow(unused_imports)]
pub(crate) use elfin_ir::catalog::{
    all_known_models, all_provider_presets, catalog, default_max_tokens_for_model, host_matches,
    is_safe_https_default_origin, lookup_known_model, lookup_provider_by_host,
    lookup_provider_by_model, lookup_provider_preset, matches_official_host, parse_catalog_json,
    resolve_api_compat, KnownModelSpec, ModelCatalog, ProviderPresetSpec,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_catalog_resolves_hosts_models_and_frontier_specs() {
        let cat = catalog();
        assert!(cat.providers.len() >= 5);
        assert!(cat.models.len() >= 18);
        assert!(lookup_known_model("deepseek-v4.1-flash").is_some());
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
        assert_eq!(
            lookup_provider_by_model("kimi-k2.5").map(|p| p.name.as_str()),
            Some("moonshot")
        );
        assert_eq!(
            lookup_known_model("claude-sonnet-4-20250514")
                .expect("claude-sonnet-4-20250514")
                .max_tokens,
            64_000
        );
    }
}
