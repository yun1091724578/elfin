//! Declarative model and provider-preset catalog re-exported from Tier-0 SSOT (`elfin_ir::catalog`).

pub use elfin_ir::catalog::{
    all_known_models, all_provider_presets, catalog, default_max_tokens_for_model, host_matches,
    is_safe_https_default_origin, lookup_known_model, lookup_provider_by_host,
    lookup_provider_by_model, lookup_provider_preset, matches_official_host, parse_catalog_json,
    resolve_api_compat, KnownModelSpec, ModelCatalog, ProviderPresetSpec,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn unified_catalog_exposes_presets_moonshot_kimi_and_claude4_max_tokens() {
        let cat = catalog();
        assert!(cat.providers.len() >= 5);
        assert!(cat.models.len() >= 18);

        for name in ["deepseek", "openai", "anthropic", "openrouter", "moonshot"] {
            assert!(
                lookup_provider_preset(name).is_some(),
                "missing preset {name}"
            );
        }
        assert!(
            lookup_known_model("deepseek-v4.1-flash")
                .expect("deepseek-v4.1-flash")
                .supports_image_input
        );

        let moonshot = lookup_provider_preset("moonshot").expect("moonshot preset");
        let compat = moonshot
            .compat_by_api
            .get("openai-completions")
            .expect("moonshot openai-completions compat");
        assert_eq!(
            compat.get("thinking_format").and_then(Value::as_str),
            Some("reasoning_content")
        );
        let kimi = lookup_known_model("kimi-k2.5").expect("kimi-k2.5");
        assert!(kimi.reasoning);
        assert_eq!(kimi.context_window, 262_144);
        assert_eq!(kimi.max_tokens, 32_768);
        assert!(!kimi.supports_temperature);

        for claude_id in [
            "claude-sonnet-4-20250514",
            "claude-3-7-sonnet-20250219",
            "claude-sonnet-4-5",
            "claude-opus-4-5",
        ] {
            assert_eq!(
                lookup_known_model(claude_id).expect(claude_id).max_tokens,
                64_000,
                "{claude_id} max_tokens"
            );
            assert_eq!(default_max_tokens_for_model(claude_id, true), 64_000);
        }
    }
}
