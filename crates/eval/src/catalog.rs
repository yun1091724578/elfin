//! Declarative model catalog loaded from `catalog/models.json` for `elfin-eval`.

use elfin_ir::ModelCost;
use serde::Deserialize;
use std::sync::OnceLock;

const EMBEDDED_CATALOG_JSON: &str = include_str!("../../../catalog/models.json");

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

#[derive(Debug, Default, Deserialize)]
struct RawCatalog {
    #[serde(default)]
    models: Vec<KnownModelSpec>,
}

fn catalog() -> &'static RawCatalog {
    static CACHE: OnceLock<RawCatalog> = OnceLock::new();
    CACHE.get_or_init(|| serde_json::from_str(EMBEDDED_CATALOG_JSON).unwrap_or_default())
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
        assert!(parsed.models.len() >= 13);
        assert!(lookup_known_model("deepseek-v4.1-flash").is_some());
    }
}
