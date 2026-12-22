//! Corin Tier-1 [`ContextPlugin`] mounting [`ContextService`] on `"context@1"`.

use crate::config::{validate_config, ContextPluginConfig, MAX_OVERFLOW_RETRIES_HARD_CAP};
use crate::error::ContextError;
use crate::policy::{ContextPolicy, ContextSummarizer};
use crate::service::ContextService;
use corin::core::{BoxFuture, Config, Ctx, Plugin, ValidationError};
use elfin_contracts::ContextContractService;
use elfin_ir::{CONTEXT_SERVICE_KEY, PROVIDER_SERVICE_KEY, SESSION_SERVICE_KEY};
use std::sync::Arc;

/// Corin Tier-1 plugin mounting [`ContextService`] on `"context@1"`.
///
/// Declares `"provider@1"` in `optional_inject()` so `ProviderContextSummarizer` can delegate
/// compaction summary generation when `auto_summarize = true`, while still allowing standalone
/// deterministic pruning/compaction when no provider is mounted.
#[derive(Default)]
pub struct ContextPlugin {
    custom_policy: Option<Arc<dyn ContextPolicy>>,
    custom_summarizer: Option<Arc<dyn ContextSummarizer>>,
    mounted: corin::Mounted<ContextService>,
}

impl ContextPlugin {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_policy(mut self, policy: Arc<dyn ContextPolicy>) -> Self {
        self.custom_policy = Some(policy);
        self
    }

    pub fn with_summarizer(mut self, summarizer: Arc<dyn ContextSummarizer>) -> Self {
        self.custom_summarizer = Some(summarizer);
        self
    }

    /// Host-side control-plane handle to the currently mounted [`ContextService`].
    pub fn service(&self) -> Option<Arc<ContextService>> {
        self.mounted.current()
    }
}

const VOLATILE_PATHS: &[&str] = &[
    "auto_summarize",
    "folded_result_min_bytes",
    "hard_compact_tokens",
    "keep_recent_messages",
    "keep_recent_tool_results",
    "max_overflow_retries",
    "max_summary_tokens",
    "preserve_active_skills",
    "soft_prune_tokens",
    "summary_model_alias",
    "summary_prompt",
];

impl Plugin for ContextPlugin {
    fn name(&self) -> &str {
        "elfin-context"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn optional_inject(&self) -> Vec<String> {
        vec![
            PROVIDER_SERVICE_KEY.to_string(),
            SESSION_SERVICE_KEY.to_string(),
        ]
    }

    fn provision(&self) -> Vec<String> {
        vec![CONTEXT_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "ContextPluginConfig",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "soft_prune_tokens": { "type": "integer", "minimum": 1 },
                    "hard_compact_tokens": { "type": "integer", "minimum": 1 },
                    "keep_recent_tool_results": { "type": "integer", "minimum": 0 },
                    "keep_recent_messages": { "type": "integer", "minimum": 0 },
                    "folded_result_min_bytes": { "type": "integer", "minimum": 1 },
                    "max_overflow_retries": { "type": "integer", "minimum": 0, "maximum": MAX_OVERFLOW_RETRIES_HARD_CAP },
                    "auto_summarize": { "type": "boolean" },
                    "summary_model_alias": { "type": ["string", "null"], "minLength": 1 },
                    "max_summary_tokens": { "type": ["integer", "null"], "minimum": 1 },
                    "summary_prompt": { "type": ["string", "null"], "minLength": 1 },
                    "preserve_active_skills": { "type": "boolean" }
                }
            })
            .to_string(),
        )
    }

    fn volatile_paths(&self) -> Vec<String> {
        VOLATILE_PATHS
            .iter()
            .map(|path| (*path).to_owned())
            .collect()
    }

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self.service().ok_or_else(|| -> corin::core::Error {
            "elfin-context plugin is not mounted".into()
        })?;
        svc.update_config(|cfg| {
            elfin_contracts::config::apply_volatile(cfg, values, VOLATILE_PATHS)
                .map_err(ContextError::config)
        })
        .map_err(|e| -> corin::core::Error { Box::new(e) })
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        if raw.is_null() {
            return elfin_contracts::config::resolved(&ContextPluginConfig::default());
        }
        let parsed: ContextPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        elfin_contracts::config::resolved(&parsed)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let custom_policy = self.custom_policy.clone();
        let custom_summarizer = self.custom_summarizer.clone();
        let mounted = self.mounted.clone();
        Box::pin(async move {
            let parsed: ContextPluginConfig = if config.is_null() {
                ContextPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-context config: {e}").into()
                })?
            };
            if let Err(issues) = validate_config(&parsed) {
                return Err(format!("invalid elfin-context config: {}", issues.join("; ")).into());
            }
            let service = Arc::new(ContextService::new(
                parsed,
                custom_policy,
                custom_summarizer,
                ctx.clone(),
            ));
            ContextContractService::provide(&ctx, Arc::clone(&service))?;
            mounted.publish(&ctx, service)?;
            Ok(())
        })
    }
}
