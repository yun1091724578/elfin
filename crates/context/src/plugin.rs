//! Corin Tier-1 [`ContextPlugin`] mounting [`ContextService`] on `"context@1"`.

use crate::config::{validate_config, ContextPluginConfig, MAX_OVERFLOW_RETRIES_HARD_CAP};
use crate::error::ContextError;
use crate::policy::{ContextPolicy, ContextSummarizer};
use crate::service::ContextService;
use corin::core::sync::RwLock;
use corin::core::{BoxFuture, Config, Ctx, Disposable, Plugin, ValidationError};
use elfin_contracts::ContextContractService;
use elfin_ir::{CONTEXT_SERVICE_KEY, SESSION_SERVICE_KEY};
use std::sync::Arc;

const PROVIDER_SERVICE_KEY: &str = "provider@1";

/// Corin Tier-1 plugin mounting [`ContextService`] on `"context@1"`.
///
/// Declares `"provider@1"` in `optional_inject()` so `ProviderContextSummarizer` can delegate
/// compaction summary generation when `auto_summarize = true`, while still allowing standalone
/// deterministic pruning/compaction when no provider is mounted.
#[derive(Default)]
pub struct ContextPlugin {
    custom_policy: Option<Arc<dyn ContextPolicy>>,
    custom_summarizer: Option<Arc<dyn ContextSummarizer>>,
    mounted: Arc<RwLock<Option<Arc<ContextService>>>>,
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
        self.mounted.read().clone()
    }
}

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
                    "summary_prompt": { "type": ["string", "null"], "minLength": 1 }
                }
            })
            .to_string(),
        )
    }

    fn volatile_paths(&self) -> Vec<String> {
        vec![
            "auto_summarize".to_string(),
            "folded_result_min_bytes".to_string(),
            "hard_compact_tokens".to_string(),
            "keep_recent_messages".to_string(),
            "keep_recent_tool_results".to_string(),
            "max_overflow_retries".to_string(),
            "max_summary_tokens".to_string(),
            "soft_prune_tokens".to_string(),
            "summary_model_alias".to_string(),
            "summary_prompt".to_string(),
        ]
    }

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self.service().ok_or_else(|| -> corin::core::Error {
            "elfin-context plugin is not mounted".into()
        })?;
        svc.update_config(|cfg| {
            for (path, val) in values {
                match path.as_str() {
                    "auto_summarize" => {
                        cfg.auto_summarize = serde_json::from_value(val.clone()).map_err(|e| {
                            ContextError::config(format!("invalid volatile auto_summarize: {e}"))
                        })?;
                    }
                    "folded_result_min_bytes" => {
                        cfg.folded_result_min_bytes =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                ContextError::config(format!(
                                    "invalid volatile folded_result_min_bytes: {e}"
                                ))
                            })?;
                    }
                    "hard_compact_tokens" => {
                        cfg.hard_compact_tokens =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                ContextError::config(format!(
                                    "invalid volatile hard_compact_tokens: {e}"
                                ))
                            })?;
                    }
                    "keep_recent_messages" => {
                        cfg.keep_recent_messages =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                ContextError::config(format!(
                                    "invalid volatile keep_recent_messages: {e}"
                                ))
                            })?;
                    }
                    "keep_recent_tool_results" => {
                        cfg.keep_recent_tool_results = serde_json::from_value(val.clone())
                            .map_err(|e| {
                                ContextError::config(format!(
                                    "invalid volatile keep_recent_tool_results: {e}"
                                ))
                            })?;
                    }
                    "max_overflow_retries" => {
                        cfg.max_overflow_retries =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                ContextError::config(format!(
                                    "invalid volatile max_overflow_retries: {e}"
                                ))
                            })?;
                    }
                    "max_summary_tokens" => {
                        cfg.max_summary_tokens =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                ContextError::config(format!(
                                    "invalid volatile max_summary_tokens: {e}"
                                ))
                            })?;
                    }
                    "soft_prune_tokens" => {
                        cfg.soft_prune_tokens =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                ContextError::config(format!(
                                    "invalid volatile soft_prune_tokens: {e}"
                                ))
                            })?;
                    }
                    "summary_model_alias" => {
                        cfg.summary_model_alias =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                ContextError::config(format!(
                                    "invalid volatile summary_model_alias: {e}"
                                ))
                            })?;
                    }
                    "summary_prompt" => {
                        cfg.summary_prompt = serde_json::from_value(val.clone()).map_err(|e| {
                            ContextError::config(format!("invalid volatile summary_prompt: {e}"))
                        })?;
                    }
                    other => {
                        return Err(ContextError::config(format!(
                            "unknown volatile config path `{other}`"
                        )));
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| -> corin::core::Error { e.to_string().into() })
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        if raw.is_null() {
            return Ok(raw);
        }
        let parsed: ContextPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let custom_policy = self.custom_policy.clone();
        let custom_summarizer = self.custom_summarizer.clone();
        let mounted = Arc::clone(&self.mounted);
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
            *mounted.write() = Some(Arc::clone(&service));
            let mounted_clear = Arc::clone(&mounted);
            ctx.effect(move |_| {
                Disposable::sync(move || {
                    let mut slot = mounted_clear.write();
                    if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &service)) {
                        *slot = None;
                    }
                })
            });
            Ok(())
        })
    }
}
