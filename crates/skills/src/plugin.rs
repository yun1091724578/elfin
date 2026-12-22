//! Corin Tier-1 [`SkillsPlugin`] mounting [`SkillsService`] on `"skills@1"`.
//!
//! Strictly follows Corin ADR 0013 / ADR 0015 / ADR 0016 & Theorem 63:
//! - Zero outbound dependencies (leaf service mounted before `tools@1` and `engine@1`);
//! - Fiber owns lifecycle (`apply` honors `ctx.generation_cancel_token()`, registers teardown via
//!   `ctx.try_effect` BEFORE `SkillsContractService::provide` for LIFO drain safety, and publishes
//!   live handles via `corin::Mounted<SkillsService>`);
//! - Live-read numeric budgets hot-update via `volatile_paths` / `apply_volatile` (pure in-memory);
//! - Directory, workspace, trust-store, `max_resources_listed`, or enablement changes trigger full
//!   `Fiber::update`.

use crate::config::{
    skills_config_schema, validate_config, SkillsPluginConfig, SKILLS_VOLATILE_PATHS,
};
use crate::error::SkillsError;
use crate::service::{SkillsService, SKILLS_SERVICE_KEY};
use corin::core::{BoxFuture, Config, Ctx, Disposable, Plugin, ValidationError};
use elfin_contracts::SkillsContractService;
use std::sync::Arc;

/// Corin Tier-1 plugin mounting [`SkillsService`] on `"skills@1"`.
pub struct SkillsPlugin {
    mounted: corin::Mounted<SkillsService>,
}

impl Default for SkillsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl SkillsPlugin {
    pub fn new() -> Self {
        Self {
            mounted: Default::default(),
        }
    }

    /// Host-side control-plane handle to the currently mounted [`SkillsService`].
    pub fn service(&self) -> Option<Arc<SkillsService>> {
        self.mounted.current()
    }
}

impl Plugin for SkillsPlugin {
    fn name(&self) -> &str {
        "elfin-skills"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![SKILLS_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(skills_config_schema())
    }

    fn volatile_paths(&self) -> Vec<String> {
        SKILLS_VOLATILE_PATHS
            .iter()
            .map(|p| (*p).to_string())
            .collect()
    }

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self
            .service()
            .ok_or_else(|| -> corin::core::Error { "elfin-skills plugin is not mounted".into() })?;
        svc.update_config(|cfg| {
            elfin_contracts::config::apply_volatile(cfg, values, SKILLS_VOLATILE_PATHS)
                .map_err(SkillsError::config)
        })
        .map_err(|e| -> corin::core::Error { Box::new(e) })
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        let parsed: SkillsPluginConfig = if raw.is_null() {
            SkillsPluginConfig::default()
        } else {
            serde_json::from_value(raw).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?
        };
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        elfin_contracts::config::resolved(&parsed)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let mounted = self.mounted.clone();
        Box::pin(async move {
            let parsed: SkillsPluginConfig = if config.is_null() {
                SkillsPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-skills config: {e}").into()
                })?
            };
            let service = Arc::new(
                SkillsService::build(parsed, ctx.generation_cancel_token())
                    .await
                    .map_err(|e| -> corin::core::Error { e })?,
            );
            // Register teardown effect BEFORE `provide` so LIFO disposal unregisters `"skills@1"`
            // from the Store first, drains in-flight calls, and only then wipes snapshots.
            let svc_for_dispose = Arc::clone(&service);
            ctx.try_effect(move |_| {
                Disposable::sync(move || {
                    svc_for_dispose.shutdown();
                })
            })?;
            SkillsContractService::provide(&ctx, Arc::clone(&service))?;
            mounted.publish(&ctx, service)?;
            Ok(())
        })
    }
}
