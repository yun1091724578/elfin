use crate::config::{
    apply_volatile_tools_config, tools_config_schema_properties, validate_config,
    ToolsPluginConfig, TOOLS_VOLATILE_PATHS,
};
use crate::service::{ToolsService, TOOLS_SERVICE_KEY};
use cordis::core::{BoxFuture, Config, Ctx, Dyn, Plugin, ValidationError};
use std::sync::Arc;

/// Cordis Tier-1 plugin mounting [`ToolsService`] on service key `"tools@1"`.
pub struct ToolsPlugin;

impl Default for ToolsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolsPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Plugin for ToolsPlugin {
    fn name(&self) -> &str {
        "cordis-agent-tools"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![TOOLS_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "ToolsPluginConfig",
                "type": "object",
                "additionalProperties": false,
                "properties": tools_config_schema_properties()
            })
            .to_string(),
        )
    }

    fn volatile_paths(&self) -> Vec<String> {
        TOOLS_VOLATILE_PATHS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }

    fn apply_volatile(&self, ctx: &Ctx, values: &[(String, Config)]) -> cordis::core::Result<()> {
        let svc =
            ToolsService::of(ctx).map_err(|e| -> cordis::core::Error { e.to_string().into() })?;
        let mut cfg = svc.config();
        apply_volatile_tools_config(&mut cfg, values)?;
        svc.apply_config(cfg)
            .map_err(|e| -> cordis::core::Error { Box::new(e) })
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        if raw.is_null() {
            return Ok(raw);
        }
        let parsed: ToolsPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<cordis::core::Result<()>> {
        Box::pin(async move {
            let parsed: ToolsPluginConfig = if config.is_null() {
                ToolsPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                    format!("invalid cordis-agent-tools config: {e}").into()
                })?
            };
            let service = Arc::new(
                ToolsService::new(parsed).map_err(|e| -> cordis::core::Error { Box::new(e) })?,
            );
            let dyn_service = Dyn::shared(Arc::clone(&service)).with_adapter(service);
            ctx.provide(TOOLS_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}
