use crate::config::{validate_config, ToolsPluginConfig};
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
                ToolsService::new(parsed).map_err(|e| -> cordis::core::Error { e.into() })?,
            );
            let dyn_service = Dyn::shared(Arc::clone(&service)).with_adapter(service);
            ctx.provide(TOOLS_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}
