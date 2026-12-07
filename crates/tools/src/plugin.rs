use crate::config::{
    apply_volatile_tools_config, tools_config_schema_properties, validate_config,
    ToolsPluginConfig, TOOLS_VOLATILE_PATHS,
};
use crate::service::{ToolsService, TOOLS_SERVICE_KEY};
use cordis::core::{BoxFuture, Config, Ctx, Disposable, Plugin, ValidationError};
use elfin_contracts::ToolsContractService;
use std::sync::{Arc, RwLock};

/// Cordis Tier-1 plugin mounting [`ToolsService`] on service key `"tools@1"`.
pub struct ToolsPlugin {
    mounted: Arc<RwLock<Option<Arc<ToolsService>>>>,
}

impl Default for ToolsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolsPlugin {
    pub fn new() -> Self {
        Self {
            mounted: Arc::new(RwLock::new(None)),
        }
    }

    /// Host-side control-plane handle to the currently mounted [`ToolsService`].
    pub fn service(&self) -> Option<Arc<ToolsService>> {
        self.mounted
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Plugin for ToolsPlugin {
    fn name(&self) -> &str {
        "elfin-tools"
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
                "required": ["workspace_root"],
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

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> cordis::core::Result<()> {
        let svc = self
            .service()
            .ok_or_else(|| -> cordis::core::Error { "elfin-tools is not mounted".into() })?;
        svc.update_config(|cfg| apply_volatile_tools_config(cfg, values))
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        let parsed: ToolsPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<cordis::core::Result<()>> {
        let mounted = Arc::clone(&self.mounted);
        Box::pin(async move {
            let parsed: ToolsPluginConfig = if config.is_null() {
                ToolsPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                    format!("invalid elfin-tools config: {e}").into()
                })?
            };
            let service = Arc::new(
                ToolsService::new(parsed).map_err(|e| -> cordis::core::Error { Box::new(e) })?,
            );
            ToolsContractService::provide(&ctx, Arc::clone(&service))?;
            *mounted.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&service));
            let cleanup_mounted = Arc::clone(&mounted);
            ctx.effect(move |_| {
                Disposable::sync(move || {
                    let mut guard = cleanup_mounted.write().unwrap_or_else(|e| e.into_inner());
                    if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &service)) {
                        *guard = None;
                    }
                })
            });
            Ok(())
        })
    }
}
