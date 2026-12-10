use crate::config::{
    apply_volatile_tools_config, tools_config_schema_properties, validate_config,
    ToolsPluginConfig, TOOLS_VOLATILE_PATHS,
};
use crate::service::{ToolsService, TOOLS_SERVICE_KEY};
use corin::core::sync::RwLock;
use corin::core::{
    run_blocking_io, BoxFuture, CancelToken, Config, Ctx, Disposable, Plugin, ValidationError,
};
use elfin_contracts::ToolsContractService;
use elfin_ir::SESSION_SERVICE_KEY;
use std::sync::Arc;

/// Corin Tier-1 plugin mounting [`ToolsService`] on service key `"tools@1"`.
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
        self.mounted.read().clone()
    }

    /// Read the live `enable_shell` setting of the currently mounted [`ToolsService`].
    pub fn enable_shell(&self) -> Option<bool> {
        self.mounted
            .read()
            .as_ref()
            .map(|s| s.config().enable_shell)
    }
}

impl Plugin for ToolsPlugin {
    fn name(&self) -> &str {
        "elfin-tools"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn optional_inject(&self) -> Vec<String> {
        vec![SESSION_SERVICE_KEY.to_string()]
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

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self
            .service()
            .ok_or_else(|| -> corin::core::Error { "elfin-tools is not mounted".into() })?;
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

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let mounted = Arc::clone(&self.mounted);
        Box::pin(async move {
            let parsed: ToolsPluginConfig = if config.is_null() {
                ToolsPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-tools config: {e}").into()
                })?
            };
            let service = Arc::new(
                ToolsService::new(parsed)
                    .map_err(|e| -> corin::core::Error { Box::new(e) })?
                    .with_ctx(ctx.clone()),
            );
            ToolsContractService::provide(&ctx, Arc::clone(&service))?;
            ToolsService::spawn_background_output_supervisor(&service, &ctx)?;
            *mounted.write() = Some(Arc::clone(&service));
            let cleanup_mounted = Arc::clone(&mounted);
            ctx.effect(move |_| {
                Disposable::new(move || {
                    Box::pin(async move {
                        {
                            let mut guard = cleanup_mounted.write();
                            if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &service)) {
                                *guard = None;
                            }
                        }
                        let _ = run_blocking_io(CancelToken::new(), move |_| {
                            service.shutdown_background_processes();
                        })
                        .await;
                    })
                })
            });
            Ok(())
        })
    }
}
