use crate::config::{
    apply_volatile_tools_config, tools_config_schema_properties, validate_config,
    ToolsPluginConfig, TOOLS_VOLATILE_PATHS,
};
use crate::service::{ToolsService, TOOLS_SERVICE_KEY};
use crate::shell::sandbox_seam::ShellExecutionBoundary;
use corin::core::{BoxFuture, Config, Ctx, Plugin, ValidationError};
use elfin_contracts::ToolsContractService;
use elfin_ir::SESSION_SERVICE_KEY;
use std::sync::Arc;

/// Corin Tier-1 plugin mounting [`ToolsService`] on service key `"tools@1"`.
pub struct ToolsPlugin {
    mounted: corin::Mounted<ToolsService>,
    shell_sandbox: Option<ShellExecutionBoundary>,
}

impl Default for ToolsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolsPlugin {
    pub fn new() -> Self {
        Self {
            mounted: Default::default(),
            shell_sandbox: None,
        }
    }

    /// Attach an OS sandbox execution boundary for `shell` and `proc_start` child processes.
    pub fn with_shell_sandbox(mut self, boundary: ShellExecutionBoundary) -> Self {
        self.shell_sandbox = Some(boundary);
        self
    }

    /// Host-side control-plane handle to the currently mounted [`ToolsService`].
    pub fn service(&self) -> Option<Arc<ToolsService>> {
        self.mounted.current()
    }

    /// Read the live `enable_shell` setting of the currently mounted [`ToolsService`].
    pub fn enable_shell(&self) -> Option<bool> {
        self.mounted.current().map(|s| s.config().enable_shell)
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
        elfin_contracts::config::resolved(&parsed)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let mounted = self.mounted.clone();
        let shell_sandbox = self.shell_sandbox.clone();
        Box::pin(async move {
            let parsed: ToolsPluginConfig = if config.is_null() {
                ToolsPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-tools config: {e}").into()
                })?
            };
            let mut svc = ToolsService::new(parsed)
                .map_err(|e| -> corin::core::Error { Box::new(e) })?
                .with_ctx(ctx.clone());
            if let Some(boundary) = shell_sandbox {
                svc = svc.with_shell_sandbox(boundary);
            }
            let service = Arc::new(svc);
            ToolsContractService::provide(&ctx, Arc::clone(&service))?;
            ToolsService::attach_local_lifecycle(&service, &ctx)?;
            mounted.publish(&ctx, service)?;
            Ok(())
        })
    }
}
