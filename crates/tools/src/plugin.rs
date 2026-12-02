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

    fn config_schema(&self) -> Option<String> {
        Some(
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "ToolsPluginConfig",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "workspace_root": { "type": ["string", "null"] },
                    "enable_shell": { "type": "boolean" },
                    "enable_write": { "type": "boolean" },
                    "require_read_before_edit": { "type": "boolean" },
                    "respect_gitignore": { "type": "boolean" },
                    "shell_inherit_all_env": { "type": "boolean" },
                    "shell_env_allowlist": { "type": "array", "items": { "type": "string" } },
                    "max_file_bytes": { "type": "integer", "minimum": 1024 },
                    "max_read_lines": { "type": "integer", "minimum": 1 },
                    "max_search_results": { "type": "integer", "minimum": 1 },
                    "default_shell_timeout_ms": { "type": "integer", "minimum": 1 },
                    "max_shell_output_bytes": { "type": "integer", "minimum": 1024 },
                    "ignore_dirs": { "type": "array", "items": { "type": "string" } }
                }
            })
            .to_string(),
        )
    }

    fn volatile_paths(&self) -> Vec<String> {
        vec![
            "default_shell_timeout_ms".to_string(),
            "max_read_lines".to_string(),
            "max_search_results".to_string(),
            "require_read_before_edit".to_string(),
            "respect_gitignore".to_string(),
        ]
    }

    fn apply_volatile(&self, ctx: &Ctx, values: &[(String, Config)]) -> cordis::core::Result<()> {
        let svc =
            ToolsService::of(ctx).map_err(|e| -> cordis::core::Error { e.to_string().into() })?;
        let mut cfg = svc.config();
        for (path, val) in values {
            if val.is_null() {
                continue;
            }
            match path.as_str() {
                "default_shell_timeout_ms" => {
                    cfg.default_shell_timeout_ms = serde_json::from_value(val.clone())
                        .map_err(|e| format!("invalid volatile default_shell_timeout_ms: {e}"))?;
                }
                "max_read_lines" => {
                    cfg.max_read_lines = serde_json::from_value(val.clone())
                        .map_err(|e| format!("invalid volatile max_read_lines: {e}"))?;
                }
                "max_search_results" => {
                    cfg.max_search_results = serde_json::from_value(val.clone())
                        .map_err(|e| format!("invalid volatile max_search_results: {e}"))?;
                }
                "require_read_before_edit" => {
                    cfg.require_read_before_edit = serde_json::from_value(val.clone())
                        .map_err(|e| format!("invalid volatile require_read_before_edit: {e}"))?;
                }
                "respect_gitignore" => {
                    cfg.respect_gitignore = serde_json::from_value(val.clone())
                        .map_err(|e| format!("invalid volatile respect_gitignore: {e}"))?;
                }
                _ => {}
            }
        }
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
