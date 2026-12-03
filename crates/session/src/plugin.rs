use crate::blocking::run_blocking_io;
use crate::config::{validate_config, SessionPluginConfig, MIN_MAX_SESSION_FILE_BYTES};
use crate::service::SessionService;
use cordis::core::{BoxFuture, Config, Ctx, Dyn, Plugin, ValidationError};
use cordis_agent_ir::SESSION_SERVICE_KEY;
use std::sync::Arc;

/// Cordis Tier-1 plugin mounting persistent JSONL [`SessionService`] on `"session@1"`.
///
/// Explicitly requires `data_dir` in configuration and fails closed on missing/unwritable storage
/// rather than silently falling back to in-memory storage.
pub struct SessionPlugin;

impl Default for SessionPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Plugin for SessionPlugin {
    fn name(&self) -> &str {
        "cordis-agent-session"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![SESSION_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "SessionPluginConfig",
                "type": "object",
                "additionalProperties": false,
                "required": ["data_dir"],
                "properties": {
                    "data_dir": { "type": "string", "minLength": 1 },
                    "create_dir_if_missing": { "type": "boolean" },
                    "fsync": { "type": "boolean" },
                    "salvage_truncated_tail": { "type": "boolean" },
                    "max_session_file_bytes": { "type": "integer", "minimum": MIN_MAX_SESSION_FILE_BYTES }
                }
            })
            .to_string(),
        )
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        let parsed: SessionPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<cordis::core::Result<()>> {
        Box::pin(async move {
            let parsed: SessionPluginConfig =
                serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                    format!("invalid cordis-agent-session config: {e}").into()
                })?;
            let service = Arc::new(
                run_blocking_io(ctx.generation_cancel_token(), move |_| {
                    SessionService::open(&parsed)
                })
                .await
                .map_err(|e| -> cordis::core::Error { e.to_string().into() })?,
            );
            let dyn_service = Dyn::shared(Arc::clone(&service)).with_adapter(service);
            ctx.provide(SESSION_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}
