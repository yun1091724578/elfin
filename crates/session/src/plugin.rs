use crate::config::{
    validate_config, SessionPluginConfig, MIN_MAX_SESSION_ARTIFACTS,
    MIN_MAX_SESSION_ARTIFACT_BYTES, MIN_MAX_SESSION_FILE_BYTES,
};
use crate::error::run_blocking_io;
use crate::service::SessionService;
use corin::core::{BoxFuture, Config, Ctx, Plugin, ValidationError};
use elfin_contracts::SessionContractService;
use elfin_ir::SESSION_SERVICE_KEY;
use std::sync::Arc;

/// Corin Tier-1 plugin mounting persistent JSONL [`SessionService`] on `"session@1"`.
///
/// Explicitly requires `data_dir` in configuration and fails closed on missing/unwritable storage
/// rather than silently falling back to in-memory storage.
#[derive(Default)]
pub struct SessionPlugin {
    mounted: corin::Mounted<SessionService>,
}

impl SessionPlugin {
    pub fn new() -> Self {
        Self::default()
    }

    /// Host-side control-plane handle to the currently mounted [`SessionService`].
    pub fn service(&self) -> Option<Arc<SessionService>> {
        self.mounted.current()
    }
}

impl Plugin for SessionPlugin {
    fn name(&self) -> &str {
        "elfin-session"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![
            SESSION_SERVICE_KEY.to_string(),
            elfin_ir::goal::SERVICE_KEY.to_string(),
        ]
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
                    "max_session_file_bytes": { "type": "integer", "minimum": MIN_MAX_SESSION_FILE_BYTES },
                    "max_session_artifacts": { "type": "integer", "minimum": MIN_MAX_SESSION_ARTIFACTS },
                    "max_session_artifact_bytes": { "type": "integer", "minimum": MIN_MAX_SESSION_ARTIFACT_BYTES }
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

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let mounted = self.mounted.clone();
        Box::pin(async move {
            let parsed: SessionPluginConfig =
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-session config: {e}").into()
                })?;
            let service = Arc::new(
                run_blocking_io(ctx.generation_cancel_token(), move |_| {
                    SessionService::open(&parsed)
                })
                .await
                .map_err(|e| -> corin::core::Error { e.to_string().into() })?,
            );
            SessionContractService::provide(&ctx, Arc::clone(&service))?;
            elfin_contracts::SessionControlService::provide(&ctx, Arc::clone(&service))?;
            mounted.publish(&ctx, service)?;
            Ok(())
        })
    }
}
