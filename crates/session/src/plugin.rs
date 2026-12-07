use crate::config::{validate_config, SessionPluginConfig, MIN_MAX_SESSION_FILE_BYTES};
use crate::error::run_blocking_io;
use crate::service::SessionService;
use cordis::core::{BoxFuture, Config, Ctx, Disposable, Plugin, ValidationError};
use elfin_contracts::SessionContractService;
use elfin_ir::SESSION_SERVICE_KEY;
use std::sync::{Arc, RwLock};

/// Cordis Tier-1 plugin mounting persistent JSONL [`SessionService`] on `"session@1"`.
///
/// Explicitly requires `data_dir` in configuration and fails closed on missing/unwritable storage
/// rather than silently falling back to in-memory storage.
#[derive(Default)]
pub struct SessionPlugin {
    mounted: Arc<RwLock<Option<Arc<SessionService>>>>,
}

impl SessionPlugin {
    pub fn new() -> Self {
        Self::default()
    }

    /// Host-side control-plane handle to the currently mounted [`SessionService`].
    pub fn service(&self) -> Option<Arc<SessionService>> {
        self.mounted
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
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
        let mounted = Arc::clone(&self.mounted);
        Box::pin(async move {
            let parsed: SessionPluginConfig =
                serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                    format!("invalid elfin-session config: {e}").into()
                })?;
            let service = Arc::new(
                run_blocking_io(ctx.generation_cancel_token(), move |_| {
                    SessionService::open(&parsed)
                })
                .await
                .map_err(|e| -> cordis::core::Error { e.to_string().into() })?,
            );
            SessionContractService::provide(&ctx, Arc::clone(&service))?;
            *mounted.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&service));
            let mounted_clear = Arc::clone(&mounted);
            ctx.effect(move |_| {
                Disposable::sync(move || {
                    let mut slot = mounted_clear.write().unwrap_or_else(|e| e.into_inner());
                    if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &service)) {
                        *slot = None;
                    }
                })
            });
            Ok(())
        })
    }
}
