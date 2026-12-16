//! Corin Tier-1 [`PermissionPlugin`] mounting `"permission@1"` with `volatile_paths` (`mode`)
//! and fiber-scoped non-blocking audit writer disposal.

use crate::config::{
    permission_config_schema, validate_config, PermissionPluginConfig, PERMISSION_VOLATILE_PATHS,
};
use crate::service::{PermissionService, PermissionServiceHandle};
use crate::store::{AuditCounters, AuditSender};
use corin::core::sync::Mutex;
use corin::core::{
    run_blocking_io, run_tracked_blocking_io, BoxFuture, CancelToken, Config, Ctx, Disposable,
    Plugin, ValidationError,
};
use elfin_contracts::PermissionContractService;
use elfin_ir::{
    PermissionMode, APPROVAL_SERVICE_KEY, PERMISSION_SERVICE_KEY, PROVIDER_SERVICE_KEY,
};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

const AUDIT_CHANNEL_CAPACITY: usize = 2048;
/// Rotate existing JSONL audit log at startup once it reaches 10 MiB (`<path>.1`).
const AUDIT_ROTATE_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Corin Tier-1 plugin mounting [`PermissionService`] on `"permission@1"`.
#[derive(Default)]
pub struct PermissionPlugin {
    mounted: PermissionServiceHandle,
}

impl PermissionPlugin {
    pub fn new() -> Self {
        Self::default()
    }

    /// Generation-tracked handle for constructing [`crate::PermissionCallInterceptor`] so host
    /// interception stays bound to the active Fiber generation across full reloads and unloads.
    pub fn service_handle(&self) -> PermissionServiceHandle {
        self.mounted.clone()
    }

    /// Snapshot of the currently mounted [`PermissionService`] (if active).
    pub fn service(&self) -> Option<Arc<PermissionService>> {
        self.mounted.current()
    }

    /// Read the live [`PermissionMode`] of the currently mounted service.
    pub fn mode(&self) -> Option<PermissionMode> {
        self.mounted.current().map(|s| s.mode())
    }
}

fn rotate_oversized_audit_log(path: &std::path::Path) {
    if std::fs::metadata(path).is_ok_and(|m| m.len() >= AUDIT_ROTATE_MAX_BYTES) {
        let mut rotated = path.as_os_str().to_os_string();
        rotated.push(".1");
        let _ = elfin_fs::atomic_rename(path, &PathBuf::from(rotated));
    }
}

async fn open_audit_log_file(path: &str) -> corin::core::Result<std::fs::File> {
    let p = PathBuf::from(path);
    run_blocking_io(
        CancelToken::new(),
        move |_| -> std::result::Result<std::fs::File, String> {
            if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                elfin_fs::create_private_dir_all(parent).map_err(|e| {
                    format!(
                        "create audit_jsonl_path parent dir `{}`: {e}",
                        parent.display()
                    )
                })?;
            }
            rotate_oversized_audit_log(&p);
            elfin_fs::open_private_append(&p)
                .map_err(|e| format!("open audit_jsonl_path `{}`: {e}", p.display()))
        },
    )
    .await
    .map_err(|e| -> corin::core::Error {
        format!("open audit_jsonl_path blocking io: {e}").into()
    })?
    .map_err(|e| -> corin::core::Error { e.into() })
}

fn spawn_audit_writer(
    ctx: &Ctx,
    file: std::fs::File,
    counters: Arc<AuditCounters>,
) -> corin::core::Result<AuditSender> {
    let writer = Arc::new(Mutex::new(std::io::BufWriter::new(file)));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(AUDIT_CHANNEL_CAPACITY);
    let tx_slot: AuditSender = Arc::new(Mutex::new(Some(tx)));

    let tx_dispose = Arc::clone(&tx_slot);
    ctx.effect(move |_| {
        Disposable::sync(move || {
            let _ = tx_dispose.lock().take();
        })
    });

    ctx.fiber()
        .spawn_scoped(|cancel| async move {
            loop {
                let first = tokio::select! {
                    biased;
                    msg = rx.recv() => match msg {
                        Some(line) => line,
                        None => break,
                    },
                    _ = cancel.cancelled() => {
                        let mut tail = Vec::new();
                        while let Ok(line) = rx.try_recv() {
                            tail.push(line);
                        }
                        if !tail.is_empty() {
                            let w = Arc::clone(&writer);
                            let c = Arc::clone(&counters);
                            let _ = run_tracked_blocking_io(CancelToken::new(), move |_| {
                                let mut guard = w.lock();
                                let mut ok_count = 0u64;
                                let mut err_count = 0u64;
                                for line in tail {
                                    if writeln!(guard, "{line}").is_ok() {
                                        ok_count += 1;
                                    } else {
                                        err_count += 1;
                                    }
                                }
                                if guard.flush().is_err() {
                                    err_count += 1;
                                }
                                c.record_batch(ok_count, err_count);
                            })
                            .await;
                        }
                        break;
                    }
                };
                let mut batch = Vec::with_capacity(32);
                batch.push(first);
                while batch.len() < 128 {
                    match rx.try_recv() {
                        Ok(line) => batch.push(line),
                        Err(_) => break,
                    }
                }
                let w = Arc::clone(&writer);
                let c = Arc::clone(&counters);
                let _ = run_tracked_blocking_io(CancelToken::new(), move |_| {
                    let mut guard = w.lock();
                    let mut ok_count = 0u64;
                    let mut err_count = 0u64;
                    for line in batch {
                        if writeln!(guard, "{line}").is_ok() {
                            ok_count += 1;
                        } else {
                            err_count += 1;
                        }
                    }
                    if guard.flush().is_err() {
                        err_count += 1;
                    }
                    c.record_batch(ok_count, err_count);
                })
                .await;
            }
        })
        .map_err(|e| -> corin::core::Error {
            format!("spawn permission audit writer: {e}").into()
        })?;

    Ok(tx_slot)
}

impl Plugin for PermissionPlugin {
    fn name(&self) -> &str {
        "elfin-permission"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn optional_inject(&self) -> Vec<String> {
        vec![
            APPROVAL_SERVICE_KEY.to_string(),
            PROVIDER_SERVICE_KEY.to_string(),
        ]
    }

    fn provision(&self) -> Vec<String> {
        vec![PERMISSION_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(permission_config_schema())
    }

    fn volatile_paths(&self) -> Vec<String> {
        PERMISSION_VOLATILE_PATHS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }

    fn apply_volatile(&self, ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self
            .mounted
            .current()
            .ok_or_else(|| "elfin-permission is not mounted".to_string())?;
        // Corin supplies every present field, even unchanged ones. A mode
        // selected interactively survives unrelated edits to the declared config.
        let previous = ctx.fiber().resolved();
        let mut patch = values.to_vec();
        patch.retain(|(key, value)| key != "mode" || previous.get(key) != Some(value));
        for (key, value) in &mut patch {
            if key == "mode" && value.is_null() && previous.get(key.as_str()).is_some() {
                *value = serde_json::to_value(PermissionPluginConfig::default().mode)?;
            }
        }
        svc.update_config(|cfg| {
            elfin_contracts::config::apply_volatile(cfg, &patch, PERMISSION_VOLATILE_PATHS)?;
            Ok(())
        })
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        let raw = if raw.is_null() {
            serde_json::json!({})
        } else {
            raw
        };
        let parsed: PermissionPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("invalid elfin-permission config: {e}")],
            })?;
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        let mut resolved = elfin_contracts::config::resolved(&parsed)?;
        // Preserve omission so removing an explicit mode resets the override.
        if raw.get("mode").is_none() {
            if let Some(fields) = resolved.as_object_mut() {
                fields.remove("mode");
            }
        }
        Ok(resolved)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let mounted = self.mounted.clone();
        Box::pin(async move {
            let parsed: PermissionPluginConfig = if config.is_null() {
                PermissionPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-permission config: {e}").into()
                })?
            };
            if let Err(issues) = validate_config(&parsed) {
                return Err(
                    format!("invalid elfin-permission config: {}", issues.join("; ")).into(),
                );
            }
            let audit_counters = Arc::new(AuditCounters::default());
            let audit_tx = match parsed.audit_jsonl_path.as_deref() {
                Some(path) => {
                    let file = open_audit_log_file(path).await?;
                    Some(spawn_audit_writer(&ctx, file, Arc::clone(&audit_counters))?)
                }
                None => None,
            };
            let service = Arc::new(PermissionService::new(
                parsed,
                ctx.clone(),
                audit_tx,
                audit_counters,
            ));
            PermissionContractService::provide(&ctx, Arc::clone(&service))?;
            mounted.publish(&ctx, service)?;
            Ok(())
        })
    }
}
