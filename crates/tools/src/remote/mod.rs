//! Out-of-process T3 `tools@1` adapter (`RemoteToolsPlugin` / `RemoteToolsService`) built atop
//! the generic `wire` / `transport` / `supervisor` carrier layer (ADR 0003).

pub use cordis_process::{supervisor, wire};

use crate::config::{
    apply_volatile_tools_config, tools_config_schema_properties, validate_config,
    ToolsPluginConfig, TOOLS_VOLATILE_PATHS,
};
use crate::error::{ToolsError, ToolsResult};
use crate::service::{bad_request_err, TOOLS_SERVICE_KEY};
use cordis::core::{
    BoxFuture, CallContext, Config, Ctx, Dyn, ExternService, Plugin, ResolveError, ValidationError,
};
use cordis_process::supervisor::{
    WorkerSpec, WorkerSupervisor, DEFAULT_BACKOFF_BASE_MS, DEFAULT_BACKOFF_MAX_MS,
    DEFAULT_CIRCUIT_COOLDOWN_MS, DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_HEARTBEAT_INTERVAL_MS,
    DEFAULT_HEARTBEAT_TIMEOUT_MS, DEFAULT_MAX_RESTARTS_IN_WINDOW, DEFAULT_RESTART_WINDOW_MS,
    DEFAULT_SHUTDOWN_GRACE_MS,
};
use cordis_process::wire::{
    WireCallerIdentity, WireErrorCodes, WireErrorPayload, DEFAULT_MAX_FRAME_BYTES,
    MAX_ALLOWED_FRAME_BYTES,
};
use cordis_process::{strip_windows_verbatim_prefix, JobLimits};
use elfin_ir::{unwrap_wire_args, ToolExecutionRequest, MAX_SAFE_TIMEOUT_MS};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub const WIRE_PROTOCOL_VERSION: &str = "tools-wire/1";
pub const ERROR_CODE_UNAVAILABLE: &str = "tools.unavailable";
pub const ERROR_CODE_DISCONNECTED: &str = "tools.disconnected";
pub const ERROR_CODE_PROTOCOL: &str = "tools.protocol";

pub const WORKER_BINARY_NAME: &str = if cfg!(windows) {
    "elfin-tools-worker.exe"
} else {
    "elfin-tools-worker"
};
pub const ENV_WORKER_BIN: &str = "ELFIN_TOOLS_WORKER_BIN";
pub const LEGACY_ENV_WORKER_BIN: &str = "CORDIS_TOOLS_WORKER_BIN";

pub fn tools_wire_error_codes() -> WireErrorCodes {
    WireErrorCodes {
        unavailable: ERROR_CODE_UNAVAILABLE.to_string(),
        disconnected: ERROR_CODE_DISCONNECTED.to_string(),
        protocol: ERROR_CODE_PROTOCOL.to_string(),
    }
}

fn default_handshake_timeout_ms() -> u64 {
    DEFAULT_HANDSHAKE_TIMEOUT_MS
}
fn default_heartbeat_interval_ms() -> u64 {
    DEFAULT_HEARTBEAT_INTERVAL_MS
}
fn default_heartbeat_timeout_ms() -> u64 {
    DEFAULT_HEARTBEAT_TIMEOUT_MS
}
fn default_shutdown_grace_ms() -> u64 {
    DEFAULT_SHUTDOWN_GRACE_MS
}
fn default_backoff_base_ms() -> u64 {
    DEFAULT_BACKOFF_BASE_MS
}
fn default_backoff_max_ms() -> u64 {
    DEFAULT_BACKOFF_MAX_MS
}
fn default_max_restarts_in_window() -> usize {
    DEFAULT_MAX_RESTARTS_IN_WINDOW
}
fn default_restart_window_ms() -> u64 {
    DEFAULT_RESTART_WINDOW_MS
}
fn default_circuit_cooldown_ms() -> u64 {
    DEFAULT_CIRCUIT_COOLDOWN_MS
}
fn default_max_frame_bytes() -> usize {
    DEFAULT_MAX_FRAME_BYTES
}

/// Configuration for [`RemoteToolsPlugin`] combining [`ToolsPluginConfig`] with worker process
/// supervision and resource-limit settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemoteToolsConfig {
    #[serde(flatten)]
    pub tools: ToolsPluginConfig,
    /// Explicit path to the `elfin-tools-worker` executable (optional; defaults to
    /// `ELFIN_TOOLS_WORKER_BIN`, legacy `CORDIS_TOOLS_WORKER_BIN`, or sibling of current executable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_path: Option<String>,
    /// Optional extra CLI arguments forwarded to the worker executable (primarily for testing).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worker_args: Vec<String>,
    /// Optional expected lowercase SHA-256 hex digest of the worker binary verified before spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_sha256: Option<String>,
    /// Whether to start and handshake the worker eagerly during `Plugin::apply()` (default: `false`,
    /// lazy start on first `list` / `execute` call).
    #[serde(default)]
    pub eager_start: bool,
    #[serde(default = "default_handshake_timeout_ms")]
    pub handshake_timeout_ms: u64,
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default = "default_heartbeat_timeout_ms")]
    pub heartbeat_timeout_ms: u64,
    #[serde(default = "default_shutdown_grace_ms")]
    pub shutdown_grace_ms: u64,
    #[serde(default = "default_backoff_base_ms")]
    pub backoff_base_ms: u64,
    #[serde(default = "default_backoff_max_ms")]
    pub backoff_max_ms: u64,
    #[serde(default = "default_max_restarts_in_window")]
    pub max_restarts_in_window: usize,
    #[serde(default = "default_restart_window_ms")]
    pub restart_window_ms: u64,
    #[serde(default = "default_circuit_cooldown_ms")]
    pub circuit_cooldown_ms: u64,
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    /// Optional Windows Job Object combined memory cap (bytes) for worker + shell descendants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_memory_limit_bytes: Option<usize>,
    /// Optional Windows Job Object active-process count cap for worker + shell descendants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_process_limit: Option<u32>,
}

impl Default for RemoteToolsConfig {
    fn default() -> Self {
        Self {
            tools: ToolsPluginConfig::default(),
            worker_path: None,
            worker_args: Vec::new(),
            worker_sha256: None,
            eager_start: false,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            heartbeat_timeout_ms: DEFAULT_HEARTBEAT_TIMEOUT_MS,
            shutdown_grace_ms: DEFAULT_SHUTDOWN_GRACE_MS,
            backoff_base_ms: DEFAULT_BACKOFF_BASE_MS,
            backoff_max_ms: DEFAULT_BACKOFF_MAX_MS,
            max_restarts_in_window: DEFAULT_MAX_RESTARTS_IN_WINDOW,
            restart_window_ms: DEFAULT_RESTART_WINDOW_MS,
            circuit_cooldown_ms: DEFAULT_CIRCUIT_COOLDOWN_MS,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            job_memory_limit_bytes: None,
            active_process_limit: None,
        }
    }
}

pub fn validate_remote_config(cfg: &RemoteToolsConfig) -> Result<(), Vec<String>> {
    let mut issues = validate_config(&cfg.tools).err().unwrap_or_default();
    if let Some(p) = cfg.worker_path.as_deref() {
        if p.trim().is_empty() || p.contains('\0') {
            issues.push("worker_path must be non-empty and free of NUL bytes when set".to_string());
        }
    }
    if let Some(hex) = cfg.worker_sha256.as_deref() {
        let trimmed = hex.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            issues.push("worker_sha256 must be a 64-character hex digest when set".to_string());
        }
    }
    for (name, ms) in [
        ("handshake_timeout_ms", cfg.handshake_timeout_ms),
        ("heartbeat_interval_ms", cfg.heartbeat_interval_ms),
        ("heartbeat_timeout_ms", cfg.heartbeat_timeout_ms),
        ("restart_window_ms", cfg.restart_window_ms),
        ("circuit_cooldown_ms", cfg.circuit_cooldown_ms),
    ] {
        if ms == 0 || ms > MAX_SAFE_TIMEOUT_MS {
            issues.push(format!(
                "{name} must be between 1 and {MAX_SAFE_TIMEOUT_MS}"
            ));
        }
    }
    for (name, ms) in [
        ("shutdown_grace_ms", cfg.shutdown_grace_ms),
        ("backoff_base_ms", cfg.backoff_base_ms),
        ("backoff_max_ms", cfg.backoff_max_ms),
    ] {
        if ms > MAX_SAFE_TIMEOUT_MS {
            issues.push(format!("{name} must be <= {MAX_SAFE_TIMEOUT_MS}"));
        }
    }
    if cfg.backoff_base_ms > cfg.backoff_max_ms {
        issues.push("backoff_base_ms must be <= backoff_max_ms".to_string());
    }
    if cfg.max_frame_bytes < 1024 || cfg.max_frame_bytes > MAX_ALLOWED_FRAME_BYTES {
        issues.push(format!(
            "max_frame_bytes must be between 1024 and {MAX_ALLOWED_FRAME_BYTES}"
        ));
    }
    if cfg.active_process_limit == Some(0) {
        issues.push("active_process_limit must be >= 1 when set".to_string());
    }
    if cfg.job_memory_limit_bytes == Some(0) {
        issues.push("job_memory_limit_bytes must be >= 1 when set".to_string());
    }
    let mut expect_frame_val = false;
    for arg in &cfg.worker_args {
        if arg.contains('\0') {
            issues.push("worker_args must not contain NUL bytes".to_string());
        }
        if expect_frame_val {
            expect_frame_val = false;
            if arg.parse::<usize>().ok() != Some(cfg.max_frame_bytes) {
                issues.push(format!(
                    "worker_args --max-frame-bytes `{arg}` conflicts with max_frame_bytes ({})",
                    cfg.max_frame_bytes
                ));
            }
        } else if arg == "--max-frame-bytes" {
            expect_frame_val = true;
        } else if let Some(val) = arg.strip_prefix("--max-frame-bytes=") {
            if val.parse::<usize>().ok() != Some(cfg.max_frame_bytes) {
                issues.push(format!(
                    "worker_args --max-frame-bytes `{val}` conflicts with max_frame_bytes ({})",
                    cfg.max_frame_bytes
                ));
            }
        }
    }
    if expect_frame_val {
        issues.push("worker_args --max-frame-bytes requires a value".to_string());
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

fn absolutize_binary_path(path: PathBuf) -> PathBuf {
    let resolved = std::fs::canonicalize(&path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&path))
                .unwrap_or(path)
        }
    });
    strip_windows_verbatim_prefix(&resolved)
}

/// Resolve and absolutize the worker executable path (safe across arbitrary `workspace_root` CWDs):
/// 1. Explicit `configured` path;
/// 2. `ELFIN_TOOLS_WORKER_BIN` environment variable (falling back to legacy `CORDIS_TOOLS_WORKER_BIN`);
/// 3. Sibling of current executable (or its parent directory for `target/debug/examples/`).
pub fn resolve_worker_binary(configured: Option<&str>) -> ToolsResult<PathBuf> {
    if let Some(raw) = configured {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Ok(absolutize_binary_path(p));
        }
        return Err(ToolsError::Config(format!(
            "configured worker_path `{raw}` does not exist or is not a file"
        )));
    }
    for env_key in [ENV_WORKER_BIN, LEGACY_ENV_WORKER_BIN] {
        if let Ok(env_path) = std::env::var(env_key) {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_file() {
                    return Ok(absolutize_binary_path(p));
                }
                return Err(ToolsError::Config(format!(
                    "{env_key}=`{trimmed}` does not exist or is not a file"
                )));
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let direct = dir.join(WORKER_BINARY_NAME);
            if direct.is_file() {
                return Ok(absolutize_binary_path(direct));
            }
            if let Some(parent) = dir.parent() {
                let up = parent.join(WORKER_BINARY_NAME);
                if up.is_file() {
                    return Ok(absolutize_binary_path(up));
                }
            }
        }
    }
    Err(ToolsError::Config(format!(
        "could not locate `{WORKER_BINARY_NAME}`; build it with `cargo build -p elfin-tools --bin elfin-tools-worker` or configure `worker_path` / `{ENV_WORKER_BIN}`"
    )))
}

/// Host-side proxy exposing the exact `"tools@1"` service contract over a supervised T3 worker
/// subprocess (`engine@1` sees zero wire difference vs in-process [`crate::ToolsService`]).
pub struct RemoteToolsService {
    config: Arc<RwLock<ToolsPluginConfig>>,
    supervisor: Arc<WorkerSupervisor>,
}

impl RemoteToolsService {
    pub fn of(ctx: &Ctx) -> std::result::Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(TOOLS_SERVICE_KEY)
    }

    pub fn config(&self) -> ToolsPluginConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Hot-update the worker's `ToolsPluginConfig` via a live `Configure` frame (no restart).
    /// Even if pushing to an already-dying worker fails, the validated config is retained as the
    /// supervisor's latest configuration for the next worker generation.
    pub fn apply_tools_config(&self, next: ToolsPluginConfig) -> ToolsResult<()> {
        validate_config(&next).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let next_val = serde_json::to_value(&next)
            .map_err(|e| ToolsError::Protocol(format!("failed to serialize tools config: {e}")))?;
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = next;
        self.supervisor
            .reconfigure(next_val)
            .map_err(|e| ToolsError::Io(e.message))
    }

    pub fn worker_pid(&self) -> Option<u32> {
        self.supervisor.current_worker_pid()
    }

    pub fn is_tripped(&self) -> bool {
        self.supervisor.is_tripped()
    }

    pub async fn shutdown(&self) {
        self.supervisor.shutdown().await;
    }
}

impl ExternService for RemoteToolsService {
    fn service(&self) -> &str {
        "tools"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec!["list".to_string(), "execute".to_string()]
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(method, "list" | "execute")
    }

    fn trace_native_calls(&self) -> bool {
        true
    }

    fn variant_sha256(&self) -> Option<Arc<str>> {
        self.supervisor.verified_binary_sha256()
    }

    fn call(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        if !matches!(method.as_str(), "list" | "execute") {
            let msg = format!("tools@1 has no method `{method}`");
            return Box::pin(async move { Err(bad_request_err(msg)) });
        }

        let unwrapped = unwrap_wire_args(args);
        let deadline_ms = if method == "execute" {
            match serde_json::from_value::<ToolExecutionRequest>(unwrapped.clone()) {
                Ok(req) => req.timeout_ms,
                Err(e) => {
                    let msg = format!("invalid tools@1::execute request: {e}");
                    return Box::pin(async move { Err(bad_request_err(msg)) });
                }
            }
        } else {
            None
        };

        let correlation_id = call_ctx.correlation_id().map(str::to_string);
        let caller = Some(WireCallerIdentity::from(call_ctx.caller()));
        let cancel = call_ctx.cancel().clone();
        let caller_cancel = call_ctx.caller_cancel().clone();
        let supervisor = Arc::clone(&self.supervisor);

        Box::pin(async move {
            let (res, variant_sha) = supervisor
                .call_with_attribution(
                    &method,
                    unwrapped,
                    deadline_ms,
                    correlation_id,
                    caller,
                    &cancel,
                    &caller_cancel,
                )
                .await;
            if let Some(sha) = variant_sha {
                call_ctx.record_variant_sha256(sha);
            }
            res.map_err(|err: WireErrorPayload| err.to_cordis_error())
        })
    }
}

/// Out-of-process T3 Cordis plugin mounting [`RemoteToolsService`] on service key `"tools@1"`.
///
/// Provides fault-domain isolation, OS Job Object resource caps, and credential isolation (the
/// worker starts with a cleared allowlisted environment so provider API keys never enter its
/// address space). This is process/fault-domain isolation, **not** an OS filesystem/network sandbox.
pub struct RemoteToolsPlugin;

impl Default for RemoteToolsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteToolsPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Plugin for RemoteToolsPlugin {
    fn name(&self) -> &str {
        "elfin-tools-remote"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![TOOLS_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        let mut props = tools_config_schema_properties();
        let remote_props = serde_json::json!({
            "worker_path": { "type": ["string", "null"] },
            "worker_args": { "type": "array", "items": { "type": "string" } },
            "worker_sha256": { "type": ["string", "null"] },
            "eager_start": { "type": "boolean" },
            "handshake_timeout_ms": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
            "heartbeat_interval_ms": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
            "heartbeat_timeout_ms": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
            "shutdown_grace_ms": { "type": "integer", "minimum": 0, "maximum": MAX_SAFE_TIMEOUT_MS },
            "backoff_base_ms": { "type": "integer", "minimum": 0, "maximum": MAX_SAFE_TIMEOUT_MS },
            "backoff_max_ms": { "type": "integer", "minimum": 0, "maximum": MAX_SAFE_TIMEOUT_MS },
            "max_restarts_in_window": { "type": "integer", "minimum": 0 },
            "restart_window_ms": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
            "circuit_cooldown_ms": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
            "max_frame_bytes": { "type": "integer", "minimum": 1024, "maximum": MAX_ALLOWED_FRAME_BYTES },
            "job_memory_limit_bytes": { "type": ["integer", "null"], "minimum": 1 },
            "active_process_limit": { "type": ["integer", "null"], "minimum": 1 }
        });
        if let Some(obj) = remote_props.as_object() {
            for (k, v) in obj {
                props.insert(k.clone(), v.clone());
            }
        }
        Some(
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "RemoteToolsConfig",
                "type": "object",
                "additionalProperties": false,
                "required": ["workspace_root"],
                "properties": props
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
        let svc = RemoteToolsService::of(ctx)
            .map_err(|e| -> cordis::core::Error { e.to_string().into() })?;
        let mut cfg = svc.config();
        apply_volatile_tools_config(&mut cfg, values)?;
        svc.apply_tools_config(cfg)
            .map_err(|e| -> cordis::core::Error { Box::new(e) })
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        let parsed: RemoteToolsConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_remote_config(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<cordis::core::Result<()>> {
        Box::pin(async move {
            let parsed: RemoteToolsConfig = if config.is_null() {
                RemoteToolsConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                    format!("invalid elfin-tools-remote config: {e}").into()
                })?
            };
            if let Err(issues) = validate_remote_config(&parsed) {
                return Err(
                    format!("invalid elfin-tools-remote config: {}", issues.join("; ")).into(),
                );
            }

            let root = parsed
                .tools
                .resolve_workspace_root()
                .map_err(|e| -> cordis::core::Error { Box::new(e) })?;
            let worker_bin = resolve_worker_binary(parsed.worker_path.as_deref())
                .map_err(|e| -> cordis::core::Error { Box::new(e) })?;

            let mut tools_cfg = parsed.tools.clone();
            // Pin resolved workspace_root so worker always uses the exact validated directory.
            tools_cfg.workspace_root = Some(
                strip_windows_verbatim_prefix(&root)
                    .to_string_lossy()
                    .into_owned(),
            );

            let mut spec = WorkerSpec::new(worker_bin, root, tools_cfg.shell_env_allowlist.clone());
            spec.protocol_version = WIRE_PROTOCOL_VERSION.to_string();
            spec.error_codes = tools_wire_error_codes();
            if parsed.worker_args.is_empty() {
                spec.args = vec![
                    "--max-frame-bytes".to_string(),
                    parsed.max_frame_bytes.to_string(),
                ];
            } else {
                spec.args = parsed.worker_args;
            }
            spec.inherit_all_env = tools_cfg.shell_inherit_all_env;
            spec.expected_sha256 = parsed.worker_sha256;
            spec.max_frame_bytes = parsed.max_frame_bytes;
            spec.handshake_timeout = Duration::from_millis(parsed.handshake_timeout_ms);
            spec.heartbeat_interval = Duration::from_millis(parsed.heartbeat_interval_ms);
            spec.heartbeat_timeout = Duration::from_millis(parsed.heartbeat_timeout_ms);
            spec.shutdown_grace = Duration::from_millis(parsed.shutdown_grace_ms);
            spec.backoff_base = Duration::from_millis(parsed.backoff_base_ms);
            spec.backoff_max = Duration::from_millis(parsed.backoff_max_ms);
            spec.max_restarts_in_window = parsed.max_restarts_in_window;
            spec.restart_window = Duration::from_millis(parsed.restart_window_ms);
            spec.circuit_cooldown = Duration::from_millis(parsed.circuit_cooldown_ms);
            spec.job_limits = JobLimits {
                job_memory_limit_bytes: parsed.job_memory_limit_bytes,
                active_process_limit: parsed.active_process_limit,
            };

            let initial_val =
                serde_json::to_value(&tools_cfg).map_err(|e| -> cordis::core::Error {
                    format!("serialize tools config: {e}").into()
                })?;
            let supervisor = WorkerSupervisor::new(spec, initial_val);
            supervisor.attach_to_fiber(&ctx)?;

            if parsed.eager_start {
                let cancel = ctx.generation_cancel_token();
                supervisor
                    .ensure_ready(&cancel)
                    .await
                    .map_err(|e| e.to_cordis_error())?;
            }

            let service = Arc::new(RemoteToolsService {
                config: Arc::new(RwLock::new(tools_cfg)),
                supervisor,
            });
            let dyn_service = Dyn::shared(Arc::clone(&service)).with_adapter(service);
            ctx.provide(TOOLS_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_env_constants_expose_elfin_and_legacy_fallback() {
        assert_eq!(ENV_WORKER_BIN, "ELFIN_TOOLS_WORKER_BIN");
        assert_eq!(LEGACY_ENV_WORKER_BIN, "CORDIS_TOOLS_WORKER_BIN");
    }
}
