//! Out-of-process T3 `tools@1` adapter (`RemoteToolsPlugin` / `RemoteToolsService`) built atop
//! the generic `wire` / `transport` / `supervisor` carrier layer (ADR 0003).

pub use corin_process::{supervisor, wire, AppliedConfigReceipt as ConfigureReceipt};

use crate::config::{
    apply_volatile_tools_config, tools_config_schema_properties, validate_config,
    ToolsPluginConfig, TOOLS_VOLATILE_PATHS,
};
use crate::error::{ToolsError, ToolsResult};
use crate::sandbox::WorkspaceSandbox;
use crate::service::{exec_read_artifact_with_ctx, read_artifact_spec, TOOLS_SERVICE_KEY};
use crate::wire_dispatch::{
    cancel_payload, protocol_payload, send_final_stream_frame, TOOLS_STREAM_WINDOW,
};
use corin::core::sync::{Mutex, RwLock};
use corin::core::{
    BoxFuture, CallContext, Config, Ctx, Disposable, ErrorPayload, Plugin, StreamSink,
    ValidationError,
};
use corin_process::supervisor::{
    WorkerSpec, WorkerSupervisor, DEFAULT_BACKOFF_BASE_MS, DEFAULT_BACKOFF_MAX_MS,
    DEFAULT_CIRCUIT_COOLDOWN_MS, DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_HEARTBEAT_INTERVAL_MS,
    DEFAULT_HEARTBEAT_TIMEOUT_MS, DEFAULT_MAX_RESTARTS_IN_WINDOW, DEFAULT_RESTART_WINDOW_MS,
    DEFAULT_SHUTDOWN_GRACE_MS,
};
use corin_process::wire::{WireErrorCodes, DEFAULT_MAX_FRAME_BYTES, MAX_ALLOWED_FRAME_BYTES};
use corin_process::{
    strip_windows_verbatim_prefix, ConfigureOptions, ConfigureOutcome, JobLimits, ProcessLauncher,
    SandboxCapabilities, SandboxEnforcement, SandboxPolicy,
};
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_ir::{
    ToolExecutionOutput, ToolExecutionRequest, ToolSpec, MAX_SAFE_TIMEOUT_MS, SESSION_SERVICE_KEY,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Enforces per-session execution identity and scoped cleanup.
pub const SCOPE_CAPABILITY: &str = "elfin.execution_scope.v1";
pub const WIRE_PROTOCOL_VERSION: &str = "tools-wire/1";
pub const ERROR_CODE_UNAVAILABLE: &str = "tools.unavailable";
pub const ERROR_CODE_DISCONNECTED: &str = "tools.disconnected";
pub const ERROR_CODE_PROTOCOL: &str = "tools.protocol";

pub use crate::config::WORKER_BINARY_NAME;
pub const ENV_WORKER_BIN: &str = "ELFIN_TOOLS_WORKER_BIN";
pub const LEGACY_ENV_WORKER_BIN: &str = "CORIN_TOOLS_WORKER_BIN";
#[doc(hidden)]
pub const HOST_MANAGED_LEASE_FLAG: &str = "--host-managed-lease";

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
    /// `ELFIN_TOOLS_WORKER_BIN`, legacy `CORIN_TOOLS_WORKER_BIN`, or sibling of current executable).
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
    /// Optional OS sandbox enforcement mode (`"advisory"` or `"strict"`, defaults to `"advisory"`).
    #[serde(default)]
    pub sandbox_enforcement: Option<String>,
    /// Request OS privilege escalation denial (e.g. `PR_SET_NO_NEW_PRIVS` on Linux).
    #[serde(default)]
    pub sandbox_deny_privilege_escalation: bool,
    /// Request UI access isolation (e.g. `JOB_OBJECT_UILIMIT_ALL` on Windows).
    #[serde(default)]
    pub sandbox_deny_ui_access: bool,
    /// Request network isolation (fails closed under `"strict"` unless a custom launcher enforces it).
    #[serde(default)]
    pub sandbox_deny_network: bool,
    /// Optional writable filesystem paths for sandboxed workers (fails closed under `"strict"` unless enforced).
    #[serde(default)]
    pub sandbox_writable_paths: Vec<String>,
    /// Explicitly allow the T3 worker process itself to inherit all host environment variables
    /// (default: `false`, preserving ADR 0003 D8 credential isolation even when `shell_inherit_all_env` is enabled).
    #[serde(default)]
    pub worker_inherit_all_env: bool,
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
            sandbox_enforcement: None,
            sandbox_deny_privilege_escalation: false,
            sandbox_deny_ui_access: false,
            sandbox_deny_network: false,
            sandbox_writable_paths: Vec::new(),
            worker_inherit_all_env: false,
        }
    }
}

impl RemoteToolsConfig {
    pub fn sandbox_policy(&self) -> SandboxPolicy {
        let enforcement = match self.sandbox_enforcement.as_deref() {
            Some(mode) if mode.eq_ignore_ascii_case("strict") => SandboxEnforcement::Strict,
            _ => SandboxEnforcement::Advisory,
        };
        SandboxPolicy::default()
            .with_enforcement(enforcement)
            .with_deny_privilege_escalation(self.sandbox_deny_privilege_escalation)
            .with_deny_ui_access(self.sandbox_deny_ui_access)
            .with_deny_network(self.sandbox_deny_network)
            .with_writable_paths(self.sandbox_writable_paths.iter().map(PathBuf::from))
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
    if let Some(mode) = cfg.sandbox_enforcement.as_deref() {
        if !matches!(mode, "advisory" | "strict") {
            issues.push(format!(
                "sandbox_enforcement must be `advisory` or `strict` (got `{mode}`)"
            ));
        }
    }
    for path in &cfg.sandbox_writable_paths {
        if path.trim().is_empty() || path.contains('\0') {
            issues.push(
                "sandbox_writable_paths entries must be non-empty and free of NUL bytes"
                    .to_string(),
            );
            break;
        }
    }
    let mut expect_frame_val = false;
    for arg in &cfg.worker_args {
        if arg == HOST_MANAGED_LEASE_FLAG {
            issues.push(format!(
                "worker_args must not include internal {HOST_MANAGED_LEASE_FLAG} flag"
            ));
        }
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
/// 2. `ELFIN_TOOLS_WORKER_BIN` environment variable (falling back to legacy `CORIN_TOOLS_WORKER_BIN`);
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

fn is_builtin_worker(binary: &Path) -> bool {
    binary
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| {
            if cfg!(windows) {
                stem.eq_ignore_ascii_case("elfin-tools-worker")
            } else {
                stem == "elfin-tools-worker"
            }
        })
}

fn acquire_remote_workspace_lease(cfg: &mut ToolsPluginConfig) -> ToolsResult<WorkspaceSandbox> {
    let lease = crate::config::sandbox_from_config(cfg)?.registered(false)?;
    // The worker starts in the workspace, which may differ from the host's cwd.
    // Send the canonical directories the host actually admitted, including on restart.
    let pin = |path: &Path| {
        strip_windows_verbatim_prefix(path)
            .into_os_string()
            .into_string()
            .map_err(|_| ToolsError::Config("worker root cannot be represented in JSON".into()))
    };
    let pin_all = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|p| pin(p))
            .collect::<ToolsResult<Vec<_>>>()
    };
    cfg.workspace_root = Some(pin(lease.root())?);
    cfg.extra_read_roots = pin_all(lease.extra_read_roots())?;
    cfg.extra_write_roots = pin_all(lease.extra_write_roots())?;
    Ok(lease)
}

/// Host-side proxy exposing the exact `"tools@1"` service contract over a supervised T3 worker
/// subprocess (`engine@1` sees zero wire difference vs in-process [`crate::ToolsService`]).
pub struct RemoteToolsService {
    config: RwLock<ToolsPluginConfig>,
    config_update_lock: Mutex<()>,
    access_update: tokio::sync::Mutex<()>,
    // Drop the supervisor before releasing admission, even outside normal Fiber shutdown.
    supervisor: Arc<WorkerSupervisor>,
    lease: Arc<RwLock<Option<WorkspaceSandbox>>>,
    host_ctx: Option<Ctx>,
}

impl RemoteToolsService {
    pub fn config(&self) -> ToolsPluginConfig {
        self.config.read().clone()
    }

    /// Ordinary updates require queue acceptance. Changes to workspace admission
    /// also require confirmation from any live worker before retiring the old lease.
    pub fn apply_tools_config(&self, next: ToolsPluginConfig) -> ToolsResult<()> {
        let _guard = self.config_update_lock.lock();
        let _access = self
            .access_update
            .try_lock()
            .map_err(|_| ToolsError::Config("worker permission transition in progress".into()))?;
        self.commit_config(next)
    }

    pub fn update_tools_config<F>(&self, mutate: F) -> corin::core::Result<()>
    where
        F: FnOnce(&mut ToolsPluginConfig) -> corin::core::Result<()>,
    {
        let _guard = self.config_update_lock.lock();
        let _access = self
            .access_update
            .try_lock()
            .map_err(|_| ToolsError::Config("worker permission transition in progress".into()))?;
        let mut next = self.config();
        mutate(&mut next)?;
        // The access controller already obtained a Configure receipt before the
        // Fiber publishes its volatile values. Never enqueue a second Configure.
        if next != self.config() {
            self.commit_config(next)?;
        }
        Ok(())
    }

    /// Apply the access fields to a live worker before publishing the matching
    /// Fiber configuration. The owner must restore the previous values on *any*
    /// failure, including transport failures with an unknown outcome.
    pub async fn configure_access(
        &self,
        enable_write: bool,
        enable_shell: bool,
        host_full_access: bool,
    ) -> ToolsResult<ConfigureReceipt> {
        // Synchronous Fiber updates serialize with each other. They must never
        // block the runtime thread waiting for an in-flight worker receipt.
        let _guard = self.access_update.lock().await;
        let mut next = self.config();
        let changing_lease = next.host_full_access != host_full_access;
        next.enable_write = enable_write;
        next.enable_shell = enable_shell;
        next.host_full_access = host_full_access;
        validate_config(&next).map_err(|e| ToolsError::Config(e.join("; ")))?;
        let next_lease = changing_lease
            .then(|| acquire_remote_workspace_lease(&mut next))
            .transpose()?;
        let raw = serde_json::to_value(&next).map_err(|e| ToolsError::Protocol(e.to_string()))?;
        let cancel = corin::core::CancelToken::new();
        // A live-only Configure does not start an idle, lazy supervisor.
        self.supervisor
            .ensure_ready(&cancel)
            .await
            .map_err(|e| ToolsError::Io(e.message))?;
        let receipt = match self
            .supervisor
            .reconfigure_confirmed(raw, ConfigureOptions { require_live: true }, &cancel)
            .await
        {
            ConfigureOutcome::Applied(receipt) => receipt,
            ConfigureOutcome::Rejected { error, .. } | ConfigureOutcome::Unknown { error, .. } => {
                return Err(ToolsError::Io(error.message));
            }
            ConfigureOutcome::Queued { .. } | ConfigureOutcome::DesiredOnly { .. } => {
                return Err(ToolsError::Io(
                    "live worker did not confirm Configure".into(),
                ));
            }
        };
        self.publish_config(next, next_lease, Some(receipt))?;
        Ok(receipt)
    }

    /// Verify that the same live worker still has exactly this configuration.
    pub fn confirm_receipt(&self, receipt: ConfigureReceipt) -> ToolsResult<()> {
        self.supervisor
            .commit_if_exact(receipt, || ())
            .map_err(|e| ToolsError::Io(e.to_string()))
    }

    fn restore_worker_config(&self, current: &ToolsPluginConfig, error: &str) -> ToolsResult<()> {
        let raw = serde_json::to_value(current).map_err(|e| ToolsError::Protocol(e.to_string()))?;
        self.supervisor.reconfigure(raw).map_err(|rollback| {
            ToolsError::Io(format!(
                "{error}; restoring worker config failed: {}",
                rollback.message
            ))
        })
    }

    // Take both locks outside commit_if_exact. Swap instead of dropping file
    // handles inside the supervisor's memory-only callback.
    fn publish_config(
        &self,
        next: ToolsPluginConfig,
        mut next_lease: Option<WorkspaceSandbox>,
        receipt: Option<ConfigureReceipt>,
    ) -> ToolsResult<()> {
        let mut current = self.config.write();
        let mut lease = self.lease.write();
        if lease.is_none() {
            return Err(ToolsError::Io("worker supervisor is draining".into()));
        }
        let publish = || {
            *current = next;
            if next_lease.is_some() {
                std::mem::swap(&mut *lease, &mut next_lease);
            }
        };
        if let Some(receipt) = receipt {
            if let Err(error) = self.supervisor.commit_if_exact(receipt, publish) {
                // Corin records the restart config at ACK time. A dead worker
                // must not leave its uncommitted grants available to a successor.
                if next_lease.is_some() {
                    self.restore_worker_config(&current, &error.to_string())?;
                }
                return Err(ToolsError::Io(error.to_string()));
            }
        } else {
            publish();
        }
        Ok(())
    }

    /// Apply a full configuration update and wait for confirmation from any live
    /// worker before publishing the updated config and host workspace lease.
    pub async fn apply_tools_config_confirmed(
        &self,
        mut next: ToolsPluginConfig,
    ) -> ToolsResult<Option<ConfigureReceipt>> {
        let _guard = self.access_update.lock().await;
        let current = self.config();
        if next.workspace_root != current.workspace_root {
            return Err(ToolsError::Config(
                "workspace_root is immutable at runtime".into(),
            ));
        }
        validate_config(&next).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let changing_lease = next.host_full_access != current.host_full_access
            || next.extra_write_roots != current.extra_write_roots
            || next.extra_read_roots != current.extra_read_roots;
        let next_lease = changing_lease
            .then(|| acquire_remote_workspace_lease(&mut next))
            .transpose()?;
        let raw = serde_json::to_value(&next)
            .map_err(|e| ToolsError::Protocol(format!("failed to serialize tools config: {e}")))?;
        let cancel = corin::core::CancelToken::new();
        let outcome = self
            .supervisor
            .reconfigure_confirmed(raw, ConfigureOptions::default(), &cancel)
            .await;
        let receipt = match outcome {
            ConfigureOutcome::Applied(receipt) => Some(receipt),
            ConfigureOutcome::DesiredOnly { .. } => None,
            ConfigureOutcome::Rejected { error, .. } | ConfigureOutcome::Unknown { error, .. } => {
                if error.category == "transport" {
                    self.restore_worker_config(&current, &error.message)?;
                }
                return Err(ToolsError::Io(error.message));
            }
            ConfigureOutcome::Queued { .. } => {
                return Err(ToolsError::Io(
                    "live worker did not confirm Configure".into(),
                ));
            }
        };
        self.publish_config(next, next_lease, receipt)?;
        Ok(receipt)
    }

    // Both callers serialize the entire read/modify/publish operation.
    fn commit_config(&self, mut next: ToolsPluginConfig) -> ToolsResult<()> {
        let current = self.config();
        if next.workspace_root != current.workspace_root {
            return Err(ToolsError::Config(
                "workspace_root is immutable at runtime".into(),
            ));
        }
        validate_config(&next).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let changing_lease = next.host_full_access != current.host_full_access
            || next.extra_write_roots != current.extra_write_roots
            || next.extra_read_roots != current.extra_read_roots;
        let next_lease = changing_lease
            .then(|| acquire_remote_workspace_lease(&mut next))
            .transpose()?;
        let raw = serde_json::to_value(&next)
            .map_err(|e| ToolsError::Protocol(format!("failed to serialize tools config: {e}")))?;
        if let Err(err) = self.supervisor.reconfigure(raw) {
            // A broken writer can retain the candidate for restart.
            if err.category == "transport" {
                self.restore_worker_config(&current, &err.message)?;
            }
            return Err(ToolsError::Io(err.message));
        }
        self.publish_config(next, next_lease, None)
    }

    pub fn worker_pid(&self) -> Option<u32> {
        self.supervisor.current_worker_pid()
    }

    pub fn is_tripped(&self) -> bool {
        self.supervisor.is_tripped()
    }

    pub fn effective_sandbox_capabilities(&self) -> Option<SandboxCapabilities> {
        self.supervisor.effective_sandbox_capabilities()
    }

    pub async fn shutdown(&self) {
        self.supervisor.shutdown().await;
    }
}

#[corin::service_impl]
impl ToolsContract for RemoteToolsService {
    async fn release_session(
        &self,
        call_ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<(), ErrorPayload> {
        self.supervisor
            .forward(
                &call_ctx,
                "release_session",
                serde_json::json!({"session_id":session_id}),
                None,
            )
            .await
            .map(|_| ())
            .map_err(|e| e.to_corin_payload())
    }

    async fn list(
        &self,
        call_ctx: CallContext,
    ) -> std::result::Result<Vec<ToolSpec>, ErrorPayload> {
        let raw = self
            .supervisor
            .forward(&call_ctx, "list", serde_json::json!({}), None)
            .await
            .map_err(|e| e.to_corin_payload())?;
        let mut specs: Vec<ToolSpec> = serde_json::from_value(raw).map_err(|e| {
            protocol_payload(
                format!("remote tools@1::list returned invalid ToolSpec list: {e}"),
                "unknown",
                "unknown",
            )
        })?;
        // Never let an isolated T3 worker spoof the host-governed `skill` tool or `skills` source
        // annotation (prevents fake `ToolResultDetails::SkillLoaded` receipt injection).
        specs.retain(|s| {
            s.definition.name != "skill" && s.annotations.source.as_deref() != Some("skills")
        });
        if self
            .host_ctx
            .as_ref()
            .is_some_and(|ctx| ctx.get(SESSION_SERVICE_KEY).is_some())
            && !specs.iter().any(|s| s.definition.name == "read_artifact")
        {
            specs.push(read_artifact_spec());
            specs.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
        }
        Ok(specs)
    }

    async fn execute(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> std::result::Result<ToolExecutionOutput, ErrorPayload> {
        if req.name == "read_artifact" {
            if let Some(ctx) = self.host_ctx.as_ref() {
                return match exec_read_artifact_with_ctx(ctx, req, call_ctx.cancel().clone()).await
                {
                    crate::error::ToolExecOutcome::Completed(out) => Ok(out),
                    crate::error::ToolExecOutcome::Cancelled { certainty, message } => {
                        Err(cancel_payload(message, certainty))
                    }
                };
            }
        }
        let args = serde_json::to_value(&req).map_err(|e| {
            protocol_payload(
                format!("failed to serialize tools@1::execute request: {e}"),
                "not_executed",
                "never",
            )
        })?;
        let raw = self
            .supervisor
            .forward(&call_ctx, "execute", args, req.timeout_ms)
            .await
            .map_err(|e| e.to_corin_payload())?;
        serde_json::from_value(raw).map_err(|e| {
            protocol_payload(
                format!("remote tools@1::execute returned invalid ToolExecutionOutput: {e}"),
                "unknown",
                "unknown",
            )
        })
    }

    async fn execute_stream(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload> {
        if req.name == "read_artifact" {
            if let Some(ctx) = self.host_ctx.as_ref() {
                return match exec_read_artifact_with_ctx(ctx, req, call_ctx.cancel().clone()).await
                {
                    crate::error::ToolExecOutcome::Completed(out) => {
                        send_final_stream_frame(&sink, out, "not_executed", "never")
                            .await
                            .map_err(|e| *e)
                    }
                    crate::error::ToolExecOutcome::Cancelled { certainty, message } => {
                        let payload = cancel_payload(message, certainty);
                        let _ = sink.fail_after_drain_payload(payload.clone());
                        Err(payload)
                    }
                };
            }
        }
        let args = serde_json::to_value(&req).map_err(|e| {
            protocol_payload(
                format!("failed to serialize tools@1::execute_stream request: {e}"),
                "not_executed",
                "never",
            )
        })?;
        self.supervisor
            .forward_stream(
                &call_ctx,
                "execute_stream",
                args,
                sink,
                corin_process::supervisor::ForwardStream {
                    limit_ms: req.timeout_ms,
                    output_schema: None,
                    window: TOOLS_STREAM_WINDOW,
                },
            )
            .await
            .map_err(|e| e.to_corin_payload())
    }
}

/// Out-of-process T3 Corin plugin mounting [`RemoteToolsService`] on service key `"tools@1"`.
///
/// Provides fault-domain isolation, OS Job Object resource caps, and credential isolation (the
/// worker starts with a cleared allowlisted environment so provider API keys never enter its
/// address space). Optional [`SandboxPolicy`] / [`ProcessLauncher`] settings enable explicit
/// fail-closed OS execution boundaries when supported.
pub struct RemoteToolsPlugin {
    launcher: Option<Arc<dyn ProcessLauncher>>,
    mounted: corin::Mounted<RemoteToolsService>,
}

impl Default for RemoteToolsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteToolsPlugin {
    pub fn new() -> Self {
        Self {
            launcher: None,
            mounted: Default::default(),
        }
    }

    pub fn with_launcher(mut self, launcher: Arc<dyn ProcessLauncher>) -> Self {
        self.launcher = Some(launcher);
        self
    }

    /// Host-side control-plane handle to the currently mounted [`RemoteToolsService`].
    pub fn service(&self) -> Option<Arc<RemoteToolsService>> {
        self.mounted.current()
    }

    /// Read the live `enable_shell` setting of the currently mounted [`RemoteToolsService`].
    pub fn enable_shell(&self) -> Option<bool> {
        self.mounted.current().map(|s| s.config().enable_shell)
    }
}

impl Plugin for RemoteToolsPlugin {
    fn name(&self) -> &str {
        "elfin-tools-remote"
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
            "active_process_limit": { "type": ["integer", "null"], "minimum": 1 },
            "sandbox_enforcement": { "type": ["string", "null"], "enum": ["advisory", "strict", null] },
            "sandbox_deny_privilege_escalation": { "type": "boolean" },
            "sandbox_deny_ui_access": { "type": "boolean" },
            "sandbox_deny_network": { "type": "boolean" },
            "sandbox_writable_paths": { "type": "array", "items": { "type": "string", "minLength": 1 } },
            "worker_inherit_all_env": { "type": "boolean" }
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

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self
            .service()
            .ok_or_else(|| -> corin::core::Error { "elfin-tools-remote is not mounted".into() })?;
        svc.update_tools_config(|cfg| apply_volatile_tools_config(cfg, values))
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        let parsed: RemoteToolsConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_remote_config(&parsed).map_err(|issues| ValidationError { issues })?;
        elfin_contracts::config::resolved(&parsed)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        Self::apply_inner(ctx, config, self.launcher.clone(), self.mounted.clone())
    }
}

/// Build and fiber-attach a [`RemoteToolsService`] from a validated [`RemoteToolsConfig`].
///
/// Shared by [`RemoteToolsPlugin`] and [`crate::CompositeToolsPlugin`] so `--isolate-tools` can
/// compose cleanly with MCP delegates while preserving identical worker supervision and disposal.
pub(crate) async fn build_remote_tools_service(
    ctx: &Ctx,
    parsed: RemoteToolsConfig,
    custom_launcher: Option<Arc<dyn ProcessLauncher>>,
) -> corin::core::Result<Arc<RemoteToolsService>> {
    if let Err(issues) = validate_remote_config(&parsed) {
        return Err(format!("invalid elfin-tools-remote config: {}", issues.join("; ")).into());
    }

    let mut tools_cfg = parsed.tools.clone();
    let lease = acquire_remote_workspace_lease(&mut tools_cfg)?;
    let worker_bin = resolve_worker_binary(parsed.worker_path.as_deref())?;
    let builtin = is_builtin_worker(&worker_bin);

    let sandbox_policy = parsed.sandbox_policy();
    let mut spec = WorkerSpec::new(
        worker_bin,
        lease.root().to_path_buf(),
        tools_cfg.shell_env_allowlist.clone(),
    );
    spec.protocol_version = WIRE_PROTOCOL_VERSION.to_string();
    spec.error_codes = tools_wire_error_codes();
    let has_max_frame_flag = parsed
        .worker_args
        .iter()
        .any(|a| a == "--max-frame-bytes" || a.starts_with("--max-frame-bytes="));
    spec.args = parsed.worker_args;
    if !has_max_frame_flag
        && (spec.args.is_empty() || parsed.max_frame_bytes != DEFAULT_MAX_FRAME_BYTES)
    {
        spec.args.push("--max-frame-bytes".to_string());
        spec.args.push(parsed.max_frame_bytes.to_string());
    }
    if builtin {
        spec.args.push(HOST_MANAGED_LEASE_FLAG.to_string());
    }
    spec.inherit_all_env = parsed.worker_inherit_all_env;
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
    spec.sandbox = sandbox_policy;
    if let Some(launcher) = custom_launcher {
        spec.launcher = Some(launcher);
    }

    let initial_val = serde_json::to_value(&tools_cfg)
        .map_err(|e| -> corin::core::Error { format!("serialize tools config: {e}").into() })?;
    let supervisor = WorkerSupervisor::with_required_capabilities(
        spec,
        initial_val,
        vec!["release_session".into(), SCOPE_CAPABILITY.into()],
    );
    // Fiber disposes effects in reverse order. Release only after the supervisor
    // has shut down, even when a caller retains a control-plane service handle.
    let lease = Arc::new(RwLock::new(Some(lease)));
    let cleanup = Arc::clone(&lease);
    ctx.try_effect(move |_| {
        Disposable::sync(move || {
            cleanup.write().take();
        })
    })?;
    supervisor.attach_to_fiber(ctx)?;

    if parsed.eager_start {
        // The handshake timeout alone does not bound OS sandbox preparation.
        let cancel = ctx.generation_cancel_token().child();
        match tokio::time::timeout(Duration::from_secs(120), supervisor.ensure_ready(&cancel)).await
        {
            Ok(result) => result.map_err(|e| e.to_corin_error())?,
            Err(_) => {
                cancel.cancel();
                return Err("tools worker startup timed out after 120s".into());
            }
        }
    }

    Ok(Arc::new(RemoteToolsService {
        config: RwLock::new(tools_cfg),
        config_update_lock: Mutex::new(()),
        access_update: tokio::sync::Mutex::new(()),
        supervisor,
        lease,
        host_ctx: None,
    }))
}

impl RemoteToolsPlugin {
    fn apply_inner(
        ctx: Ctx,
        config: Config,
        custom_launcher: Option<Arc<dyn ProcessLauncher>>,
        mounted: corin::Mounted<RemoteToolsService>,
    ) -> BoxFuture<corin::core::Result<()>> {
        Box::pin(async move {
            let parsed: RemoteToolsConfig = if config.is_null() {
                RemoteToolsConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-tools-remote config: {e}").into()
                })?
            };
            let mut raw_service = build_remote_tools_service(&ctx, parsed, custom_launcher).await?;
            if let Some(svc) = Arc::get_mut(&mut raw_service) {
                svc.host_ctx = Some(ctx.clone());
            }
            let service = raw_service;
            ToolsContractService::provide(&ctx, Arc::clone(&service))?;
            mounted.publish(&ctx, service)?;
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
        assert_eq!(LEGACY_ENV_WORKER_BIN, "CORIN_TOOLS_WORKER_BIN");
    }
}
