//! MCP process configuration and admission. No protocol or session state.
use corin_process::{
    apply_filtered_env, default_safe_env_allowlist, JobLimits, ManagedChild,
    DEFAULT_MAX_FRAME_BYTES, MAX_ALLOWED_FRAME_BYTES,
};
use elfin_ir::MAX_SAFE_TIMEOUT_MS;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
};
pub const DEFAULT_MCP_STARTUP_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_MCP_REQUEST_TIMEOUT_MS: u64 = 30_000;

fn default_startup_timeout_ms() -> u64 {
    DEFAULT_MCP_STARTUP_TIMEOUT_MS
}

fn default_request_timeout_ms() -> u64 {
    DEFAULT_MCP_REQUEST_TIMEOUT_MS
}

fn default_max_frame_bytes() -> usize {
    DEFAULT_MAX_FRAME_BYTES
}

fn default_mcp_env_allowlist() -> Vec<String> {
    let mut list = default_safe_env_allowlist();
    if !list.iter().any(|v| v.eq_ignore_ascii_case("SystemDrive")) {
        list.push("SystemDrive".to_string());
    }
    list
}

/// Configuration for a single stdio MCP server subprocess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpServerConfig {
    /// Logical server name used as `<name>__<tool>` namespace prefix (`[A-Za-z0-9_-]+`).
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub inherit_all_env: bool,
    #[serde(default = "default_mcp_env_allowlist")]
    pub env_allowlist: Vec<String>,
    #[serde(default = "default_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_memory_limit_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_process_limit: Option<u32>,
    /// When `false` (default), every MCP tool is conservatively marked `read_only = false`
    /// even if the server sets `annotations.readOnlyHint = true`.
    #[serde(default)]
    pub trust_read_only_annotations: bool,
    /// Optional path to persist anti-rug-pull tool schema pins across restarts (e.g.
    /// `~/.elfin/mcp_pins.json`). Must be absolute and strictly outside `workspace_root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_store_path: Option<String>,
    /// Optional workspace root used to verify that `pin_store_path` stays outside the untrusted
    /// workspace tree (host-state isolation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            command: String::new(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            inherit_all_env: false,
            env_allowlist: default_mcp_env_allowlist(),
            startup_timeout_ms: DEFAULT_MCP_STARTUP_TIMEOUT_MS,
            request_timeout_ms: DEFAULT_MCP_REQUEST_TIMEOUT_MS,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            job_memory_limit_bytes: None,
            active_process_limit: None,
            trust_read_only_annotations: false,
            pin_store_path: None,
            workspace_root: None,
        }
    }
}

/// Validate a configured MCP schema `pin_store_path`: must be non-empty, NUL-free, strictly
/// absolute, resolvable without symlink loops, and strictly outside `workspace_root` (when set).
pub fn validate_mcp_pin_store_path(
    raw_pin_path: &str,
    workspace_root: Option<&Path>,
) -> std::result::Result<(), String> {
    let trimmed = raw_pin_path.trim();
    if trimmed.is_empty() {
        return Err("pin_store_path must be non-empty when set".to_string());
    }
    if trimmed.contains('\0') {
        return Err("pin_store_path must not contain NUL bytes".to_string());
    }
    let pin_path = Path::new(trimmed);
    if !pin_path.is_absolute() {
        return Err(format!(
            "pin_store_path `{trimmed}` must be an absolute host-state path outside the workspace"
        ));
    }
    if elfin_fs::resolve_path_with_ancestors(pin_path, elfin_fs::DEFAULT_MAX_SYMLINK_HOPS).is_none()
    {
        return Err(format!(
            "pin_store_path `{trimmed}` could not be resolved safely (fail-closed)"
        ));
    }
    if let Some(ws) = workspace_root.filter(|p| !p.as_os_str().is_empty()) {
        elfin_fs::ensure_path_strictly_outside_root(ws, pin_path).map_err(|reason| {
            format!(
                "pin_store_path `{trimmed}` must not reside inside workspace root `{}` ({reason})",
                ws.display()
            )
        })?;
    }
    Ok(())
}

pub fn validate_mcp_server_config(cfg: &McpServerConfig) -> std::result::Result<(), Vec<String>> {
    validate_mcp_server_config_with_workspace(cfg, cfg.workspace_root.as_deref().map(Path::new))
}

pub fn validate_mcp_server_config_with_workspace(
    cfg: &McpServerConfig,
    workspace_root: Option<&Path>,
) -> std::result::Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if cfg.name.trim().is_empty() {
        issues.push("mcp server `name` must be non-empty".to_string());
    } else if cfg.name.contains("__") {
        issues.push(format!(
            "mcp server `name` (`{}`) must not contain `__` (reserved tool namespace separator)",
            cfg.name
        ));
    } else if !cfg
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        issues.push(format!(
            "mcp server `name` (`{}`) may only contain ASCII letters, digits, `-`, and `_`",
            cfg.name
        ));
    }
    if cfg.command.trim().is_empty() {
        issues.push(format!(
            "mcp server `{}` `command` must be non-empty",
            cfg.name
        ));
    }
    if cfg.startup_timeout_ms == 0 || cfg.startup_timeout_ms > MAX_SAFE_TIMEOUT_MS {
        issues.push(format!(
            "mcp server `{}` startup_timeout_ms must be in 1..={MAX_SAFE_TIMEOUT_MS}",
            cfg.name
        ));
    }
    if cfg.request_timeout_ms == 0 || cfg.request_timeout_ms > MAX_SAFE_TIMEOUT_MS {
        issues.push(format!(
            "mcp server `{}` request_timeout_ms must be in 1..={MAX_SAFE_TIMEOUT_MS}",
            cfg.name
        ));
    }
    if cfg.max_frame_bytes < 1024 || cfg.max_frame_bytes > MAX_ALLOWED_FRAME_BYTES {
        issues.push(format!(
            "mcp server `{}` max_frame_bytes must be in 1024..={MAX_ALLOWED_FRAME_BYTES}",
            cfg.name
        ));
    }
    if let Some(pin_path) = cfg.pin_store_path.as_deref() {
        let effective_ws = workspace_root
            .or_else(|| cfg.workspace_root.as_deref().map(Path::new))
            .or_else(|| {
                cfg.cwd
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(Path::new)
            });
        if let Err(msg) = validate_mcp_pin_store_path(pin_path, effective_ws) {
            issues.push(format!("mcp server `{}` {msg}", cfg.name));
        } else if let (Some(ws), Some(cfg_ws)) =
            (workspace_root, cfg.workspace_root.as_deref().map(Path::new))
        {
            if ws != cfg_ws {
                if let Err(msg) = validate_mcp_pin_store_path(pin_path, Some(cfg_ws)) {
                    issues.push(format!("mcp server `{}` {msg}", cfg.name));
                }
            }
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

#[derive(Clone)]
pub(super) struct McpExecution {
    pub(super) launcher: Arc<dyn corin_process::ProcessLauncher>,
    pub(super) policy: corin_process::SandboxPolicy,
}
impl Default for McpExecution {
    fn default() -> Self {
        Self {
            launcher: Arc::new(corin_process::DefaultProcessLauncher),
            policy: Default::default(),
        }
    }
}

pub(super) fn spawn_mcp_child(
    cfg: &McpServerConfig,
    execution: &McpExecution,
) -> std::io::Result<ManagedChild> {
    let mut cmd = Command::new(&cfg.command);
    cmd.args(&cfg.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = cfg.cwd.as_deref() {
        cmd.current_dir(cwd);
    }
    apply_filtered_env(&mut cmd, cfg.inherit_all_env, &cfg.env_allowlist);
    for (k, v) in &cfg.env {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let limits = JobLimits {
        job_memory_limit_bytes: cfg.job_memory_limit_bytes,
        active_process_limit: cfg.active_process_limit,
    };
    corin_process::sandbox::launch_managed(
        &mut cmd,
        execution.launcher.as_ref(),
        &execution.policy,
        limits,
    )
    .map(|(child, _)| child)
}
