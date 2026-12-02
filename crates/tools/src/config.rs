use crate::error::{ToolsError, ToolsResult};
use cordis_agent_ir::MAX_SAFE_TIMEOUT_MS;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_MAX_READ_LINES: usize = 500;
pub const DEFAULT_MAX_SEARCH_RESULTS: usize = 100;
pub const DEFAULT_SHELL_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_SHELL_OUTPUT_BYTES: usize = 64 * 1024;

fn default_true() -> bool {
    true
}

pub fn default_shell_env_allowlist() -> Vec<String> {
    [
        "PATH",
        "PATHEXT",
        "SystemRoot",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "USER",
        "USERNAME",
        "SHELL",
        "OS",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
        "COLORTERM",
        "NO_COLOR",
        "RUST_BACKTRACE",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolsPluginConfig {
    /// Root directory of workspace path confinement. Defaults to `std::env::current_dir()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    /// Whether the `shell` tool is registered and callable (default: `true`).
    pub enable_shell: bool,
    /// Whether write tools (`edit_file`) are registered and callable (default: `true`).
    pub enable_write: bool,
    /// Require an existing file to be read via `read_file` before `edit_file` can modify it,
    /// and reject edits if the file was modified externally since it was last read (default: `true`).
    #[serde(default = "default_true")]
    pub require_read_before_edit: bool,
    /// Respect `.gitignore` rules during recursive `search_files` walks (default: `true`).
    #[serde(default = "default_true")]
    pub respect_gitignore: bool,
    /// Inherit the entire parent process environment in `shell` (unsafe; default: `false`).
    /// When `false`, `shell` clears the environment and only forwards safe allowlisted variables.
    #[serde(default)]
    pub shell_inherit_all_env: bool,
    /// Environment variable names forwarded to `shell` when `shell_inherit_all_env` is `false`.
    /// Sensitive names containing `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, etc. are always stripped
    /// in allowlist mode.
    #[serde(default = "default_shell_env_allowlist")]
    pub shell_env_allowlist: Vec<String>,
    /// Maximum file size in bytes readable by `read_file` and `search_files` (default: 2 MiB).
    pub max_file_bytes: usize,
    /// Maximum lines returned by a single `read_file` call (default: 500).
    pub max_read_lines: usize,
    /// Maximum hits returned by a single `search_files` call (default: 100).
    pub max_search_results: usize,
    /// Default timeout in milliseconds for `shell` commands when request `timeout_ms` is unset.
    pub default_shell_timeout_ms: u64,
    /// Maximum captured bytes per stream (`stdout` / `stderr`) from `shell` commands.
    pub max_shell_output_bytes: usize,
    /// Directory names skipped during recursive `search_files` walks.
    pub ignore_dirs: Vec<String>,
}

impl Default for ToolsPluginConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            enable_shell: true,
            enable_write: true,
            require_read_before_edit: true,
            respect_gitignore: true,
            shell_inherit_all_env: false,
            shell_env_allowlist: default_shell_env_allowlist(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_read_lines: DEFAULT_MAX_READ_LINES,
            max_search_results: DEFAULT_MAX_SEARCH_RESULTS,
            default_shell_timeout_ms: DEFAULT_SHELL_TIMEOUT_MS,
            max_shell_output_bytes: DEFAULT_MAX_SHELL_OUTPUT_BYTES,
            ignore_dirs: vec![
                ".git".to_string(),
                "target".to_string(),
                "node_modules".to_string(),
            ],
        }
    }
}

impl ToolsPluginConfig {
    pub fn with_workspace_root(mut self, root: impl Into<String>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    pub(crate) fn resolve_workspace_root(&self) -> ToolsResult<PathBuf> {
        let raw = match self.workspace_root.as_deref() {
            Some(p) => PathBuf::from(p),
            None => std::env::current_dir().map_err(|e| {
                ToolsError::Config(format!("failed to resolve current working directory: {e}"))
            })?,
        };
        let canonical = std::fs::canonicalize(&raw).map_err(|e| {
            ToolsError::Config(format!(
                "workspace_root `{}` is not an accessible directory: {e}",
                raw.display()
            ))
        })?;
        if !canonical.is_dir() {
            return Err(ToolsError::Config(format!(
                "workspace_root `{}` is not a directory",
                raw.display()
            )));
        }
        Ok(canonical)
    }
}

pub fn validate_config(cfg: &ToolsPluginConfig) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if let Some(root) = cfg.workspace_root.as_deref() {
        if root.trim().is_empty() {
            issues.push("workspace_root must be non-empty when set".to_string());
        } else if root.contains('\0') {
            issues.push("workspace_root must not contain NUL bytes".to_string());
        } else {
            let path = PathBuf::from(root);
            if !path.is_dir() {
                issues.push(format!(
                    "workspace_root `{root}` does not exist or is not a directory"
                ));
            }
        }
    }
    if cfg.max_file_bytes < 1024 {
        issues.push("max_file_bytes must be >= 1024".to_string());
    }
    if cfg.max_read_lines == 0 {
        issues.push("max_read_lines must be >= 1".to_string());
    }
    if cfg.max_search_results == 0 {
        issues.push("max_search_results must be >= 1".to_string());
    }
    if cfg.default_shell_timeout_ms == 0 || cfg.default_shell_timeout_ms > MAX_SAFE_TIMEOUT_MS {
        issues.push(format!(
            "default_shell_timeout_ms must be between 1 and {MAX_SAFE_TIMEOUT_MS}"
        ));
    }
    if cfg.max_shell_output_bytes < 1024 {
        issues.push("max_shell_output_bytes must be >= 1024".to_string());
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}
