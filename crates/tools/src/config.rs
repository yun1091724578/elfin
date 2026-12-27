use crate::error::{ToolsError, ToolsResult};
use crate::sandbox::WorkspaceSandbox;
use elfin_ir::MAX_SAFE_TIMEOUT_MS;
pub use elfin_ir::WORKER_BINARY_NAME;

/// Build the same canonical path policy on the host and in the worker.
/// Cross-process admission is a separate, host-only step for remote tools.
pub(crate) fn sandbox_from_config(cfg: &ToolsPluginConfig) -> ToolsResult<WorkspaceSandbox> {
    Ok(WorkspaceSandbox::with_roots(
        cfg.resolve_workspace_root()?,
        &cfg.extra_read_roots,
        &cfg.extra_write_roots,
        cfg.host_full_access,
    )?
    .with_extra_deny_paths(cfg.extra_deny_paths.clone()))
}
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::Command;

pub const DEFAULT_MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_MAX_READ_LINES: usize = 500;
pub const DEFAULT_MAX_SEARCH_RESULTS: usize = 100;
pub const DEFAULT_SHELL_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_SHELL_TIMEOUT_MS: u64 = 180_000;
pub const DEFAULT_MAX_SHELL_OUTPUT_BYTES: usize = 64 * 1024;

fn default_true() -> bool {
    true
}

pub fn default_shell_env_allowlist() -> Vec<String> {
    [
        "PATH",
        "PATHEXT",
        "SystemDrive",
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
        "RUST_LOG",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "CARGO_TARGET_DIR",
        "CORIN_CACHE_BASE",
        "RUSTFLAGS",
        "NODE_PATH",
        "NPM_CONFIG_CACHE",
        "PNPM_HOME",
        "NVM_HOME",
        "NVM_SYMLINK",
        "NVM_DIR",
        "FNM_DIR",
        "VOLTA_HOME",
        "NODE_NO_WARNINGS",
        "GOPATH",
        "GOMODCACHE",
        "GOROOT",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "UV_CACHE_DIR",
        "PIP_CACHE_DIR",
        "PYTHONUTF8",
        "PYENV_ROOT",
        "JAVA_HOME",
        "DOTNET_ROOT",
        "VCPKG_ROOT",
        "MSYS",
        "MINGW_PREFIX",
        "CC",
        "CXX",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolsPluginConfig {
    /// Root directory of workspace path confinement (explicitly required; fails closed if unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    /// Additional read-only directories accessible to `read_file`, `read_image`, `list_dir`, and
    /// `search_files` (never writable, deletable, or usable as `shell` `cwd`).
    #[serde(default)]
    pub extra_read_roots: Vec<String>,
    /// Additional writable directories accessible to file tools and `shell` `cwd` (e.g. build
    /// caches like `E:\corin-cache` or trusted sibling repositories).
    #[serde(default)]
    pub extra_write_roots: Vec<String>,
    /// When `true` (Full Access mode), allows non-sensitive host paths outside `workspace_root`
    /// in file tools and `shell` `cwd`, and forwards non-secret proxy env vars.
    #[serde(default)]
    pub host_full_access: bool,
    /// Additional sensitive-path glob/prefix rules denied by [`crate::WorkspaceSandbox`] and
    /// `search_files` alongside built-in sensitive paths (`.env`, `.git`, `.ssh`, `.aws`, `.gnupg`, `.netrc`).
    #[serde(default)]
    pub extra_deny_paths: Vec<String>,
    /// Whether the `shell` tool is registered and callable (default: `false`; explicit opt-in).
    pub enable_shell: bool,
    /// Host-declared starting revision for tasks explicitly requesting a commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_base: Option<String>,
    /// Whether write tools (`edit_file`) are registered and callable (default: `true`).
    pub enable_write: bool,
    /// Report directory-local instructions when their scope is first accessed.
    pub project_instructions: bool,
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
    /// Environment variable names or trailing-`*` prefixes (for example `"ELFIN_BROKER_*"`)
    /// forwarded to `shell` when `shell_inherit_all_env` is `false`. Hard-secret names containing
    /// `SECRET`, `PASSWORD`, `API_KEY`, `ACCESS_TOKEN`, etc. remain blocked in allowlist mode
    /// (host-injected `ELFIN_BROKER_*` placeholder/URL vars are exempt when explicitly allowlisted).
    #[serde(default = "default_shell_env_allowlist")]
    pub shell_env_allowlist: Vec<String>,
    /// Additional per-call `shell`/`proc_start` `env` override keys permitted beyond the built-in
    /// safe positive allowlist (`NO_COLOR`, `TERM`, `LANG`, `LC_*`, `TZ`, `RUST_LOG`,
    /// `RUST_BACKTRACE`, `FORCE_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`). Dynamic loader variables
    /// (`LD_*`, `DYLD_*`) remain hard-blocked even if listed here.
    #[serde(default)]
    pub shell_env_override_allowlist: Vec<String>,
    /// Maximum file size in bytes readable by `read_file` and `search_files` (default: 2 MiB).
    pub max_file_bytes: usize,
    /// Maximum lines returned by a single `read_file` call (default: 500).
    pub max_read_lines: usize,
    /// Maximum hits returned by a single `search_files` call (default: 100).
    pub max_search_results: usize,
    /// Default timeout in milliseconds for `shell` commands when request `timeout_ms` is unset.
    pub default_shell_timeout_ms: u64,
    /// Maximum timeout in milliseconds allowed when a `shell` call specifies `timeout_ms`.
    pub max_shell_timeout_ms: u64,
    /// Maximum captured bytes per stream (`stdout` / `stderr`) from `shell` commands.
    pub max_shell_output_bytes: usize,
    /// Directory names skipped during recursive `search_files` walks.
    pub ignore_dirs: Vec<String>,
    /// Optional explicit shell executable (`"cmd"`, `"pwsh"`, `"powershell"`, `"sh"`, `"bash"`).
    /// When `None` (default), uses `cmd.exe` on Windows and `sh` on Unix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_program: Option<String>,
}

impl Default for ToolsPluginConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            extra_read_roots: Vec::new(),
            extra_write_roots: Vec::new(),
            host_full_access: false,
            extra_deny_paths: Vec::new(),
            enable_shell: false,
            commit_base: None,
            enable_write: true,
            project_instructions: false,
            require_read_before_edit: true,
            respect_gitignore: true,
            shell_inherit_all_env: false,
            shell_env_allowlist: default_shell_env_allowlist(),
            shell_env_override_allowlist: Vec::new(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_read_lines: DEFAULT_MAX_READ_LINES,
            max_search_results: DEFAULT_MAX_SEARCH_RESULTS,
            default_shell_timeout_ms: DEFAULT_SHELL_TIMEOUT_MS,
            max_shell_timeout_ms: DEFAULT_MAX_SHELL_TIMEOUT_MS,
            max_shell_output_bytes: DEFAULT_MAX_SHELL_OUTPUT_BYTES,
            ignore_dirs: vec![
                ".git".to_string(),
                "target".to_string(),
                "node_modules".to_string(),
            ],
            shell_program: None,
        }
    }
}

impl ToolsPluginConfig {
    /// Recommended outer engine/RPC per-tool timeout that gives bounded `shell` / `proc_poll`
    /// calls headroom above `max_shell_timeout_ms` to drain output and return cleanly rather than
    /// aborting at the RPC layer as `[TOOL_OUTCOME_UNKNOWN]`.
    pub fn recommended_engine_tool_timeout_ms(&self) -> u64 {
        self.max_shell_timeout_ms
            .saturating_add(5_000)
            .min(MAX_SAFE_TIMEOUT_MS)
    }

    pub fn with_workspace_root(mut self, root: impl Into<String>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    pub fn with_extra_read_roots(mut self, roots: Vec<String>) -> Self {
        self.extra_read_roots = roots;
        self
    }

    pub fn with_extra_write_roots(mut self, roots: Vec<String>) -> Self {
        self.extra_write_roots = roots;
        self
    }

    pub fn with_host_full_access(mut self, enabled: bool) -> Self {
        self.host_full_access = enabled;
        self
    }

    pub fn with_shell(mut self, enabled: bool) -> Self {
        self.enable_shell = enabled;
        self
    }

    pub fn with_write(mut self, enabled: bool) -> Self {
        self.enable_write = enabled;
        self
    }

    pub(crate) fn resolve_workspace_root(&self) -> ToolsResult<PathBuf> {
        let raw = match self.workspace_root.as_deref() {
            Some(p) => PathBuf::from(p),
            None => {
                return Err(ToolsError::Config(
                    "workspace_root must be explicitly specified (no implicit current_dir fallback)"
                        .to_string(),
                ));
            }
        };
        let canonical = crate::sandbox::canonicalize(&raw).map_err(|e| {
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

pub(crate) fn is_git_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_config(cfg: &ToolsPluginConfig) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if cfg
        .commit_base
        .as_deref()
        .is_some_and(|base| !is_git_oid(base))
    {
        issues.push("commit_base must be a full Git commit hash".into());
    }
    match cfg.workspace_root.as_deref() {
        None => {
            issues.push(
                "workspace_root must be explicitly specified (no implicit current_dir fallback)"
                    .to_string(),
            );
        }
        Some(root) => {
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
    }
    if cfg.extra_read_roots.len() > crate::sandbox::MAX_EXTRA_READ_ROOTS {
        issues.push(format!(
            "extra_read_roots has {} entries, exceeding maximum of {}",
            cfg.extra_read_roots.len(),
            crate::sandbox::MAX_EXTRA_READ_ROOTS
        ));
    }
    for extra in &cfg.extra_read_roots {
        if extra.trim().is_empty() {
            issues.push("extra_read_roots entries must be non-empty".to_string());
        } else if extra.contains('\0') {
            issues.push("extra_read_roots entries must not contain NUL bytes".to_string());
        } else if !PathBuf::from(extra).is_dir() {
            issues.push(format!(
                "extra_read_root `{extra}` does not exist or is not a directory"
            ));
        }
    }
    if cfg.extra_write_roots.len() > crate::sandbox::MAX_EXTRA_READ_ROOTS {
        issues.push(format!(
            "extra_write_roots has {} entries, exceeding maximum of {}",
            cfg.extra_write_roots.len(),
            crate::sandbox::MAX_EXTRA_READ_ROOTS
        ));
    }
    for extra in &cfg.extra_write_roots {
        if extra.trim().is_empty() {
            issues.push("extra_write_roots entries must be non-empty".to_string());
        } else if extra.contains('\0') {
            issues.push("extra_write_roots entries must not contain NUL bytes".to_string());
        } else if !PathBuf::from(extra).is_dir() {
            issues.push(format!(
                "extra_write_root `{extra}` does not exist or is not a directory"
            ));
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
    if cfg.max_shell_timeout_ms == 0 || cfg.max_shell_timeout_ms > MAX_SAFE_TIMEOUT_MS {
        issues.push(format!(
            "max_shell_timeout_ms must be between 1 and {MAX_SAFE_TIMEOUT_MS}"
        ));
    }
    if cfg.default_shell_timeout_ms > cfg.max_shell_timeout_ms {
        issues.push("default_shell_timeout_ms must be <= max_shell_timeout_ms".to_string());
    }
    if cfg.max_shell_output_bytes < 1024 {
        issues.push("max_shell_output_bytes must be >= 1024".to_string());
    }
    if let Some(prog) = cfg.shell_program.as_deref() {
        let lower = prog.trim().to_ascii_lowercase();
        if !matches!(
            lower.as_str(),
            "cmd" | "pwsh" | "powershell" | "sh" | "bash"
        ) {
            issues.push(format!(
                "shell_program `{prog}` must be one of `cmd`, `pwsh`, `powershell`, `sh`, `bash`"
            ));
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

/// Canonical list of hot-reloadable (`volatile_paths`) fields shared by both in-process
/// [`crate::ToolsPlugin`] and out-of-process [`crate::RemoteToolsPlugin`].
pub(crate) const TOOLS_VOLATILE_PATHS: &[&str] = &[
    "enable_shell",
    "enable_write",
    "host_full_access",
    "default_shell_timeout_ms",
    "max_shell_timeout_ms",
    "max_read_lines",
    "max_search_results",
    "require_read_before_edit",
    "respect_gitignore",
    "shell_program",
];

/// Single source of truth for the JSON Schema `properties` map of [`ToolsPluginConfig`], reused by
/// both `ToolsPlugin::config_schema()` and `RemoteToolsPlugin::config_schema()`.
pub(crate) fn tools_config_schema_properties() -> serde_json::Map<String, serde_json::Value> {
    serde_json::json!({
        "workspace_root": { "type": "string", "minLength": 1 },
        "extra_read_roots": { "type": "array", "items": { "type": "string", "minLength": 1 } },
        "extra_write_roots": { "type": "array", "items": { "type": "string", "minLength": 1 } },
        "host_full_access": { "type": "boolean" },
        "extra_deny_paths": { "type": "array", "items": { "type": "string" } },
        "enable_shell": { "type": "boolean" },
        "project_instructions": { "type": "boolean" },
        "commit_base": { "type": ["string", "null"] },
        "enable_write": { "type": "boolean" },
        "require_read_before_edit": { "type": "boolean" },
        "respect_gitignore": { "type": "boolean" },
        "shell_inherit_all_env": { "type": "boolean" },
        "shell_env_allowlist": { "type": "array", "items": { "type": "string" } },
        "shell_env_override_allowlist": { "type": "array", "items": { "type": "string" } },
        "max_file_bytes": { "type": "integer", "minimum": 1024 },
        "max_read_lines": { "type": "integer", "minimum": 1 },
        "max_search_results": { "type": "integer", "minimum": 1 },
        "default_shell_timeout_ms": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
        "max_shell_timeout_ms": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
        "max_shell_output_bytes": { "type": "integer", "minimum": 1024 },
        "ignore_dirs": { "type": "array", "items": { "type": "string" } },
        "shell_program": { "type": ["string", "null"], "enum": ["cmd", "pwsh", "powershell", "sh", "bash", null] }
    })
    .as_object()
    .cloned()
    .unwrap_or_default()
}

/// Apply Corin `volatile_paths` updates onto a [`ToolsPluginConfig`] snapshot.
pub(crate) fn apply_volatile_tools_config(
    cfg: &mut ToolsPluginConfig,
    values: &[(String, corin::core::Config)],
) -> corin::core::Result<()> {
    elfin_contracts::config::apply_volatile(cfg, values, TOOLS_VOLATILE_PATHS)?;
    Ok(())
}

fn matches_env_prefix(key: &str, prefix: &str) -> bool {
    if cfg!(windows) {
        key.len() >= prefix.len()
            && key.is_char_boundary(prefix.len())
            && key[..prefix.len()].eq_ignore_ascii_case(prefix)
    } else {
        key.starts_with(prefix)
    }
}

/// Check whether a parent environment variable `name` may be forwarded to a child shell under
/// `allowlist`.
///
/// Supports exact matches (delegating to `corin_process::is_allowed_env_name`) and trailing-`*`
/// prefix patterns (e.g. `"ELFIN_BROKER_*"` for host-injected broker URLs/placeholder tokens).
/// Bare `"*"` is rejected fail-closed, and non-`ELFIN_BROKER_*` prefix matches still enforce
/// `corin_process`'s hard-secret blocklist.
pub(crate) fn is_shell_env_allowed(name: &OsStr, allowlist: &[String]) -> bool {
    if corin_process::is_allowed_env_name(name, allowlist) {
        return true;
    }
    let Some(key) = name.to_str() else {
        return false;
    };
    let matched = allowlist.iter().any(|allowed| {
        if let Some(prefix) = allowed.strip_suffix('*') {
            !prefix.is_empty() && matches_env_prefix(key, prefix)
        } else if cfg!(windows) {
            allowed.eq_ignore_ascii_case(key)
        } else {
            allowed == key
        }
    });
    if !matched {
        return false;
    }
    if matches_env_prefix(key, "ELFIN_BROKER_") {
        return true;
    }
    corin_process::is_allowed_env_name(name, &[key.to_string()])
}

/// Apply `ToolsPluginConfig::shell_env_allowlist` (including trailing-`*` prefix patterns) onto
/// `cmd` when `inherit_all` is `false`.
pub(crate) fn apply_shell_filtered_env(cmd: &mut Command, inherit_all: bool, allowlist: &[String]) {
    apply_shell_filtered_env_from_iter(cmd, inherit_all, allowlist, std::env::vars_os());
}

fn apply_shell_filtered_env_from_iter(
    cmd: &mut Command,
    inherit_all: bool,
    allowlist: &[String],
    vars: impl IntoIterator<Item = (OsString, OsString)>,
) {
    if inherit_all {
        return;
    }
    cmd.env_clear();
    for (k, v) in vars {
        if is_shell_env_allowed(&k, allowlist) {
            cmd.env(k, v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn shell_env_allowlist_forwards_explicit_proxy_and_broker_vars_without_leaking_defaults() {
        let parent_env: Vec<(OsString, OsString)> = [
            ("PATH", "/usr/bin"),
            ("HTTP_PROXY", "http://127.0.0.1:41234"),
            ("HTTPS_PROXY", "http://127.0.0.1:41234"),
            ("ALL_PROXY", "http://127.0.0.1:41234"),
            ("NO_PROXY", "localhost,127.0.0.1"),
            ("http_proxy", "http://127.0.0.1:41234"),
            ("https_proxy", "http://127.0.0.1:41234"),
            ("all_proxy", "http://127.0.0.1:41234"),
            ("no_proxy", "localhost,127.0.0.1"),
            (
                "ELFIN_BROKER_URL_GITHUB",
                "http://127.0.0.1:41234/broker/github",
            ),
            (
                "ELFIN_BROKER_TOKEN_GITHUB",
                "elfin_broker_0123456789abcdef0123456789abcdef",
            ),
            (
                "ELFIN_BROKER_URL_SECRET_ROUTE",
                "http://127.0.0.1:41234/broker/secret_route",
            ),
            (
                "GITHUB_TOKEN",
                "elfin_broker_0123456789abcdef0123456789abcdef",
            ),
            (
                "CARGO_REGISTRY_TOKEN",
                "elfin_broker_abcdef0123456789abcdef0123456789",
            ),
            ("DEEPSEEK_API_KEY", "sk-real-host-secret"),
            ("AWS_SECRET_ACCESS_KEY", "aws-real-secret"),
            ("ARBITRARY_HOST_VAR", "host-only-value"),
        ]
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect();

        // 1. Default unconfined allowlist MUST NOT leak host proxy, broker, or arbitrary vars.
        let default_allow = default_shell_env_allowlist();
        let mut default_cmd = Command::new("echo");
        apply_shell_filtered_env_from_iter(
            &mut default_cmd,
            false,
            &default_allow,
            parent_env.clone(),
        );
        let default_envs: BTreeMap<String, String> = default_cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
            .collect();
        assert_eq!(
            default_envs.get("PATH").map(String::as_str),
            Some("/usr/bin")
        );
        for stripped in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
            "ELFIN_BROKER_URL_GITHUB",
            "ELFIN_BROKER_TOKEN_GITHUB",
            "ELFIN_BROKER_URL_SECRET_ROUTE",
            "GITHUB_TOKEN",
            "CARGO_REGISTRY_TOKEN",
            "DEEPSEEK_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "ARBITRARY_HOST_VAR",
        ] {
            assert!(
                !default_envs.contains_key(stripped),
                "default allowlist must not leak `{stripped}`"
            );
        }

        // 2. Explicit proxy + `ELFIN_BROKER_*` + active broker export names pass through cleanly,
        //    while host secrets and unallowlisted vars remain stripped.
        let mut isolated_allow = default_shell_env_allowlist();
        isolated_allow.extend(
            [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "no_proxy",
                "ELFIN_BROKER_*",
                "GITHUB_TOKEN",
                "CARGO_REGISTRY_TOKEN",
            ]
            .into_iter()
            .map(String::from),
        );
        let mut isolated_cmd = Command::new("echo");
        apply_shell_filtered_env_from_iter(&mut isolated_cmd, false, &isolated_allow, parent_env);
        let isolated_envs: BTreeMap<String, String> = isolated_cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
            .collect();
        let has_env = |key: &str| {
            isolated_envs.keys().any(|k| {
                if cfg!(windows) {
                    k.eq_ignore_ascii_case(key)
                } else {
                    k == key
                }
            })
        };
        for expected in [
            "PATH",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
            "ELFIN_BROKER_URL_GITHUB",
            "ELFIN_BROKER_TOKEN_GITHUB",
            "ELFIN_BROKER_URL_SECRET_ROUTE",
            "GITHUB_TOKEN",
            "CARGO_REGISTRY_TOKEN",
        ] {
            assert!(
                is_shell_env_allowed(OsStr::new(expected), &isolated_allow),
                "explicit sandbox allowlist must accept `{expected}`"
            );
            assert!(
                has_env(expected),
                "explicit sandbox allowlist must forward `{expected}`"
            );
        }
        assert!(!isolated_envs.contains_key("DEEPSEEK_API_KEY"));
        assert!(!isolated_envs.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!isolated_envs.contains_key("ARBITRARY_HOST_VAR"));

        // 3. Bare `*` fails closed; non-broker prefix still blocks hard secrets.
        assert!(!is_shell_env_allowed(OsStr::new("ANY_VAR"), &["*".into()]));
        let app_prefix = vec!["MY_APP_*".to_string()];
        assert!(is_shell_env_allowed(OsStr::new("MY_APP_MODE"), &app_prefix));
        assert!(!is_shell_env_allowed(
            OsStr::new("MY_APP_API_KEY"),
            &app_prefix
        ));
        assert!(!is_shell_env_allowed(
            OsStr::new("MY_APP_SECRET"),
            &app_prefix
        ));
        assert!(!is_shell_env_allowed(
            OsStr::new("MY_APP_PASSWORD"),
            &app_prefix
        ));
    }
}
