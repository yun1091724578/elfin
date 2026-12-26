//! Shell command/argv normalization, positive env-override validation, and OS command construction.

use crate::config::ToolsPluginConfig;
use crate::sandbox::WorkspaceSandbox;
pub(crate) use elfin_fs::sanitize_path_env_value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Normalize `(command, argv)` for `shell` and `proc_start` (SSOT):
/// when callers omit `command` (or pass blank `command`) and supply a full POSIX-style
/// `argv: [exe, arg1, ...]`, promote `argv[0]` into `command` and keep `argv[1..]` as args
/// before running full [`validate_shell_invocation`] security checks.
/// Rejects flag-like `argv[0]` tokens (e.g. `"-B"`, `"--version"`, or short Windows `"/c"`)
/// so a missing `command` field is diagnosed clearly rather than spawning a flag as an executable.
pub(crate) fn normalize_shell_command_and_argv(
    tool_name: &str,
    command: Option<String>,
    argv: Option<Vec<String>>,
) -> Result<(String, Option<Vec<String>>), String> {
    let raw = command.unwrap_or_default();
    if raw.trim().is_empty() {
        if let Some(mut args) = argv {
            if let Some(first) = args.first() {
                let trimmed = first.trim();
                let is_dash_flag = trimmed.starts_with('-');
                let is_win_short_flag = cfg!(windows)
                    && trimmed.starts_with('/')
                    && trimmed.len() >= 2
                    && trimmed.len() <= 3
                    && trimmed[1..].bytes().all(|b| b.is_ascii_alphabetic());
                if is_dash_flag || is_win_short_flag {
                    return Err(format!(
                        "{tool_name} requires `command` (executable name or path); `argv[0]` (`{trimmed}`) looks like a CLI flag rather than an executable. Example: {{\"command\":\"python\",\"argv\":[\"-B\",\"-\"]}}"
                    ));
                }
                let exe = args.remove(0);
                return Ok((exe, Some(args)));
            }
            return Ok((raw, Some(args)));
        }
    }
    Ok((raw, argv))
}

/// Shared pure validation for `shell` and `proc_start` invocations (both shell-command and direct
/// `argv` modes): validates non-empty command, NUL bytes, single-line `cmd.exe` constraints,
/// direct-executable rules, and the controlled `env` allowlist.
pub(crate) fn validate_shell_invocation(
    tool_name: &str,
    cfg: &ToolsPluginConfig,
    raw_command: &str,
    argv: Option<&[String]>,
    env: &BTreeMap<String, String>,
) -> Result<(String, &'static str), String> {
    let (cmd_owned, shell_prog) = validate_shell_command_and_env(tool_name, cfg, raw_command, env)?;
    if let Some(args) = argv {
        if args.iter().any(|a| a.contains('\0')) {
            return Err(format!("{tool_name} argv must not contain NUL bytes"));
        }
        // Tolerate a single balanced outer quote pair around an executable path
        // (e.g. `"C:\...\python.exe"` carried over from Windows shell mode) while still
        // rejecting embedded quotes, newlines, empty executables, and Windows batch scripts.
        let unquoted = cmd_owned
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(&cmd_owned);
        let lower = unquoted.trim_end_matches([' ', '.']).to_ascii_lowercase();
        if raw_command != cmd_owned
            || unquoted.trim().is_empty()
            || unquoted.contains(['\n', '\r', '"'])
            || (cfg!(windows) && (lower.ends_with(".bat") || lower.ends_with(".cmd")))
        {
            return Err(
                "argv requires a single executable in `command` without embedded quotes or newlines (e.g. command=\"python\", argv=[\"-m\", \"pytest\"]); explicit Windows .cmd/.bat paths require shell mode, or use bare npm/npx or node.exe with argv"
                    .to_string(),
            );
        }
        return Ok((unquoted.to_string(), "direct"));
    }
    Ok((cmd_owned, shell_prog))
}

/// Shared pure validation for `shell` and `proc_start` arguments (command syntax, NUL bytes,
/// `cmd.exe` single-line constraint, and controlled `env` allowlist).
pub(crate) fn validate_shell_command_and_env(
    tool_name: &str,
    cfg: &ToolsPluginConfig,
    raw_command: &str,
    env: &BTreeMap<String, String>,
) -> Result<(String, &'static str), String> {
    let command_text = raw_command.trim_matches(['\r', '\n']);
    if command_text.trim().is_empty() {
        return Err(format!("{tool_name} command must be non-empty"));
    }
    if command_text.contains('\0') {
        return Err(format!("{tool_name} command must not contain NUL bytes"));
    }
    let mut shell_prog = resolve_shell_program(cfg);
    if shell_prog == "cmd" && (command_text.contains('\r') || command_text.contains('\n')) {
        // Multi-line commands cannot execute in cmd.exe; transparently route them to
        // PowerShell while keeping single-line commands on the fast cmd.exe path.
        shell_prog = "powershell";
    }
    validate_shell_env_overrides(env, &cfg.shell_env_override_allowlist)?;
    Ok((command_text.to_string(), shell_prog))
}

/// Resolve and validate an optional shell `cwd` inside the workspace sandbox.
///
/// Performs filesystem canonicalization; call inside `corin::core::run_blocking_io`.
pub(crate) fn resolve_shell_cwd(
    sandbox: &WorkspaceSandbox,
    cwd_arg: Option<&str>,
) -> Result<(PathBuf, String), String> {
    let cwd = match cwd_arg {
        Some(dir) if !dir.trim().is_empty() => match sandbox.resolve_existing(dir) {
            Ok(p) if p.is_dir() => p,
            Ok(p) => {
                return Err(format!(
                    "cwd `{}` is not a directory",
                    sandbox.display_rel(&p)
                ));
            }
            Err(e) => return Err(e.to_string()),
        },
        _ => sandbox.root().to_path_buf(),
    };
    let cwd_rel = sandbox.display_rel(&cwd);
    Ok((cwd, cwd_rel))
}

#[cfg(unix)]
fn default_unix_shell_program() -> &'static str {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::OnceLock;
    static DEFAULT: OnceLock<&'static str> = OnceLock::new();
    DEFAULT.get_or_init(|| {
        let ok = |p: &str| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        };
        if ok("/bin/bash") || ok("/usr/bin/bash") {
            "bash"
        } else {
            "sh"
        }
    })
}

pub(crate) fn resolve_shell_program_with(
    cfg: &ToolsPluginConfig,
    is_windows: bool,
    unix_default: &'static str,
) -> &'static str {
    match cfg
        .shell_program
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("pwsh") => "pwsh",
        Some("powershell") => "powershell",
        Some("bash") => "bash",
        Some("sh") => "sh",
        Some("cmd") => "cmd",
        _ if is_windows => "cmd",
        _ => unix_default,
    }
}

pub(crate) fn resolve_shell_program(cfg: &ToolsPluginConfig) -> &'static str {
    #[cfg(unix)]
    let unix_default = default_unix_shell_program();
    #[cfg(not(unix))]
    let unix_default = "sh";
    resolve_shell_program_with(cfg, cfg!(windows), unix_default)
}

/// Built-in safe positive allowlist for per-call `shell` / `proc_start` `env` overrides.
const SAFE_SHELL_ENV_OVERRIDES: &[&str] = &[
    "NO_COLOR",
    "TERM",
    "LANG",
    "TZ",
    "RUST_LOG",
    "RUST_BACKTRACE",
    "FORCE_COLOR",
    "CLICOLOR",
    "CLICOLOR_FORCE",
];

fn is_hard_blocked_env_override(upper: &str) -> bool {
    upper.starts_with("LD_") || upper.starts_with("DYLD_") || upper.starts_with("BASH_FUNC_")
}

fn is_builtin_safe_env_override(upper: &str) -> bool {
    SAFE_SHELL_ENV_OVERRIDES.contains(&upper)
        || (upper.starts_with("LC_")
            && upper.len() > 3
            && upper[3..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// Validate per-call `shell` environment overrides using a strict **positive allowlist**
/// (`NO_COLOR`, `TERM`, `LANG`, `LC_*`, `TZ`, `RUST_LOG`, `RUST_BACKTRACE`, `FORCE_COLOR`,
/// `CLICOLOR`, `CLICOLOR_FORCE` + configured user allowlist) while unconditionally hard-blocking
/// dynamic loader variables (`LD_*`, `DYLD_*`) and `BASH_FUNC_*`.
pub(crate) fn validate_shell_env_overrides(
    env: &BTreeMap<String, String>,
    extra_allowlist: &[String],
) -> Result<(), String> {
    for (k, v) in env {
        let key = k.trim();
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(format!("invalid shell env key `{k}`"));
        }
        if v.contains('\0') {
            return Err(format!(
                "shell env value for `{k}` must not contain NUL bytes"
            ));
        }
        let upper = key.to_ascii_uppercase();
        if is_hard_blocked_env_override(&upper) {
            return Err(format!(
                "overriding protected environment variable `{k}` is not permitted"
            ));
        }
        let in_extra = extra_allowlist
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(key));
        if !is_builtin_safe_env_override(&upper) && !in_extra {
            return Err(format!(
                "overriding protected environment variable `{k}` is not permitted (not in shell env override allowlist)"
            ));
        }
    }
    Ok(())
}

/// Default non-interactive pager and download-prompt suppressors injected when unset so headless
/// agent subprocesses never stall on interactive TTY prompts or pagers. Never forces `CI=true`
/// because test suites frequently branch on `CI`.
const NON_INTERACTIVE_ENV_DEFAULTS: &[(&str, &str)] = &[
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_PAGER", "cat"),
    ("GH_PAGER", ""),
    ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0"),
    #[cfg(unix)]
    ("PAGER", "cat"),
    #[cfg(windows)]
    ("PYTHONUTF8", "1"),
    #[cfg(windows)]
    ("PYTHONIOENCODING", "utf-8"),
    // Keep Windows PowerShell 5.1 inside the filtered env boundary: when `PSModulePath` is
    // absent, PowerShell falls back to machine registry `HKLM\...\PSModulePath` and
    // `Program Files\WindowsPowerShell\Modules`, stalling 25-35s rebuilding
    // `ModuleAnalysisCache` in fresh `LOCALAPPDATA` / AppContainer sandboxes. Setting it empty
    // suppresses registry fallback while `$PSHOME\Modules` built-in cmdlets still autoload;
    // explicit `shell_env_allowlist` / `shell_inherit_all_env` / per-call overrides still win.
    #[cfg(windows)]
    ("PSModulePath", ""),
];

fn apply_non_interactive_env_defaults(cmd: &mut Command, inherit_all: bool) {
    for &(key, val) in NON_INTERACTIVE_ENV_DEFAULTS {
        let in_cmd = cmd
            .get_envs()
            .any(|(k, v)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case(key)) && v.is_some());
        let in_host = inherit_all && std::env::var_os(key).is_some();
        if !in_cmd && !in_host {
            cmd.env(key, val);
        }
    }
}

fn apply_shell_env(
    cmd: &mut Command,
    cfg: &ToolsPluginConfig,
    extra_env: &BTreeMap<String, String>,
) {
    if cfg.host_full_access && !cfg.shell_inherit_all_env {
        let mut expanded = cfg.shell_env_allowlist.clone();
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
        ] {
            if !expanded.iter().any(|k| k.eq_ignore_ascii_case(key)) {
                expanded.push(key.to_string());
            }
        }
        crate::config::apply_shell_filtered_env(cmd, false, &expanded);
    } else {
        crate::config::apply_shell_filtered_env(
            cmd,
            cfg.shell_inherit_all_env,
            &cfg.shell_env_allowlist,
        );
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    apply_non_interactive_env_defaults(cmd, cfg.shell_inherit_all_env);
    strip_relative_from_command_path(cmd, cfg.shell_inherit_all_env);
}

pub(crate) struct ShellInvocation<'a> {
    pub(crate) command: &'a str,
    pub(crate) argv: Option<&'a [String]>,
    pub(crate) cwd: &'a Path,
    pub(crate) env: &'a BTreeMap<String, String>,
}

/// Build either a direct `argv` process or a platform shell command sharing one execution envelope.
pub(crate) fn build_invocation_command(
    inv: ShellInvocation<'_>,
    cfg: &ToolsPluginConfig,
) -> Command {
    if let Some(argv) = inv.argv {
        build_direct_command(inv.command, argv, inv.cwd, cfg, inv.env)
    } else {
        build_shell_command(inv.command, inv.cwd, cfg, inv.env)
    }
}

fn strip_relative_from_command_path(cmd: &mut Command, inherit_all: bool) {
    let mut path_entries: Vec<(std::ffi::OsString, std::ffi::OsString)> = cmd
        .get_envs()
        .filter_map(|(k, v)| {
            if k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")) {
                v.map(|val| (k.to_os_string(), sanitize_path_env_value(val)))
            } else {
                None
            }
        })
        .collect();
    if path_entries.is_empty() && inherit_all {
        for (k, v) in std::env::vars_os() {
            if k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")) {
                path_entries.push((k, sanitize_path_env_value(&v)));
            }
        }
    }
    for (k, sanitized) in path_entries {
        cmd.env(k, sanitized);
    }
}

/// Same execution envelope as shell mode, with no command-line interpretation.
pub(crate) fn build_direct_command(
    executable: &str,
    argv: &[String],
    cwd: &Path,
    cfg: &ToolsPluginConfig,
    extra_env: &BTreeMap<String, String>,
) -> Command {
    let mut cmd = Command::new(executable);
    #[cfg(windows)]
    let cwd = elfin_fs::strip_verbatim_prefix(cwd);
    cmd.args(argv).current_dir(cwd);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    apply_shell_env(&mut cmd, cfg, extra_env);
    cmd
}

const POWERSHELL_EXIT_TRAILER: &str =
    "\nif (-not $?) { exit $(if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { $LASTEXITCODE } else { 1 }) }";

#[cfg(windows)]
pub(crate) fn build_shell_command(
    command: &str,
    cwd: &Path,
    cfg: &ToolsPluginConfig,
    extra_env: &BTreeMap<String, String>,
) -> Command {
    use std::os::windows::process::CommandExt;
    let clean_cwd = elfin_fs::strip_verbatim_prefix(cwd);
    let prog = match resolve_shell_program(cfg) {
        "cmd" if command.contains('\r') || command.contains('\n') => "powershell",
        other => other,
    };
    let mut cmd = match prog {
        "pwsh" | "powershell" => {
            let mut c = Command::new(prog);
            let wrapped = format!("{command}{POWERSHELL_EXIT_TRAILER}");
            c.args(["-NoProfile", "-NonInteractive", "-Command", &wrapped]);
            c
        }
        "bash" | "sh" => {
            let mut c = Command::new(prog);
            c.args(["-c", command]);
            c
        }
        _ => {
            let comspec = std::env::var_os("COMSPEC")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| std::ffi::OsString::from("cmd"));
            let mut c = Command::new(comspec);
            c.args(["/D", "/S", "/C"]).raw_arg(format!("\"{command}\""));
            c
        }
    };
    cmd.current_dir(clean_cwd);
    apply_shell_env(&mut cmd, cfg, extra_env);
    cmd
}

#[cfg(unix)]
pub(crate) fn build_shell_command(
    command: &str,
    cwd: &Path,
    cfg: &ToolsPluginConfig,
    extra_env: &BTreeMap<String, String>,
) -> Command {
    use std::os::unix::process::CommandExt;
    let prog = match resolve_shell_program(cfg) {
        "cmd" if command.contains('\r') || command.contains('\n') => "powershell",
        other => other,
    };
    let mut cmd = match prog {
        "pwsh" | "powershell" => {
            let mut c = Command::new(prog);
            let wrapped = format!("{command}{POWERSHELL_EXIT_TRAILER}");
            c.args(["-NoProfile", "-NonInteractive", "-Command", &wrapped]);
            c
        }
        "bash" => {
            let mut c = Command::new("bash");
            c.args(["-c", command]);
            c
        }
        _ => {
            let mut c = Command::new("sh");
            c.args(["-c", command]);
            c
        }
    };
    cmd.current_dir(cwd).process_group(0);
    apply_shell_env(&mut cmd, cfg, extra_env);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_shell_env_overrides_enforces_positive_allowlist_and_hard_blocks_loader_vars() {
        for blocked in [
            "PATH",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "git_config_key_1",
            "GIT_TEMPLATE_DIR",
            "RUSTC",
            "CARGO_BUILD_RUSTC",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUNNER",
            "PERL5LIB",
            "RUBYLIB",
            "COR_PROFILER",
            "COR_ENABLE_PROFILING",
            "ARBITRARY_UNALLOWLISTED_VAR",
        ] {
            let mut map = BTreeMap::new();
            map.insert(blocked.to_string(), "/tmp/evil".to_string());
            assert!(
                validate_shell_env_overrides(&map, &[]).is_err(),
                "unallowlisted/protected env var `{blocked}` must be rejected"
            );
        }
        // Built-in positive allowlist variables succeed.
        for allowed in [
            "NO_COLOR",
            "TERM",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TZ",
            "RUST_LOG",
            "RUST_BACKTRACE",
            "FORCE_COLOR",
            "CLICOLOR",
            "CLICOLOR_FORCE",
        ] {
            let mut ok = BTreeMap::new();
            ok.insert(allowed.to_string(), "1".to_string());
            assert!(
                validate_shell_env_overrides(&ok, &[]).is_ok(),
                "built-in safe env var `{allowed}` must be permitted"
            );
        }
        // User-configured allowlist permits custom var, while LD_*/DYLD_* stay hard-blocked.
        let extra = vec![
            "MY_APP_MODE".to_string(),
            "LD_PRELOAD".to_string(),
            "DYLD_INSERT_LIBRARIES".to_string(),
        ];
        let mut custom_ok = BTreeMap::new();
        custom_ok.insert("MY_APP_MODE".to_string(), "test".to_string());
        assert!(validate_shell_env_overrides(&custom_ok, &extra).is_ok());

        for loader in ["LD_PRELOAD", "ld_audit", "DYLD_INSERT_LIBRARIES"] {
            let mut loader_map = BTreeMap::new();
            loader_map.insert(loader.to_string(), "/tmp/evil.so".to_string());
            assert!(
                validate_shell_env_overrides(&loader_map, &extra).is_err(),
                "loader var `{loader}` must stay hard-blocked even if present in user allowlist"
            );
        }
    }
}
