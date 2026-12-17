//! Platform-specific shell invocation (`cmd.exe` / `pwsh` / `sh` / `bash`), controlled
//! per-call environment overlays, Windows ANSI/OEM codepage decoding, and exit hints.

use crate::config::ToolsPluginConfig;
use crate::sandbox::WorkspaceSandbox;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;
use std::time::{Duration, SystemTime};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
static ORPHAN_SWEEP_ONCE: Once = Once::new();
const ORPHAN_TEMP_MAX_AGE: Duration = Duration::from_secs(3600);

pub(crate) const MAX_SHELL_STDIN_BYTES: usize = 256 * 1024;

// Leave time to drain output and return a final frame before the RPC/worker deadline.
pub(super) fn wait_budget_ms(request_ms: u64) -> u64 {
    request_ms.saturating_sub((request_ms / 10).clamp(50, 1_500))
}

pub(crate) struct TempOutputFiles {
    pub(crate) stdout_path: PathBuf,
    pub(crate) stderr_path: PathBuf,
    pub(crate) stdin_path: Option<PathBuf>,
}

/// Best-effort sweep of orphaned `elfin_shell_<other_pid>_*.tmp` files left behind by prior
/// SIGKILL/OOM crashes, skipping files belonging to the current process or newer than `max_age`.
pub(crate) fn cleanup_orphaned_shell_temp_files(dir: &Path, max_age: Duration) -> usize {
    let my_pid = std::process::id();
    let now = SystemTime::now();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str
            .strip_prefix("elfin_shell_")
            .and_then(|s| s.strip_suffix(".tmp"))
        else {
            continue;
        };
        let Some(pid_str) = rest.split('_').next() else {
            continue;
        };
        let Ok(file_pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if file_pid == my_pid {
            continue;
        }
        if !max_age.is_zero() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            let elapsed = now.duration_since(modified).unwrap_or(Duration::ZERO);
            if elapsed < max_age {
                continue;
            }
        }
        if std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

impl TempOutputFiles {
    pub(crate) fn create() -> std::io::Result<(Self, File, File)> {
        let pid = std::process::id();
        let dir = std::env::temp_dir();
        ORPHAN_SWEEP_ONCE.call_once(|| {
            let _ = cleanup_orphaned_shell_temp_files(&dir, ORPHAN_TEMP_MAX_AGE);
        });
        for _ in 0..32 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let stdout_path = dir.join(format!("elfin_shell_{pid}_{seq}_out.tmp"));
            let stderr_path = dir.join(format!("elfin_shell_{pid}_{seq}_err.tmp"));
            let out_file = match open_temp_output_file(&stdout_path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            };
            let err_file = match open_temp_output_file(&stderr_path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = std::fs::remove_file(&stdout_path);
                    continue;
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&stdout_path);
                    return Err(e);
                }
            };
            return Ok((
                Self {
                    stdout_path,
                    stderr_path,
                    stdin_path: None,
                },
                out_file,
                err_file,
            ));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique shell temp output files",
        ))
    }

    pub(crate) fn attach_stdin(&mut self, data: &[u8]) -> std::io::Result<File> {
        use std::io::Write;
        let pid = std::process::id();
        let dir = std::env::temp_dir();
        for _ in 0..32 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("elfin_shell_{pid}_{seq}_in.tmp"));
            let mut f = match open_temp_output_file(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            };
            if let Err(e) = f.write_all(data).and_then(|_| f.flush()) {
                drop(f);
                let _ = std::fs::remove_file(&path);
                return Err(e);
            }
            drop(f);
            let read_file = match File::open(&path) {
                Ok(rf) => rf,
                Err(e) => {
                    let _ = std::fs::remove_file(&path);
                    return Err(e);
                }
            };
            if let Some(old_stdin) = self.stdin_path.replace(path) {
                let _ = std::fs::remove_file(old_stdin);
            }
            return Ok(read_file);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique shell temp stdin file",
        ))
    }
}

fn open_temp_output_file(path: &Path) -> std::io::Result<File> {
    elfin_fs::open_private_create_new(path)
}

impl Drop for TempOutputFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.stdout_path);
        let _ = std::fs::remove_file(&self.stderr_path);
        if let Some(p) = self.stdin_path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub(crate) fn disk_safety_cap_bytes(max_output_bytes: usize) -> u64 {
    (max_output_bytes as u64)
        .saturating_mul(16)
        .max(16 * 1024 * 1024)
}

pub(crate) fn temp_files_total_bytes(out_path: &Path, err_path: &Path) -> u64 {
    let out_len = std::fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
    let err_len = std::fs::metadata(err_path).map(|m| m.len()).unwrap_or(0);
    out_len.saturating_add(err_len)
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
                "argv requires a single executable without embedded quotes or newlines; Windows batch scripts require shell mode"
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

pub(crate) fn read_delta_chunk(path: &Path, offset: u64, max_bytes: usize) -> (u64, Vec<u8>) {
    read_delta_chunk_with_eof(path, offset, max_bytes, false)
}

pub(crate) fn read_delta_chunk_with_eof(
    path: &Path,
    offset: u64,
    max_bytes: usize,
    at_eof: bool,
) -> (u64, Vec<u8>) {
    if max_bytes == 0 {
        return (offset, Vec::new());
    }
    let Ok(mut file) = File::open(path) else {
        return (offset, Vec::new());
    };
    let Ok(meta) = file.metadata() else {
        return (offset, Vec::new());
    };
    if meta.len() <= offset {
        return (offset, Vec::new());
    }
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return (offset, Vec::new());
    }
    let mut buf = read_up_to(&mut file, max_bytes);
    let mut usable = split_streamable_chunk(&buf);
    if usable == 0 && !buf.is_empty() && buf.len() < 4 {
        // When `max_bytes < 4` splits a leading multi-byte UTF-8 scalar, expand the window up to
        // 4 bytes (max UTF-8 character width) so polling always makes forward progress.
        if max_bytes < 4 && meta.len() > offset.saturating_add(buf.len() as u64) {
            let extra = read_up_to(&mut file, 4 - buf.len());
            buf.extend_from_slice(&extra);
            usable = split_streamable_chunk(&buf);
            if usable > max_bytes {
                if let Some(ch) = std::str::from_utf8(&buf[..usable])
                    .ok()
                    .and_then(|s| s.chars().next())
                {
                    usable = ch.len_utf8();
                }
            }
        }
        if usable == 0 && at_eof {
            usable = buf.len();
        }
    }
    (offset.saturating_add(usable as u64), buf[..usable].to_vec())
}

pub(crate) fn split_streamable_chunk(buf: &[u8]) -> usize {
    match std::str::from_utf8(buf) {
        Ok(_) => buf.len(),
        Err(e) if e.error_len().is_none() => {
            let valid = e.valid_up_to();
            if valid > 0 || buf.len() < 4 {
                valid
            } else {
                buf.len()
            }
        }
        Err(_) => buf.len(),
    }
}

pub(crate) fn resolve_shell_program(cfg: &ToolsPluginConfig) -> &'static str {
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
        _ if cfg!(windows) => "cmd",
        _ => "sh",
    }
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

pub(crate) use elfin_fs::sanitize_path_env_value;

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

pub(crate) fn decode_shell_bytes(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    #[cfg(windows)]
    {
        // Decode line-by-line so a single Windows codepage or binary byte on one line never
        // turns an entire valid UTF-8 output buffer into mojibake.
        let mut out = String::with_capacity(bytes.len());
        for line in bytes.split_inclusive(|&b| b == b'\n') {
            if let Ok(s) = std::str::from_utf8(line) {
                out.push_str(s);
            } else if let Some(decoded) = win_os::decode_windows_non_utf8(line) {
                out.push_str(&decoded);
            } else {
                out.push_str(&String::from_utf8_lossy(line));
            }
        }
        out
    }
    #[cfg(not(windows))]
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) mod win_os {
    const CP_UTF8: u32 = 65001;
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleOutputCP() -> u32;
        fn GetACP() -> u32;
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: i32,
            lp_wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }

    pub(crate) fn decode_codepage(bytes: &[u8], codepage: u32, strict: bool) -> Option<String> {
        if bytes.is_empty() || codepage == 0 || codepage == CP_UTF8 {
            return None;
        }
        let len = i32::try_from(bytes.len()).ok()?;
        let flags = if strict { MB_ERR_INVALID_CHARS } else { 0 };
        // SAFETY: First call queries required UTF-16 length without writing output.
        let wide_len = unsafe {
            MultiByteToWideChar(
                codepage,
                flags,
                bytes.as_ptr(),
                len,
                std::ptr::null_mut(),
                0,
            )
        };
        if wide_len <= 0 {
            return None;
        }
        let mut wide = vec![0u16; wide_len as usize];
        // SAFETY: `wide` has exact capacity returned by the query call above.
        let written = unsafe {
            MultiByteToWideChar(
                codepage,
                flags,
                bytes.as_ptr(),
                len,
                wide.as_mut_ptr(),
                wide_len,
            )
        };
        if written <= 0 {
            return None;
        }
        String::from_utf16(&wide[..written as usize]).ok()
    }

    pub(crate) fn decode_windows_non_utf8(bytes: &[u8]) -> Option<String> {
        // SAFETY: Querying the process console output codepage has no preconditions.
        let console_cp = unsafe { GetConsoleOutputCP() };
        // SAFETY: Querying the system ANSI codepage has no preconditions.
        let acp = unsafe { GetACP() };
        // Only accept strict multi-byte decoding (no unconditional lossy fallback over non-UTF-8
        // codepages, which would garble partially valid UTF-8 lines into mojibake). Even when the
        // parent console uses UTF-8 (`CP_UTF8`), detached `CREATE_NO_WINDOW` `cmd.exe` children
        // still emit errors in the system ANSI/OEM codepage (`acp`, e.g. CP936 GBK), so try `acp`
        // after `console_cp` (which `decode_codepage` skips when `CP_UTF8`).
        if let Some(s) = decode_codepage(bytes, console_cp, true) {
            return Some(s);
        }
        if acp != console_cp {
            if let Some(s) = decode_codepage(bytes, acp, true) {
                return Some(s);
            }
        }
        None
    }
}

pub(crate) fn read_up_to(file: &mut File, max_bytes: usize) -> Vec<u8> {
    if max_bytes == 0 {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
    let _ = file.by_ref().take(max_bytes as u64).read_to_end(&mut buf);
    buf
}

fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes,
        Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => &bytes[..e.valid_up_to()],
        Err(_) => bytes,
    }
}

fn trim_leading_utf8_continuations(bytes: &[u8]) -> &[u8] {
    let mut skip = 0;
    while skip < 3 && skip < bytes.len() && (bytes[skip] & 0xC0) == 0x80 {
        skip += 1;
    }
    if skip > 0 && std::str::from_utf8(&bytes[skip..]).is_ok() {
        &bytes[skip..]
    } else {
        bytes
    }
}

/// Read up to `max_bytes` from a temporary output file, keeping head + tail when oversized.
pub(crate) fn read_bounded_file(path: &Path, max_bytes: usize, tail_only: bool) -> (String, bool) {
    read_bounded_file_from(path, 0, max_bytes, tail_only)
}

/// Read up to `max_bytes` starting at `start_offset` from a temporary output file, keeping
/// head + tail when the remaining range exceeds `max_bytes`.
pub(crate) fn read_bounded_file_from(
    path: &Path,
    start_offset: u64,
    max_bytes: usize,
    tail_only: bool,
) -> (String, bool) {
    let Ok(mut file) = File::open(path) else {
        return (String::new(), true);
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return (String::new(), true);
    };
    let remaining = len.saturating_sub(start_offset);
    if remaining == 0 || max_bytes == 0 {
        return (String::new(), remaining != 0);
    }
    if start_offset > 0 && file.seek(SeekFrom::Start(start_offset)).is_err() {
        return (String::new(), true);
    }
    if remaining <= max_bytes as u64 {
        let buf = read_up_to(&mut file, max_bytes);
        return (decode_shell_bytes(&buf), buf.len() as u64 != remaining);
    }
    let head_len = if tail_only { 0 } else { max_bytes / 5 };
    let tail_len = max_bytes.saturating_sub(head_len);
    let head = read_up_to(&mut file, head_len);
    let tail = if tail_len > 0
        && file
            .seek(SeekFrom::Start(len.saturating_sub(tail_len as u64)))
            .is_ok()
    {
        read_up_to(&mut file, tail_len)
    } else {
        Vec::new()
    };
    let head_trimmed = trim_incomplete_utf8_tail(&head);
    let tail_trimmed = trim_leading_utf8_continuations(&tail);
    let omitted = remaining.saturating_sub((head_trimmed.len() + tail_trimmed.len()) as u64);
    (
        format!(
            "{}\n[... {omitted} bytes omitted (total {remaining} unread bytes) ...]\n{}",
            decode_shell_bytes(head_trimmed),
            decode_shell_bytes(tail_trimmed)
        ),
        true,
    )
}

pub(crate) fn format_shell_output(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
    direct: bool,
    signal: Option<elfin_ir::TestOutputSignal>,
    sandbox_report: Option<&elfin_ir::SandboxStatusReport>,
) -> String {
    let scope = if direct {
        "process"
    } else {
        "shell (individual stage statuses unknown)"
    };
    let code = exit_code.map_or_else(|| "unavailable".to_owned(), |v| v.to_string());
    let mut out = format!("exit_code: {code}\nexit_scope: {scope}");
    // Preserve conflicting signals in the head even when the body is clipped.
    match signal {
        Some(elfin_ir::TestOutputSignal::FailureSummary) => out.push_str(
            "\n[test output includes a failure summary. Check the affected scope directly with argv before claiming success.]"),
        Some(elfin_ir::TestOutputSignal::NoTests) => out.push_str(
            "\n[test output reports no tests in a scope. Check discovery and filters.]"),
        Some(elfin_ir::TestOutputSignal::TestsReported) | None => {}
    }
    if !stdout.is_empty() {
        out.push_str("\n--- stdout ---\n");
        out.push_str(stdout.trim_end_matches(['\r', '\n']));
    }
    if !stderr.is_empty() {
        out.push_str("\n--- stderr ---\n");
        out.push_str(stderr.trim_end_matches(['\r', '\n']));
    }
    if let Some(exit_code) = exit_code {
        if let Some(hint) = sandbox_report.and_then(|report| {
            super::diagnostics::sandbox_denial_hint(exit_code, stdout, stderr, report)
        }) {
            out.push_str(&hint);
        } else if !direct {
            out.push_str(&shell_exit_hint(exit_code, stdout, stderr));
        }
    }
    out
}

fn is_missing_optional_linter(combined_lower: &str) -> bool {
    const LINTERS: &[&str] = &["ruff", "mypy", "flake8", "pylint", "black", "isort"];
    if combined_lower.contains("no module named") {
        return LINTERS.iter().any(|name| {
            combined_lower.contains(&format!("no module named '{name}'"))
                || combined_lower.contains(&format!("no module named \"{name}\""))
                || combined_lower.contains(&format!("no module named {name}"))
        });
    }
    if combined_lower.contains("command not found")
        || combined_lower.contains("is not recognized as an internal or external command")
        || combined_lower.contains("不是内部或外部命令")
    {
        return LINTERS.iter().any(|name| {
            combined_lower.contains(&format!("'{name}'"))
                || combined_lower.contains(&format!("\"{name}\""))
                || combined_lower.contains(&format!("{name}:"))
        });
    }
    false
}

/// Append a short, actionable hint for common non-zero exits so the model can self-correct instead
/// of burning further turns on blind retries.
pub(crate) fn shell_exit_hint(exit_code: i32, stdout: &str, stderr: &str) -> String {
    if exit_code == 0 {
        return String::new();
    }
    let combined_lower = format!("{stdout}\n{stderr}").to_lowercase();
    if is_missing_optional_linter(&combined_lower) {
        return "\n[hint: optional linter/formatter is not installed in this environment; check the selected environment before drawing conclusions]"
            .to_string();
    }
    if combined_lower.contains("no module named") {
        return "\n[hint: missing Python module — check that the interpreter path is correct and the \
                package name refers to the installed distribution name, not the import name]"
            .to_string();
    }
    if exit_code == 9009
        || combined_lower.contains("command not found")
        || combined_lower.contains("is not recognized as an internal or external command")
        || stderr.contains("不是内部或外部命令")
        || stdout.contains("不是内部或外部命令")
    {
        return "\n[hint: command not found — on Windows cmd.exe, use search_files/read_file/edit_file/write_file instead of Unix ls/grep/cat/sed/head, and quote full executable paths]"
            .to_string();
    }
    if combined_lower.contains("syntaxerror") && combined_lower.contains("file \"<string>\"") {
        return "\n[hint: inline `python -c` syntax error — avoid stuffing multi-line Python or `\\n` into a single-line cmd.exe command; pass the script via stdin to python - or write a temporary `.py` file with `write_file` and run it instead]"
            .to_string();
    }
    if let Some(ps_hint) = super::diagnostics::powershell_parser_hint(stderr) {
        return ps_hint.to_string();
    }
    if combined_lower.contains("the syntax of the command is incorrect")
        || combined_lower.contains("was unexpected at this time")
        || stderr.contains("命令语法不正确")
        || stderr.contains("此时不应有")
    {
        return "\n[hint: Windows cmd.exe syntax error — use double quotes (not single quotes), chain commands with &&, and avoid bash/heredoc syntax]"
            .to_string();
    }
    if exit_code == 2 && combined_lower.contains("usage") {
        return "\n[hint: exit code 2 usually indicates a usage/argument error]".to_string();
    }
    if combined_lower.contains("error: ") && exit_code != 0 {
        return "\n[hint: inspect the preceding stderr lines for the first `error:` cause]"
            .to_string();
    }
    String::new()
}

pub(crate) fn format_partial_streams(stdout: &str, stderr: &str) -> String {
    let mut out = String::new();
    if !stdout.is_empty() {
        out.push_str("--- stdout ---\n");
        out.push_str(stdout.trim_end_matches(['\r', '\n']));
    }
    if !stderr.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("--- stderr ---\n");
        out.push_str(stderr.trim_end_matches(['\r', '\n']));
    }
    if out.is_empty() {
        "(no output captured)".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_delta_chunk_advances_over_multibyte_utf8_with_one_byte_budget() {
        let dir =
            std::env::temp_dir().join(format!("elfin_shell_delta_utf8_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("out.txt");
        std::fs::write(&path, "中文ok").unwrap();

        let (off1, b1) = read_delta_chunk_with_eof(&path, 0, 1, true);
        assert_eq!(std::str::from_utf8(&b1).unwrap(), "中");
        assert_eq!(off1, 3);

        let (off2, b2) = read_delta_chunk_with_eof(&path, off1, 1, true);
        assert_eq!(std::str::from_utf8(&b2).unwrap(), "文");
        assert_eq!(off2, 6);

        let (off3, b3) = read_delta_chunk_with_eof(&path, off2, 1, true);
        assert_eq!(std::str::from_utf8(&b3).unwrap(), "o");
        assert_eq!(off3, 7);

        let (off4, b4) = read_delta_chunk_with_eof(&path, off3, 1, true);
        assert_eq!(std::str::from_utf8(&b4).unwrap(), "k");
        assert_eq!(off4, 8);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn temp_output_files_attach_stdin_writes_multiline_payload_and_cleans_up_on_drop() {
        let (mut temps, _out, _err) = TempOutputFiles::create().expect("create temp files");
        let payload = "line1\nline2\n中文\n";
        let mut reader = temps
            .attach_stdin(payload.as_bytes())
            .expect("attach stdin");
        let stdin_path = temps.stdin_path.clone().expect("stdin path recorded");
        let mut got = String::new();
        reader.read_to_string(&mut got).expect("read stdin file");
        assert_eq!(got, payload);
        drop(reader);
        drop(temps);
        assert!(
            !stdin_path.exists(),
            "temp stdin file must be unlinked on drop"
        );
    }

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

    #[test]
    fn cleanup_orphaned_shell_temp_files_removes_stale_foreign_files_and_preserves_own() {
        let dir =
            std::env::temp_dir().join(format!("elfin_orphan_sweep_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let other_pid = std::process::id().wrapping_add(99_999);
        let orphan = dir.join(format!("elfin_shell_{other_pid}_1_out.tmp"));
        let mine = dir.join(format!("elfin_shell_{}_1_out.tmp", std::process::id()));
        let unrelated = dir.join("other_app.tmp");
        std::fs::write(&orphan, "stale").unwrap();
        std::fs::write(&mine, "active").unwrap();
        std::fs::write(&unrelated, "keep").unwrap();

        let removed = cleanup_orphaned_shell_temp_files(&dir, Duration::ZERO);
        assert_eq!(removed, 1);
        assert!(
            !orphan.exists(),
            "orphan file from another PID must be removed"
        );
        assert!(mine.exists(), "current PID temp file must be preserved");
        assert!(unrelated.exists(), "unrelated file must be preserved");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let (temps, _out, _err) = TempOutputFiles::create().expect("create temp");
            let mode = std::fs::metadata(&temps.stdout_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "temp output file must be mode 0600");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
