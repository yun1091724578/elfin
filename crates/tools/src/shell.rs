//! Cooperatively cancellable `shell` tool with workspace `cwd` confinement, environment-variable
//! allowlisting, and OS process-tree termination:
//! - Clears the inherited parent environment by default and forwards only safe allowlisted
//!   variables (preventing API keys / tokens / secrets from leaking to child processes);
//! - Redirects stdout/stderr to bounded temporary files (zero OS pipe-buffer deadlock, zero
//!   background reader threads) and passes `Stdio::null()` for stdin;
//! - Enforces both request-level and engine-propagated `timeout_ms` deadlines;
//! - Kills the entire OS process tree (including detached grandchildren) on `CancelToken`, timeout,
//!   or future `Drop` via Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) on Windows
//!   and process-group `-TERM/-KILL` on Unix — with zero `tokio/process` or `windows-sys` bloat;
//! - Uses `cmd /D /S /C "<command>"` via `CommandExt::raw_arg` on Windows so quoted and compound
//!   commands are not mangled by MSVCRT escaping, and decodes Windows console/ANSI codepages
//!   cleanly when subprocess output is non-UTF-8;
//! - Offloads blocking subprocess spawn, termination/wait, and output file reads through
//!   [`crate::blocking::run_blocking_io`] so Tokio worker threads never block.
//!
//! **Security scope note**: this tool enforces workspace `cwd`, environment allowlisting, and
//! process-tree cleanup; it is **not** an OS kernel sandbox (Seatbelt/Landlock/AppContainer).

use crate::blocking::run_blocking_io;
use crate::config::ToolsPluginConfig;
use crate::sandbox::WorkspaceSandbox;
use cordis::core::CancelToken;
use cordis_agent_ir::{ToolDefinition, ToolExecutionOutput, ToolSpec, MAX_SAFE_TIMEOUT_MS};
use serde::Deserialize;
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
const POLL_INTERVAL: Duration = Duration::from_millis(15);

pub(crate) fn shell_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "shell".to_string(),
        description: "Run a shell command inside the workspace with timeout and cooperative cancellation. Captures stdout, stderr, and exit code.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command line to execute."
                },
                "cwd": {
                    "type": "string",
                    "description": "Optional working directory inside the workspace (default: workspace root)."
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional timeout in milliseconds (bounded by engine/config limits)."
                }
            },
            "required": ["command"],
            "additionalProperties": false
        }),
        strict: None,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellArgs {
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

struct TempOutputFiles {
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl TempOutputFiles {
    fn create() -> std::io::Result<(Self, File, File)> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir();
        let stdout_path = dir.join(format!("cordis_shell_{pid}_{seq}_out.tmp"));
        let stderr_path = dir.join(format!("cordis_shell_{pid}_{seq}_err.tmp"));
        let out_file = File::create(&stdout_path)?;
        let err_file = match File::create(&stderr_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = std::fs::remove_file(&stdout_path);
                return Err(e);
            }
        };
        Ok((
            Self {
                stdout_path,
                stderr_path,
            },
            out_file,
            err_file,
        ))
    }
}

impl Drop for TempOutputFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.stdout_path);
        let _ = std::fs::remove_file(&self.stderr_path);
    }
}

#[cfg(windows)]
mod win_os {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    pub(super) const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
    pub(super) const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const CP_UTF8: u32 = 65001;
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct JobObjectBasicLimitInformation {
        pub per_process_user_time_limit: i64,
        pub per_job_user_time_limit: i64,
        pub limit_flags: u32,
        pub minimum_working_set_size: usize,
        pub maximum_working_set_size: usize,
        pub active_process_limit: u32,
        pub affinity: usize,
        pub priority_class: u32,
        pub scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct IoCounters {
        pub read_operation_count: u64,
        pub write_operation_count: u64,
        pub other_operation_count: u64,
        pub read_transfer_count: u64,
        pub write_transfer_count: u64,
        pub other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct JobObjectExtendedLimitInformation {
        pub basic_limit_information: JobObjectBasicLimitInformation,
        pub io_info: IoCounters,
        pub process_memory_limit: usize,
        pub job_memory_limit: usize,
        pub peak_process_memory_used: usize,
        pub peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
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

    /// RAII wrapper around a Win32 Job Object configured with `KILL_ON_JOB_CLOSE`.
    pub(super) struct WinJobHandle(*mut c_void);

    // SAFETY: Win32 kernel HANDLEs are process-global opaque handles safe to transfer across
    // threads; access is exclusively owned by `ChildGuard`.
    unsafe impl Send for WinJobHandle {}

    impl WinJobHandle {
        pub(super) fn create() -> Option<Self> {
            // SAFETY: Passing NULL security attributes and NULL name creates an unnamed private job.
            let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if handle.is_null() {
                return None;
            }
            let job = Self(handle);
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` matches Win32 `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` layout exactly.
            let ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return None;
            }
            Some(job)
        }

        pub(super) fn assign(&self, child: &Child) -> bool {
            let proc_handle = child.as_raw_handle();
            // SAFETY: Both handles are valid live kernel handles.
            unsafe { AssignProcessToJobObject(self.0, proc_handle) != 0 }
        }

        pub(super) fn terminate(&self) {
            // SAFETY: Terminates every process (including detached descendants) assigned to the job.
            unsafe {
                let _ = TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for WinJobHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Releases owned Job Object handle; `KILL_ON_JOB_CLOSE` kills remaining members.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    pub(super) fn decode_codepage(bytes: &[u8], codepage: u32, strict: bool) -> Option<String> {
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

    pub(super) fn decode_windows_non_utf8(bytes: &[u8]) -> Option<String> {
        // SAFETY: Querying process console/ANSI codepages has no preconditions.
        let console_cp = unsafe { GetConsoleOutputCP() };
        let acp = unsafe { GetACP() };
        for strict in [true, false] {
            if let Some(s) = decode_codepage(bytes, console_cp, strict) {
                return Some(s);
            }
            if acp != console_cp {
                if let Some(s) = decode_codepage(bytes, acp, strict) {
                    return Some(s);
                }
            }
        }
        None
    }
}

/// RAII child-process guard ensuring the spawned OS process tree (including detached descendants on
/// Windows via Job Object) is killed and reaped even if the enclosing async future is dropped.
struct ChildGuard {
    child: Option<Child>,
    #[cfg(windows)]
    job: Option<win_os::WinJobHandle>,
}

impl ChildGuard {
    fn launch(cmd: &mut Command) -> std::io::Result<Self> {
        #[cfg(windows)]
        let job = win_os::WinJobHandle::create();

        let child = spawn_shell_child(cmd)?;

        #[cfg(windows)]
        let job = job.filter(|j| j.assign(&child));

        Ok(Self {
            child: Some(child),
            #[cfg(windows)]
            job,
        })
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => match child.try_wait()? {
                Some(status) => {
                    self.child = None;
                    // Drop the Windows Job Object right away so any lingering background descendant
                    // holding redirected stdout/stderr handles is terminated before temp cleanup.
                    #[cfg(windows)]
                    {
                        self.job.take();
                    }
                    Ok(Some(status))
                }
                None => Ok(None),
            },
            None => Ok(None),
        }
    }

    fn kill_and_reap(&mut self) {
        #[cfg(windows)]
        {
            if let Some(job) = self.job.take() {
                job.terminate();
                drop(job);
                if let Some(mut child) = self.child.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                return;
            }
        }
        if let Some(mut child) = self.child.take() {
            kill_process_tree(&mut child);
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Single pinned production `std::process::Command::spawn()` call site (tracked by `xtask arch`).
fn spawn_shell_child(cmd: &mut Command) -> std::io::Result<Child> {
    cmd.spawn()
}

pub(crate) async fn exec_shell(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
    request_timeout_ms: Option<u64>,
    cancel: &CancelToken,
) -> ToolExecutionOutput {
    if !cfg.enable_shell {
        return ToolExecutionOutput::err_text("shell tool is disabled by workspace configuration");
    }
    let parsed: ShellArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => return ToolExecutionOutput::err_text(format!("invalid shell arguments: {e}")),
    };
    let command_text = parsed.command.trim_matches(['\r', '\n']);
    if command_text.trim().is_empty() {
        return ToolExecutionOutput::err_text("shell command must be non-empty");
    }
    if command_text.contains('\0') {
        return ToolExecutionOutput::err_text("shell command must not contain NUL bytes");
    }
    #[cfg(windows)]
    if command_text.contains('\r') || command_text.contains('\n') {
        return ToolExecutionOutput::err_text(
            "Windows cmd.exe shell commands must be single-line; chain multiple commands with `&&`",
        );
    }

    let cwd = match parsed.cwd.as_deref() {
        Some(dir) => match sandbox.resolve_existing(dir) {
            Ok(p) if p.is_dir() => p,
            Ok(p) => {
                return ToolExecutionOutput::err_text(format!(
                    "cwd `{}` is not a directory",
                    sandbox.display_rel(&p)
                ));
            }
            Err(e) => return ToolExecutionOutput::err_text(e.to_string()),
        },
        None => sandbox.root().to_path_buf(),
    };

    if cancel.is_cancelled() {
        return ToolExecutionOutput::err_text("shell command cancelled before start");
    }

    let effective_timeout_ms = compute_effective_timeout_ms(
        cfg.default_shell_timeout_ms,
        parsed.timeout_ms,
        request_timeout_ms,
    );
    let deadline = Instant::now() + Duration::from_millis(effective_timeout_ms);
    let max_output_bytes = cfg.max_shell_output_bytes;

    let cmd_owned = command_text.to_string();
    let cfg_owned = cfg.clone();
    let spawned = run_blocking_io(cancel.clone(), move |_| {
        let (temp_files, stdout_file, stderr_file) = TempOutputFiles::create()
            .map_err(|e| format!("failed to create shell output temp files: {e}"))?;
        let mut cmd = build_shell_command(&cmd_owned, &cwd, &cfg_owned, stdout_file, stderr_file);
        let guard = ChildGuard::launch(&mut cmd)
            .map_err(|e| format!("failed to spawn shell command: {e}"))?;
        Ok::<(TempOutputFiles, ChildGuard), String>((temp_files, guard))
    })
    .await;

    let (temp_files, mut guard) = match spawned {
        Ok(Ok(pair)) => pair,
        Ok(Err(msg)) => return ToolExecutionOutput::err_text(msg),
        Err(err) => return ToolExecutionOutput::err_text(err.to_string()),
    };

    loop {
        match guard.try_wait() {
            Ok(Some(status)) => {
                let (stdout, stderr) =
                    collect_outputs_offloaded(None, temp_files, max_output_bytes).await;
                let code = status.code().unwrap_or(-1);
                let formatted = format_shell_output(code, &stdout, &stderr);
                return if status.success() {
                    ToolExecutionOutput::ok_text(formatted)
                } else {
                    ToolExecutionOutput::err_text(formatted)
                };
            }
            Ok(None) => {}
            Err(e) => {
                let _ = collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes).await;
                return ToolExecutionOutput::err_text(format!(
                    "failed polling shell process status: {e}"
                ));
            }
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let (stdout, stderr) =
                    collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes).await;
                return ToolExecutionOutput::err_text(format!(
                    "[shell cancelled]\n{}",
                    format_partial_streams(&stdout, &stderr)
                ));
            }
            _ = tokio::time::sleep_until(deadline) => {
                let (stdout, stderr) =
                    collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes).await;
                return ToolExecutionOutput::err_text(format!(
                    "[shell timed out after {effective_timeout_ms}ms]\n{}",
                    format_partial_streams(&stdout, &stderr)
                ));
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}

async fn collect_outputs_offloaded(
    guard: Option<ChildGuard>,
    temp_files: TempOutputFiles,
    max_output_bytes: usize,
) -> (String, String) {
    // Cleanup & output reads MUST finish even when the tool's cancel token is already cancelled.
    run_blocking_io(CancelToken::new(), move |_| {
        if let Some(mut g) = guard {
            g.kill_and_reap();
        }
        let stdout = read_bounded_file(&temp_files.stdout_path, max_output_bytes);
        let stderr = read_bounded_file(&temp_files.stderr_path, max_output_bytes);
        drop(temp_files);
        (stdout, stderr)
    })
    .await
    .unwrap_or_default()
}

fn compute_effective_timeout_ms(
    default_ms: u64,
    arg_ms: Option<u64>,
    request_ms: Option<u64>,
) -> u64 {
    let mut ms = arg_ms.unwrap_or(default_ms);
    if let Some(req) = request_ms {
        ms = ms.min(req);
    }
    ms.clamp(1, MAX_SAFE_TIMEOUT_MS)
}

pub(crate) fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "PRIVATE",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

fn is_allowed_env_name(name: &OsStr, allowlist: &[String]) -> bool {
    let Some(s) = name.to_str() else {
        return false;
    };
    if is_sensitive_env_name(s) {
        return false;
    }
    if s.starts_with("LC_") {
        return true;
    }
    allowlist.iter().any(|allowed| {
        if cfg!(windows) {
            allowed.eq_ignore_ascii_case(s)
        } else {
            allowed == s
        }
    })
}

fn apply_shell_env(cmd: &mut Command, cfg: &ToolsPluginConfig) {
    if cfg.shell_inherit_all_env {
        return;
    }
    cmd.env_clear();
    for (k, v) in std::env::vars_os() {
        if is_allowed_env_name(&k, &cfg.shell_env_allowlist) {
            cmd.env(k, v);
        }
    }
}

#[cfg(windows)]
fn build_shell_command(
    command: &str,
    cwd: &Path,
    cfg: &ToolsPluginConfig,
    stdout: File,
    stderr: File,
) -> Command {
    use std::os::windows::process::CommandExt;
    let comspec = std::env::var_os("COMSPEC").unwrap_or_else(|| std::ffi::OsString::from("cmd"));
    let mut cmd = Command::new(comspec);
    // Strip Windows extended-length prefix `\\?\` when passing cwd to `cmd.exe`, which rejects
    // `\\?\` paths as current directories in some shells/subcommands.
    let clean_cwd = strip_windows_verbatim_prefix(cwd);
    // `/D` disables AutoRun registry commands; `/S` guarantees `cmd /C` strips ONLY the single
    // outer quote pair we supply via `raw_arg`, preserving all internal quotes and metacharacters.
    cmd.args(["/D", "/S", "/C"])
        .raw_arg(format!("\"{command}\""))
        .current_dir(clean_cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    apply_shell_env(&mut cmd, cfg);
    cmd
}

#[cfg(unix)]
fn build_shell_command(
    command: &str,
    cwd: &Path,
    cfg: &ToolsPluginConfig,
    stdout: File,
    stderr: File,
) -> Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new("sh");
    cmd.args(["-c", command])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .process_group(0);
    apply_shell_env(&mut cmd, cfg);
    cmd
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{stripped}"))
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

#[cfg(windows)]
fn kill_process_tree(child: &mut Child) {
    let pid = child.id().to_string();
    let _ = Command::new("taskkill")
        .args(["/PID", &pid, "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn kill_process_tree(child: &mut Child) {
    let pgid = format!("-{}", child.id());
    let _ = Command::new("kill")
        .args(["-TERM", &pgid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    for _ in 0..10 {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = Command::new("kill")
        .args(["-KILL", &pgid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

fn decode_shell_bytes(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    #[cfg(windows)]
    if let Some(decoded) = win_os::decode_windows_non_utf8(bytes) {
        return decoded;
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Read up to `max_bytes` from a temporary output file, keeping head + tail when oversized.
fn read_bounded_file(path: &Path, max_bytes: usize) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
    if len == 0 {
        return String::new();
    }
    if len <= max_bytes {
        let mut buf = Vec::with_capacity(len);
        let _ = file.read_to_end(&mut buf);
        return decode_shell_bytes(&buf);
    }
    let head_len = (max_bytes * 2) / 5;
    let tail_len = max_bytes.saturating_sub(head_len);
    let mut head = vec![0u8; head_len];
    let _ = file.read_exact(&mut head);
    let mut tail = vec![0u8; tail_len];
    if file.seek(SeekFrom::Start((len - tail_len) as u64)).is_ok() {
        let _ = file.read_exact(&mut tail);
    }
    let omitted = len.saturating_sub(head_len + tail_len);
    format!(
        "{}\n[... {omitted} bytes omitted (total {len} bytes) ...]\n{}",
        decode_shell_bytes(&head),
        decode_shell_bytes(&tail)
    )
}

fn format_shell_output(exit_code: i32, stdout: &str, stderr: &str) -> String {
    let mut out = format!("exit_code: {exit_code}");
    if !stdout.is_empty() {
        out.push_str("\n--- stdout ---\n");
        out.push_str(stdout.trim_end_matches(['\r', '\n']));
    }
    if !stderr.is_empty() {
        out.push_str("\n--- stderr ---\n");
        out.push_str(stderr.trim_end_matches(['\r', '\n']));
    }
    out
}

fn format_partial_streams(stdout: &str, stderr: &str) -> String {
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
    fn sensitive_env_filter_blocks_secrets_and_allows_safe_vars() {
        let allow = crate::config::default_shell_env_allowlist();
        assert!(is_allowed_env_name(OsStr::new("PATH"), &allow));
        assert!(is_allowed_env_name(OsStr::new("LC_MESSAGES"), &allow));
        assert!(!is_allowed_env_name(OsStr::new("DEEPSEEK_API_KEY"), &allow));
        assert!(!is_allowed_env_name(OsStr::new("OPENAI_API_KEY"), &allow));
        assert!(!is_allowed_env_name(OsStr::new("GITHUB_TOKEN"), &allow));
        assert!(!is_allowed_env_name(
            OsStr::new("AWS_SECRET_ACCESS_KEY"),
            &allow
        ));
        assert!(!is_allowed_env_name(OsStr::new("DB_PASSWORD"), &allow));
    }

    #[cfg(windows)]
    #[test]
    fn win32_job_object_struct_size_and_gbk_codepage_decoding() {
        let expected_size = if cfg!(target_pointer_width = "64") {
            144
        } else {
            112
        };
        assert_eq!(
            std::mem::size_of::<win_os::JobObjectExtendedLimitInformation>(),
            expected_size
        );
        // Verify GBK (CP936) bytes for "你好世界" decode losslessly via MultiByteToWideChar.
        let gbk_bytes = b"\xc4\xe3\xba\xc3\xca\xc0\xbd\xe7";
        if let Some(decoded) = win_os::decode_codepage(gbk_bytes, 936, true) {
            assert_eq!(decoded, "你好世界");
        }
    }
}
