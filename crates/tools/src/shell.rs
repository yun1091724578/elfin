//! Workspace-confined, cooperatively cancellable `shell` tool:
//! - Redirects stdout/stderr to bounded temporary files (zero OS pipe-buffer deadlock, zero
//!   background reader threads) and passes `Stdio::null()` for stdin;
//! - Enforces both request-level and engine-propagated `timeout_ms` deadlines;
//! - Kills the entire OS process tree on `CancelToken`, timeout, or future `Drop` (via RAII
//!   `ChildGuard`), using `taskkill /PID <pid> /T /F` on Windows and process-group `-TERM/-KILL`
//!   on Unix — with zero `tokio/process` or `windows-sys` dependency bloat.

use crate::config::ToolsPluginConfig;
use crate::sandbox::WorkspaceSandbox;
use cordis::core::CancelToken;
use cordis_agent_ir::{ToolDefinition, ToolExecutionOutput, ToolSpec, MAX_SAFE_TIMEOUT_MS};
use serde::Deserialize;
use serde_json::{json, Value};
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

/// RAII child-process guard ensuring the spawned OS process tree is killed and reaped even if
/// the enclosing async future is dropped abruptly.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => match child.try_wait()? {
                Some(status) => {
                    self.child = None;
                    Ok(Some(status))
                }
                None => Ok(None),
            },
            None => Ok(None),
        }
    }

    fn kill_and_reap(&mut self) {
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
    if parsed.command.trim().is_empty() {
        return ToolExecutionOutput::err_text("shell command must be non-empty");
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
            Err(e) => return ToolExecutionOutput::err_text(e),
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

    let (temp_files, stdout_file, stderr_file) = match TempOutputFiles::create() {
        Ok(tuple) => tuple,
        Err(e) => {
            return ToolExecutionOutput::err_text(format!(
                "failed to create shell output temp files: {e}"
            ));
        }
    };

    let mut cmd = build_shell_command(&parsed.command, &cwd, stdout_file, stderr_file);
    let child = match spawn_shell_child(&mut cmd) {
        Ok(c) => c,
        Err(e) => {
            return ToolExecutionOutput::err_text(format!("failed to spawn shell command: {e}"));
        }
    };
    let mut guard = ChildGuard::new(child);

    loop {
        match guard.try_wait() {
            Ok(Some(status)) => {
                let stdout = read_bounded_file(&temp_files.stdout_path, cfg.max_shell_output_bytes);
                let stderr = read_bounded_file(&temp_files.stderr_path, cfg.max_shell_output_bytes);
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
                guard.kill_and_reap();
                return ToolExecutionOutput::err_text(format!(
                    "failed polling shell process status: {e}"
                ));
            }
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                guard.kill_and_reap();
                let stdout = read_bounded_file(&temp_files.stdout_path, cfg.max_shell_output_bytes);
                let stderr = read_bounded_file(&temp_files.stderr_path, cfg.max_shell_output_bytes);
                return ToolExecutionOutput::err_text(format!(
                    "[shell cancelled]\n{}",
                    format_partial_streams(&stdout, &stderr)
                ));
            }
            _ = tokio::time::sleep_until(deadline) => {
                guard.kill_and_reap();
                let stdout = read_bounded_file(&temp_files.stdout_path, cfg.max_shell_output_bytes);
                let stderr = read_bounded_file(&temp_files.stderr_path, cfg.max_shell_output_bytes);
                return ToolExecutionOutput::err_text(format!(
                    "[shell timed out after {effective_timeout_ms}ms]\n{}",
                    format_partial_streams(&stdout, &stderr)
                ));
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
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

#[cfg(windows)]
fn build_shell_command(command: &str, cwd: &Path, stdout: File, stderr: File) -> Command {
    let mut cmd = Command::new("cmd");
    // Strip Windows extended-length prefix `\\?\` when passing cwd to `cmd.exe`, which rejects
    // `\\?\` paths as current directories in some shells/subcommands.
    let clean_cwd = strip_windows_verbatim_prefix(cwd);
    cmd.args(["/D", "/C", command])
        .current_dir(clean_cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    cmd
}

#[cfg(unix)]
fn build_shell_command(command: &str, cwd: &Path, stdout: File, stderr: File) -> Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new("sh");
    cmd.args(["-c", command])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .process_group(0);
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
        return String::from_utf8_lossy(&buf).into_owned();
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
        String::from_utf8_lossy(&head),
        String::from_utf8_lossy(&tail)
    )
}

fn format_shell_output(exit_code: i32, stdout: &str, stderr: &str) -> String {
    let mut out = format!("exit_code: {exit_code}");
    if !stdout.is_empty() {
        out.push_str("\n--- stdout ---\n");
        out.push_str(stdout.trim_end_matches('\n'));
    }
    if !stderr.is_empty() {
        out.push_str("\n--- stderr ---\n");
        out.push_str(stderr.trim_end_matches('\n'));
    }
    out
}

fn format_partial_streams(stdout: &str, stderr: &str) -> String {
    let mut out = String::new();
    if !stdout.is_empty() {
        out.push_str("--- stdout ---\n");
        out.push_str(stdout.trim_end_matches('\n'));
    }
    if !stderr.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("--- stderr ---\n");
        out.push_str(stderr.trim_end_matches('\n'));
    }
    if out.is_empty() {
        "(no output captured)".to_string()
    } else {
        out
    }
}
