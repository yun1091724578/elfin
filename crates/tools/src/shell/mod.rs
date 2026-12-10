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
//!   [`corin::core::run_blocking_io`] so Tokio worker threads never block.
//!
//! **Security scope note**: this tool enforces workspace `cwd`, environment allowlisting, and
//! process-tree cleanup; it is **not** an OS kernel sandbox (Seatbelt/Landlock/AppContainer).

mod platform;
use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::sandbox::WorkspaceSandbox;
use corin::core::{run_blocking_io, BlockingError, CancelToken, PushOutcome, StreamSink};
use corin_process::{JobLimits, ManagedChild};
use elfin_ir::{
    ToolDefinition, ToolExecutionOutput, ToolOutputStreamKind, ToolSpec, ToolStreamFrame,
    MAX_SAFE_TIMEOUT_MS,
};
#[cfg(test)]
use platform::shell_exit_hint;
use platform::{
    build_shell_command, decode_shell_bytes, format_partial_streams, format_shell_output,
    read_bounded_file, read_up_to, resolve_shell_program, validate_shell_env_overrides,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
const POLL_INTERVAL: Duration = Duration::from_millis(15);

pub(crate) fn shell_spec(cfg: &ToolsPluginConfig) -> ToolSpec {
    let description = match resolve_shell_program(cfg) {
        "cmd" => "Run a single-line Windows cmd.exe command in workspace (use search_files/read_file/edit_file instead of Unix grep/ls/cat/sed/head).",
        "pwsh" | "powershell" => "Run a PowerShell command (single-line or multi-line) in workspace with timeout and cancellation.",
        "bash" => "Run a bash -c command in workspace with timeout and cancellation.",
        _ => "Run a sh -c command in workspace with timeout and cancellation.",
    };
    ToolSpec::serial(ToolDefinition {
        name: "shell".to_string(),
        description: description.to_string(),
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
                },
                "env": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Optional controlled per-call environment variable overrides (protected system/loader vars are rejected)."
                }
            },
            "required": ["command"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_destructive(true)
    .with_open_world(true)
    .with_source("builtin")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellArgs {
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

struct TempOutputFiles {
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl TempOutputFiles {
    fn create() -> std::io::Result<(Self, File, File)> {
        let pid = std::process::id();
        let dir = std::env::temp_dir();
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
}

fn open_temp_output_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

impl Drop for TempOutputFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.stdout_path);
        let _ = std::fs::remove_file(&self.stderr_path);
    }
}

/// Single pinned production `std::process::Command::spawn()` call site (tracked by `xtask arch`).
fn spawn_shell_child(cmd: &mut Command) -> std::io::Result<Child> {
    cmd.spawn()
}

fn launch_managed_shell(cmd: &mut Command) -> std::io::Result<ManagedChild> {
    let child = spawn_shell_child(cmd)?;
    ManagedChild::attach(child, JobLimits::default())
}

pub(crate) async fn exec_shell_with_sink(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
    request_timeout_ms: Option<u64>,
    cancel: &CancelToken,
    sink: Option<&StreamSink>,
) -> ToolExecOutcome {
    if !cfg.enable_shell {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "shell tool is disabled by workspace configuration",
        ));
    }
    let parsed: ShellArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "invalid shell arguments: {e}"
            )));
        }
    };
    let command_text = parsed.command.trim_matches(['\r', '\n']);
    if command_text.trim().is_empty() {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "shell command must be non-empty",
        ));
    }
    if command_text.contains('\0') {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "shell command must not contain NUL bytes",
        ));
    }
    let shell_prog = resolve_shell_program(cfg);
    if shell_prog == "cmd" && (command_text.contains('\r') || command_text.contains('\n')) {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "Windows cmd.exe shell commands must be single-line; chain commands with `&&` or configure `shell_program: \"pwsh\"` for multi-line commands.",
        ));
    }
    if let Err(msg) = validate_shell_env_overrides(&parsed.env) {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg));
    }
    if parsed.timeout_ms == Some(0) {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "shell timeout_ms must be >= 1",
        ));
    }

    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "shell command cancelled before start".to_string(),
        };
    }

    let started = Instant::now();
    let effective_timeout_ms = compute_effective_timeout_ms(
        cfg.default_shell_timeout_ms,
        cfg.max_shell_timeout_ms,
        parsed.timeout_ms,
        request_timeout_ms,
    );
    let deadline = started + Duration::from_millis(effective_timeout_ms);
    let max_output_bytes = cfg.max_shell_output_bytes;

    let cmd_owned = command_text.to_string();
    let cfg_owned = cfg.clone();
    let sandbox_owned = sandbox.clone();
    let cwd_arg = parsed.cwd;
    let extra_env = parsed.env;
    enum SpawnOutcome {
        Spawned(ManagedChild, TempOutputFiles, String),
        Cancelled {
            certainty: &'static str,
            message: String,
        },
        Failed(String),
    }
    let spawned = run_blocking_io(cancel.clone(), move |task_cancel| {
        if task_cancel.is_cancelled() {
            return SpawnOutcome::Cancelled {
                certainty: "not_executed",
                message: "shell command cancelled before start".to_string(),
            };
        }
        let cwd = match cwd_arg.as_deref() {
            Some(dir) => match sandbox_owned.resolve_existing(dir) {
                Ok(p) if p.is_dir() => p,
                Ok(p) => {
                    return SpawnOutcome::Failed(format!(
                        "cwd `{}` is not a directory",
                        sandbox_owned.display_rel(&p)
                    ));
                }
                Err(e) => return SpawnOutcome::Failed(e.to_string()),
            },
            None => sandbox_owned.root().to_path_buf(),
        };
        let cwd_rel = sandbox_owned.display_rel(&cwd);
        let (temp_files, stdout_file, stderr_file) = match TempOutputFiles::create() {
            Ok(v) => v,
            Err(e) => {
                return SpawnOutcome::Failed(format!(
                    "failed to create shell output temp files: {e}"
                ));
            }
        };
        let mut cmd = build_shell_command(
            &cmd_owned,
            &cwd,
            &cfg_owned,
            &extra_env,
            stdout_file,
            stderr_file,
        );
        let mut guard = match launch_managed_shell(&mut cmd) {
            Ok(g) => g,
            Err(e) => return SpawnOutcome::Failed(format!("failed to spawn shell command: {e}")),
        };
        if task_cancel.is_cancelled() {
            guard.terminate_and_reap();
            drop(temp_files);
            return SpawnOutcome::Cancelled {
                certainty: "unknown",
                message: "shell command cancelled immediately after spawn".to_string(),
            };
        }
        // Return `guard` before `temp_files` so any future drop terminates the child before unlinking.
        SpawnOutcome::Spawned(guard, temp_files, cwd_rel)
    })
    .await;

    let (mut guard, temp_files, cwd_rel) = match spawned {
        Ok(SpawnOutcome::Spawned(guard, temp_files, cwd_rel)) => (guard, temp_files, cwd_rel),
        Ok(SpawnOutcome::Cancelled { certainty, message }) => {
            return ToolExecOutcome::Cancelled { certainty, message };
        }
        Ok(SpawnOutcome::Failed(msg)) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg));
        }
        Err(BlockingError::CancelledBeforeStart(msg)) => {
            return ToolExecOutcome::Cancelled {
                certainty: "not_executed",
                message: msg,
            };
        }
        Err(BlockingError::CancelledInFlight(msg)) => {
            return ToolExecOutcome::Cancelled {
                certainty: "unknown",
                message: msg,
            };
        }
        Err(BlockingError::Failed(msg)) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg));
        }
    };

    let mut stream_cursor = ShellStreamCursor::new(max_output_bytes);

    loop {
        if let Some(stream_sink) = sink {
            let _ = stream_new_shell_deltas(
                &temp_files,
                &mut stream_cursor,
                stream_sink,
                cancel,
                deadline,
                false,
            )
            .await;
        }
        match guard.try_wait() {
            Ok(Some(status)) => {
                if let Some(max_temp_bytes) =
                    check_disk_safety_cap(&temp_files, max_output_bytes).await
                {
                    let (stdout, stderr) =
                        collect_outputs_offloaded(None, temp_files, max_output_bytes).await;
                    return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                        "[shell output exceeded disk safety cap ({max_temp_bytes} bytes); command killed]\n{}",
                        format_partial_streams(&stdout, &stderr)
                    )));
                }
                if let Some(stream_sink) = sink {
                    while stream_new_shell_deltas(
                        &temp_files,
                        &mut stream_cursor,
                        stream_sink,
                        cancel,
                        deadline,
                        true,
                    )
                    .await
                    {}
                }
                let (stdout, stderr) =
                    collect_outputs_offloaded(None, temp_files, max_output_bytes).await;
                let code = status.code().unwrap_or(-1);
                let formatted = format_shell_output(code, &stdout, &stderr);
                let out = if status.success() {
                    ToolExecutionOutput::ok_text(formatted)
                } else {
                    ToolExecutionOutput::err_text(formatted)
                }
                .with_metadata(json!({
                    "exit_code": code,
                    "timed_out": false,
                    "duration_ms": started.elapsed().as_millis() as u64,
                    "cwd": cwd_rel,
                    "shell_program": shell_prog,
                }));
                return ToolExecOutcome::Completed(out);
            }
            Ok(None) => {
                if let Some(max_temp_bytes) =
                    check_disk_safety_cap(&temp_files, max_output_bytes).await
                {
                    let (stdout, stderr) =
                        collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes).await;
                    return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                        "[shell output exceeded disk safety cap ({max_temp_bytes} bytes); command killed]\n{}",
                        format_partial_streams(&stdout, &stderr)
                    )));
                }
            }
            Err(e) => {
                let _ = collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes).await;
                return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                    "failed polling shell process status: {e}"
                )));
            }
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // If the child process already exited before termination, preserve its real outcome.
                if let Ok(Some(status)) = guard.try_wait() {
                    if let Some(max_temp_bytes) =
                        check_disk_safety_cap(&temp_files, max_output_bytes).await
                    {
                        let (stdout, stderr) =
                            collect_outputs_offloaded(None, temp_files, max_output_bytes).await;
                        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                            "[shell output exceeded disk safety cap ({max_temp_bytes} bytes); command killed]\n{}",
                            format_partial_streams(&stdout, &stderr)
                        )));
                    }
                    let (stdout, stderr) =
                        collect_outputs_offloaded(None, temp_files, max_output_bytes).await;
                    let code = status.code().unwrap_or(-1);
                    let formatted = format_shell_output(code, &stdout, &stderr);
                    let out = if status.success() {
                        ToolExecutionOutput::ok_text(formatted)
                    } else {
                        ToolExecutionOutput::err_text(formatted)
                    }
                    .with_metadata(json!({
                    "exit_code": code,
                    "timed_out": false,
                    "duration_ms": started.elapsed().as_millis() as u64,
                    "cwd": cwd_rel,
                    "shell_program": shell_prog,
                }));
                    return ToolExecOutcome::Completed(out);
                }
                let (stdout, stderr) =
                    collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes).await;
                return ToolExecOutcome::Cancelled {
                    certainty: "unknown",
                    message: format!(
                        "[shell cancelled]\n{}",
                        format_partial_streams(&stdout, &stderr)
                    ),
                };
            }
            _ = tokio::time::sleep_until(deadline) => {
                let (stdout, stderr) =
                    collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes).await;
                let max_allowed = cfg.max_shell_timeout_ms.max(cfg.default_shell_timeout_ms);
                let retry_hint = if effective_timeout_ms < max_allowed {
                    format!(" and retry with a larger `timeout_ms` (up to {max_allowed}ms)")
                } else {
                    String::new()
                };
                return ToolExecOutcome::Completed(
                    ToolExecutionOutput::err_text(format!(
                        "[shell timed out after {effective_timeout_ms}ms]\n{}\n[hint: avoid running the entire test suite at once; \
                         run targeted test files with `-x --maxfail=5`{retry_hint}; \
                         the command was killed and its partial output is shown above]",
                        format_partial_streams(&stdout, &stderr)
                    ))
                    .with_metadata(json!({
                        "timed_out": true,
                        "timeout_ms": effective_timeout_ms,
                        "duration_ms": started.elapsed().as_millis() as u64,
                        "cwd": cwd_rel,
                        "shell_program": shell_prog,
                    })),
                );
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}

async fn check_disk_safety_cap(
    temp_files: &TempOutputFiles,
    max_output_bytes: usize,
) -> Option<u64> {
    let max_temp_bytes: u64 = (max_output_bytes as u64)
        .saturating_mul(16)
        .max(16 * 1024 * 1024);
    let out_p = temp_files.stdout_path.clone();
    let err_p = temp_files.stderr_path.clone();
    if let Ok(total_disk_bytes) = run_blocking_io(CancelToken::new(), move |_| {
        temp_files_total_bytes(&out_p, &err_p)
    })
    .await
    {
        if total_disk_bytes > max_temp_bytes {
            return Some(max_temp_bytes);
        }
    }
    None
}

struct ShellStreamCursor {
    stdout_offset: u64,
    stderr_offset: u64,
    streamed_bytes: usize,
    max_output_bytes: usize,
}

impl ShellStreamCursor {
    fn new(max_output_bytes: usize) -> Self {
        Self {
            stdout_offset: 0,
            stderr_offset: 0,
            streamed_bytes: 0,
            max_output_bytes,
        }
    }
}

async fn stream_new_shell_deltas(
    temp_files: &TempOutputFiles,
    cursor: &mut ShellStreamCursor,
    sink: &StreamSink,
    cancel: &CancelToken,
    deadline: Instant,
    is_final: bool,
) -> bool {
    let max_output_bytes = cursor.max_output_bytes;
    let stdout_offset = &mut cursor.stdout_offset;
    let stderr_offset = &mut cursor.stderr_offset;
    let streamed_bytes = &mut cursor.streamed_bytes;
    if *streamed_bytes >= max_output_bytes {
        return false;
    }
    let out_path = temp_files.stdout_path.clone();
    let err_path = temp_files.stderr_path.clone();
    let out_off = *stdout_offset;
    let err_off = *stderr_offset;
    let budget = max_output_bytes.saturating_sub(*streamed_bytes).min(8192);
    let Ok((new_out_off, out_bytes, new_err_off, err_bytes)) =
        run_blocking_io(CancelToken::new(), move |_| {
            let (o_off, o_bytes) = read_delta_chunk(&out_path, out_off, budget);
            let rem = budget.saturating_sub(o_bytes.len());
            let (e_off, e_bytes) = read_delta_chunk(&err_path, err_off, rem);
            (o_off, o_bytes, e_off, e_bytes)
        })
        .await
    else {
        return false;
    };

    let mut sent_any = false;
    let slice_deadline = if is_final {
        deadline.min(Instant::now() + Duration::from_secs(5))
    } else {
        deadline.min(Instant::now() + POLL_INTERVAL)
    };

    for (bytes, new_off, offset_slot, kind) in [
        (
            out_bytes,
            new_out_off,
            stdout_offset,
            ToolOutputStreamKind::Stdout,
        ),
        (
            err_bytes,
            new_err_off,
            stderr_offset,
            ToolOutputStreamKind::Stderr,
        ),
    ] {
        if bytes.is_empty() {
            continue;
        }
        let text = decode_shell_bytes(&bytes);
        let Ok(val) = serde_json::to_value(ToolStreamFrame::Delta {
            stream: kind,
            delta: text,
        }) else {
            continue;
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return false,
            res = sink.send(val) => {
                match res {
                    PushOutcome::Sent => {
                        *offset_slot = new_off;
                        *streamed_bytes = streamed_bytes.saturating_add(bytes.len());
                        sent_any = true;
                    }
                    PushOutcome::Pending => {
                        return sent_any;
                    }
                    PushOutcome::Gone => {
                        *streamed_bytes = max_output_bytes;
                        return false;
                    }
                }
            }
            _ = tokio::time::sleep_until(slice_deadline) => {
                // Backpressure: leave offset untouched so the next poll retries these bytes.
                return sent_any;
            }
        }
    }
    sent_any
}

fn temp_files_total_bytes(out_path: &Path, err_path: &Path) -> u64 {
    let out_len = std::fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
    let err_len = std::fs::metadata(err_path).map(|m| m.len()).unwrap_or(0);
    out_len.saturating_add(err_len)
}

fn read_delta_chunk(path: &Path, offset: u64, max_bytes: usize) -> (u64, Vec<u8>) {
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
    let buf = read_up_to(&mut file, max_bytes);
    let usable = split_streamable_chunk(&buf);
    (offset.saturating_add(usable as u64), buf[..usable].to_vec())
}

fn split_streamable_chunk(buf: &[u8]) -> usize {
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

async fn collect_outputs_offloaded(
    guard: Option<ManagedChild>,
    temp_files: TempOutputFiles,
    max_output_bytes: usize,
) -> (String, String) {
    // Cleanup & output reads MUST finish even when the tool's cancel token is already cancelled.
    run_blocking_io(CancelToken::new(), move |_| {
        if let Some(mut g) = guard {
            g.terminate_and_reap();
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
    max_ms: u64,
    arg_ms: Option<u64>,
    request_ms: Option<u64>,
) -> u64 {
    let cap_ms = max_ms.max(default_ms).max(1);
    let mut ms = match arg_ms {
        Some(arg) => arg.min(cap_ms),
        None => default_ms.min(cap_ms),
    };
    if let Some(req) = request_ms {
        ms = ms.min(req);
    }
    ms.clamp(1, MAX_SAFE_TIMEOUT_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin_process::is_allowed_env_name;
    use std::ffi::OsStr;

    #[test]
    fn default_shell_env_allowlist_blocks_secrets_and_allows_safe_vars() {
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

    #[test]
    fn split_streamable_chunk_handles_utf8_split_and_gbk_without_stalling() {
        // UTF-8 3-byte char '中' (E4 B8 AD) split after 2 bytes holds back trailing partial bytes.
        let split_utf8 = b"ok\xE4\xB8";
        assert_eq!(split_streamable_chunk(split_utf8), 2);
        // Non-UTF-8 GBK bytes ("你好" = C4 E3 BA C3) advance immediately instead of stalling offset.
        let gbk = b"\xC4\xE3\xBA\xC3";
        assert_eq!(split_streamable_chunk(gbk), 4);
    }

    #[cfg(windows)]
    #[test]
    fn win32_gbk_codepage_decoding() {
        // Verify GBK (CP936) bytes for "你好世界" decode losslessly via MultiByteToWideChar.
        let gbk_bytes = b"\xc4\xe3\xba\xc3\xca\xc0\xbd\xe7";
        if let Some(decoded) = platform::win_os::decode_codepage(gbk_bytes, 936, true) {
            assert_eq!(decoded, "你好世界");
        }
    }

    #[test]
    fn shell_exit_hint_covers_windows_cmd_not_found_and_syntax_errors() {
        let en = shell_exit_hint(
            1,
            "",
            "'grep' is not recognized as an internal or external command",
        );
        assert!(en.contains("command not found"), "{en}");
        assert!(en.contains("search_files"), "{en}");

        let zh = shell_exit_hint(1, "", "'ls' 不是内部或外部命令，也不是可运行的程序");
        assert!(zh.contains("command not found"), "{zh}");

        let code_9009 = shell_exit_hint(9009, "", "");
        assert!(code_9009.contains("command not found"), "{code_9009}");

        let syn_en = shell_exit_hint(1, "", "The syntax of the command is incorrect.");
        assert!(syn_en.contains("Windows cmd.exe syntax error"), "{syn_en}");

        let syn_zh = shell_exit_hint(1, "", "命令语法不正确。");
        assert!(syn_zh.contains("Windows cmd.exe syntax error"), "{syn_zh}");

        let py_inline = shell_exit_hint(
            1,
            "",
            "File \"<string>\", line 1\n    @define\\nclass A:\nSyntaxError: invalid syntax",
        );
        assert!(
            py_inline.contains("inline `python -c` syntax error"),
            "{py_inline}"
        );
        assert!(py_inline.contains("write_file"), "{py_inline}");

        let ruff_missing = shell_exit_hint(1, "", "No module named 'ruff'");
        assert!(
            ruff_missing.contains("optional linter/formatter is not installed"),
            "{ruff_missing}"
        );

        let mypy_missing = shell_exit_hint(
            1,
            "",
            "'mypy' is not recognized as an internal or external command",
        );
        assert!(
            mypy_missing.contains("optional linter/formatter is not installed"),
            "{mypy_missing}"
        );
    }

    #[test]
    fn compute_effective_timeout_ms_honors_arg_up_to_max_and_respects_request_cap() {
        assert_eq!(
            compute_effective_timeout_ms(30_000, 180_000, None, None),
            30_000
        );
        assert_eq!(
            compute_effective_timeout_ms(30_000, 180_000, Some(90_000), None),
            90_000
        );
        assert_eq!(
            compute_effective_timeout_ms(30_000, 180_000, Some(300_000), None),
            180_000
        );
        assert_eq!(
            compute_effective_timeout_ms(30_000, 180_000, Some(90_000), Some(60_000)),
            60_000
        );
    }

    #[tokio::test]
    async fn stream_new_shell_deltas_never_drops_chunks_under_backpressure() {
        let dir =
            std::env::temp_dir().join(format!("elfin_shell_bp_{}_{}", std::process::id(), 9991));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out_path = dir.join("out.txt");
        let err_path = dir.join("err.txt");
        std::fs::write(&out_path, b"chunk-1-payload").unwrap();
        std::fs::write(&err_path, b"").unwrap();
        let temp_files = TempOutputFiles {
            stdout_path: out_path.clone(),
            stderr_path: err_path,
        };

        // Fill a 1-slot sink so the next delta hits backpressure.
        let (sink, mut stream) = StreamSink::new(1);
        assert_eq!(
            sink.send(serde_json::json!({ "type": "sentinel" })).await,
            PushOutcome::Sent
        );

        let mut cursor = ShellStreamCursor::new(1024);
        let cancel = CancelToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        let progressed =
            stream_new_shell_deltas(&temp_files, &mut cursor, &sink, &cancel, deadline, false)
                .await;
        assert!(
            !progressed,
            "full sink must backpressure instead of dropping"
        );
        assert_eq!(
            cursor.stdout_offset, 0,
            "offset must not advance on backpressure"
        );
        assert_eq!(cursor.streamed_bytes, 0);

        // Drain the sentinel and retry: chunk-1-payload must be delivered intact.
        let _ = stream.next().await.unwrap();
        let progressed_after =
            stream_new_shell_deltas(&temp_files, &mut cursor, &sink, &cancel, deadline, true).await;
        assert!(progressed_after);
        assert_eq!(cursor.stdout_offset, b"chunk-1-payload".len() as u64);
        sink.close();

        let item = stream.next().await.unwrap().expect("delta frame");
        let frame: ToolStreamFrame = serde_json::from_value(item).unwrap();
        match frame {
            ToolStreamFrame::Delta { delta, .. } => assert_eq!(delta, "chunk-1-payload"),
            other => panic!("expected Delta, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
