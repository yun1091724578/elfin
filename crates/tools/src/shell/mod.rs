//! Cooperatively cancellable `shell` tool with workspace `cwd` confinement, environment-variable
//! allowlisting, and OS process-tree termination:
//! - Clears the inherited parent environment by default and forwards only safe allowlisted
//!   variables (preventing API keys / tokens / secrets from leaking to child processes);
//! - Redirects stdout/stderr to bounded temporary files (zero OS pipe-buffer deadlock, zero
//!   background reader threads) and supplies EOF when stdin is absent;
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

mod bg;
mod cleanup;
pub(crate) mod diagnostics;
mod platform;
pub(crate) mod sandbox_seam;
pub(crate) mod timing;
use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::sandbox::WorkspaceSandbox;
pub(crate) use bg::{
    exec_proc_kill, exec_proc_poll, exec_proc_start, proc_kill_spec, proc_poll_spec,
    proc_start_spec, BackgroundProcessRegistry, OUTPUT_SUPERVISOR_INTERVAL,
};
use corin::core::{run_blocking_io, BlockingError, CancelToken, PushOutcome, StreamSink};
use corin_process::ManagedChild;
use elfin_ir::{
    SandboxStatusReport, ToolDefinition, ToolExecutionOutput, ToolOutputStreamKind,
    ToolResultDetails, ToolSpec, ToolStreamFrame, MAX_SAFE_TIMEOUT_MS,
};
use platform::{
    build_invocation_command, decode_shell_bytes, disk_safety_cap_bytes, format_partial_streams,
    format_shell_output, normalize_shell_command_and_argv, read_delta_chunk, resolve_shell_cwd,
    resolve_shell_program, temp_files_total_bytes, validate_shell_invocation, ShellInvocation,
    TempOutputFiles, MAX_SHELL_STDIN_BYTES,
};
#[cfg(test)]
use platform::{shell_exit_hint, split_streamable_chunk};
use sandbox_seam::{launch_shell_with_boundary, ShellExecutionBoundary, ShellStdio};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::Instant;

const INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(2);
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(15);

pub(crate) fn shell_spec(cfg: &ToolsPluginConfig, workspace_is_git_root: bool) -> ToolSpec {
    let description = match resolve_shell_program(cfg) {
        "cmd" => "Run a Windows command in workspace (single-line via cmd.exe, multi-line via PowerShell: use & \"...\" for quoted paths, no bash << heredocs or interactive pagers like more; prefer argv + stdin for multi-line scripts, and search_files(glob=...)/read_file/edit_file over dir /s or Unix grep/ls/cat/sed/head).",
        "pwsh" | "powershell" => "Run a PowerShell command (single-line or multi-line) in workspace with timeout and cancellation.",
        "bash" => "Run a bash -c command in workspace with timeout and cancellation.",
        _ => "Run a sh -c command in workspace with timeout and cancellation.",
    };
    // Advertise Git-specific fields only on cached Git repo roots or when `commit_base` is set.
    let expose_git_verification = cfg.commit_base.is_some() || workspace_is_git_root;
    let mut properties = serde_json::Map::new();
    properties.insert(
        "command".to_string(),
        json!({
            "type": "string",
            "description": "Shell command line, or executable name/path when argv is set."
        }),
    );
    properties.insert(
        "argv".to_string(),
        json!({
            "type": "array", "items": {"type": "string"},
            "description": "Direct exec args (never repeat executable, e.g. command=python, argv=[\"-m\",\"pytest\"], [] for none). Prefer for verification and `git commit -F -` with stdin."
        }),
    );
    properties.insert(
        "tail_bytes".to_string(),
        json!({
            "type": "integer", "minimum": 1,
            "description": "Return only the last N bytes per stream (capped by config)."
        }),
    );
    if expose_git_verification {
        properties.insert(
            "compare_commit".to_string(),
            json!({
                "type": "string",
                "description": "Run repeatable argv probe twice: disposable clone of full SHA, then live workspace. Exclusive with baseline_commit/delivery_base."
            }),
        );
        properties.insert(
            "baseline_commit".to_string(),
            json!({
                "type": "string",
                "description": "With argv only: run in disposable local Git clone at full SHA (relative cwd; no uncommitted files)."
            }),
        );
        properties.insert(
            "delivery_base".to_string(),
            json!({
                "type": "string",
                "description": "With argv only: append Git branch, HEAD vs full SHA, and status after run. Exclusive with baseline_commit."
            }),
        );
    }
    properties.insert(
        "cwd".to_string(),
        json!({
            "type": "string",
            "description": "Workspace working directory (default: root)."
        }),
    );
    properties.insert(
        "timeout_ms".to_string(),
        json!({
            "type": "integer",
            "minimum": 1,
            "description": "Timeout in ms (bounded by config)."
        }),
    );
    properties.insert(
        "env".to_string(),
        json!({
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "Per-call env overrides (protected loader/auth vars blocked)."
        }),
    );
    properties.insert(
        "stdin".to_string(),
        json!({
            "type": "string",
            "description": "UTF-8 stdin payload (prefer with argv=[\"-\"] to pass multi-line scripts to python/node without shell quoting or heredocs; max 256 KiB)."
        }),
    );
    ToolSpec::serial(ToolDefinition {
        name: "shell".to_string(),
        description: description.to_string(),
        parameters: json!({
            "type": "object",
            "properties": Value::Object(properties),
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
    #[serde(default)]
    command: Option<String>,
    argv: Option<Vec<String>>,
    tail_bytes: Option<usize>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    stdin: Option<String>,
}

/// Host-only entry point for an explicit local user command. Uses the same
/// managed process lifetime and output limits as a shell tool, while retaining
/// the terminal user's environment. Never use for model-provided commands.
pub async fn run_terminal_command(
    cwd: std::path::PathBuf,
    command: String,
    cancel: CancelToken,
) -> Result<String, String> {
    let sandbox = run_blocking_io(cancel.clone(), move |_| WorkspaceSandbox::new(cwd))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let cfg = ToolsPluginConfig {
        enable_shell: true,
        shell_inherit_all_env: true,
        max_shell_output_bytes: 16 * 1024,
        ..Default::default()
    };
    match exec_shell_with_sink(
        ShellRunContext {
            sandbox: &sandbox,
            cfg: &cfg,
            shell_sandbox: None,
            cancel: &cancel,
        },
        json!({"command":command}),
        None,
        None,
    )
    .await
    {
        ToolExecOutcome::Cancelled { message, .. } => Err(message),
        ToolExecOutcome::Completed(out) => {
            let text = out
                .content
                .into_iter()
                .filter_map(|block| match block {
                    elfin_ir::UserContent::Text { text } => Some(text),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            if out.is_error && out.metadata.is_none() {
                Err(text)
            } else {
                Ok(text)
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ShellRunContext<'a> {
    pub(crate) sandbox: &'a WorkspaceSandbox,
    pub(crate) cfg: &'a ToolsPluginConfig,
    pub(crate) shell_sandbox: Option<&'a ShellExecutionBoundary>,
    pub(crate) cancel: &'a CancelToken,
}

pub(crate) async fn exec_shell_with_sink(
    run_ctx: ShellRunContext<'_>,
    args: Value,
    request_timeout_ms: Option<u64>,
    sink: Option<&StreamSink>,
) -> ToolExecOutcome {
    execute_shell(
        run_ctx,
        args,
        request_timeout_ms,
        ShellOutput::Display(sink),
    )
    .await
}

pub(crate) enum ShellOutput<'a> {
    Display(Option<&'a StreamSink>),
    /// Internal machine-readable output. Never mix diagnostics or headers into stdout.
    Stdout,
}

pub(crate) async fn execute_shell(
    run_ctx: ShellRunContext<'_>,
    args: Value,
    request_timeout_ms: Option<u64>,
    mode: ShellOutput<'_>,
) -> ToolExecOutcome {
    execute_shell_with_internal_env(run_ctx, args, &BTreeMap::new(), request_timeout_ms, mode).await
}

pub(crate) async fn execute_shell_with_internal_env(
    run_ctx: ShellRunContext<'_>,
    args: Value,
    internal_env: &BTreeMap<String, String>,
    request_timeout_ms: Option<u64>,
    mode: ShellOutput<'_>,
) -> ToolExecOutcome {
    let ShellRunContext {
        sandbox,
        cfg,
        shell_sandbox,
        cancel,
    } = run_ctx;
    let sandbox_report = shell_sandbox.map(ShellExecutionBoundary::enforcement_report);
    let sink = match mode {
        ShellOutput::Display(sink) => sink,
        ShellOutput::Stdout => None,
    };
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
    let (raw_command, argv) = normalize_shell_command_and_argv(parsed.command, parsed.argv);
    let (cmd_owned, shell_prog) =
        match validate_shell_invocation("shell", cfg, &raw_command, argv.as_deref(), &parsed.env) {
            Ok(v) => v,
            Err(msg) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg)),
        };
    if parsed.tail_bytes == Some(0) {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "tail_bytes must be positive",
        ));
    }
    if parsed.timeout_ms == Some(0) {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "shell timeout_ms must be >= 1",
        ));
    }
    if parsed
        .stdin
        .as_ref()
        .is_some_and(|s| s.len() > MAX_SHELL_STDIN_BYTES)
    {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "shell stdin payload exceeds maximum allowed size ({MAX_SHELL_STDIN_BYTES} bytes)"
        )));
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
    let tail_only = parsed.tail_bytes.is_some();
    let max_output_bytes = parsed
        .tail_bytes
        .unwrap_or(usize::MAX)
        .min(cfg.max_shell_output_bytes);

    let cfg_owned = cfg.clone();
    let sandbox_owned = sandbox.clone();
    let shell_sandbox_owned = shell_sandbox.cloned();
    let cwd_arg = parsed.cwd;
    let mut extra_env = parsed.env;
    for (k, v) in internal_env {
        extra_env.insert(k.clone(), v.clone());
    }
    let stdin_arg = parsed.stdin;
    enum SpawnOutcome {
        Spawned(ManagedChild, TempOutputFiles, String),
        Cancelled {
            certainty: &'static str,
            message: String,
        },
        Failed(String),
    }
    timing::deadline(deadline);
    timing::mark("spawn_queued");
    let trace = timing::current();
    let spawned = run_blocking_io(cancel.clone(), move |task_cancel| {
        timing::stamp(trace.as_deref(), "spawn_worker");
        if task_cancel.is_cancelled() {
            return SpawnOutcome::Cancelled {
                certainty: "not_executed",
                message: "shell command cancelled before start".to_string(),
            };
        }
        let (cwd, cwd_rel) = match resolve_shell_cwd(&sandbox_owned, cwd_arg.as_deref()) {
            Ok(v) => v,
            Err(msg) => return SpawnOutcome::Failed(msg),
        };
        let (mut temp_files, stdout_file, stderr_file) = match TempOutputFiles::create() {
            Ok(v) => v,
            Err(e) => {
                return SpawnOutcome::Failed(format!(
                    "failed to create shell output temp files: {e}"
                ));
            }
        };
        let mut cmd = build_invocation_command(
            ShellInvocation {
                command: &cmd_owned,
                argv: argv.as_deref(),
                cwd: &cwd,
                env: &extra_env,
            },
            &cfg_owned,
        );
        let stdin_file = if let Some(stdin_payload) = stdin_arg.as_deref() {
            match temp_files.attach_stdin(stdin_payload.as_bytes()) {
                Ok(f) => Some(f),
                Err(e) => {
                    return SpawnOutcome::Failed(format!(
                        "failed to stage shell stdin payload: {e}"
                    ));
                }
            }
        } else {
            None
        };
        let stdio = ShellStdio {
            stdin: stdin_file,
            stdout: stdout_file,
            stderr: stderr_file,
        };
        let mut guard =
            match launch_shell_with_boundary(&mut cmd, stdio, shell_sandbox_owned.as_ref()) {
                Ok(g) => g,
                Err(e) => {
                    let hint = if argv.is_some() && e.kind() == std::io::ErrorKind::NotFound
                        && cmd_owned.contains(char::is_whitespace) {
                        " With argv, command must be a single executable name or full path. Put each argument in argv without repeating the executable."
                    } else { "" };
                    return SpawnOutcome::Failed(format!("failed to spawn shell command: {e}{hint}"))
                }
            };
        if task_cancel.is_cancelled() {
            guard.terminate_and_reap();
            drop(temp_files);
            return SpawnOutcome::Cancelled {
                certainty: "unknown",
                message: "shell command cancelled immediately after spawn".to_string(),
            };
        }
        timing::stamp(trace.as_deref(), "spawned");
        // Return `guard` before `temp_files` so any future drop terminates the child before unlinking.
        SpawnOutcome::Spawned(guard, temp_files, cwd_rel)
    })
    .await;

    // Bind `temp_files` before `guard` so reverse local drop order terminates the child BEFORE
    // unlinking temp files (avoiding Windows sharing-violation `.tmp` leaks on future drop).
    let (temp_files, mut guard, cwd_rel) = match spawned {
        Ok(SpawnOutcome::Spawned(guard, temp_files, cwd_rel)) => (temp_files, guard, cwd_rel),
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
    let mut poll_interval = INITIAL_POLL_INTERVAL;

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
                    check_disk_safety_cap(&temp_files, cfg.max_shell_output_bytes).await
                {
                    let (stdout, stderr, _) =
                        collect_outputs_offloaded(None, temp_files, max_output_bytes, tail_only)
                            .await;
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
                let streams =
                    collect_outputs_offloaded(None, temp_files, max_output_bytes, tail_only).await;
                return completed_process(
                    status,
                    shell_prog,
                    cwd_rel,
                    started,
                    streams,
                    mode,
                    sandbox_report.as_ref(),
                );
            }
            Ok(None) => {
                if let Some(max_temp_bytes) =
                    check_disk_safety_cap(&temp_files, cfg.max_shell_output_bytes).await
                {
                    let (stdout, stderr, _) = collect_outputs_offloaded(
                        Some(guard),
                        temp_files,
                        max_output_bytes,
                        tail_only,
                    )
                    .await;
                    return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                        "[shell output exceeded disk safety cap ({max_temp_bytes} bytes); command killed]\n{}",
                        format_partial_streams(&stdout, &stderr)
                    )));
                }
            }
            Err(e) => {
                let _ =
                    collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes, tail_only)
                        .await;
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
                        check_disk_safety_cap(&temp_files, cfg.max_shell_output_bytes).await
                    {
                        let (stdout, stderr, _) =
                            collect_outputs_offloaded(None, temp_files, max_output_bytes, tail_only).await;
                        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                            "[shell output exceeded disk safety cap ({max_temp_bytes} bytes); command killed]\n{}",
                            format_partial_streams(&stdout, &stderr)
                        )));
                    }
                    let streams =
                        collect_outputs_offloaded(None, temp_files, max_output_bytes, tail_only).await;
                    return completed_process(
                        status,
                        shell_prog,
                        cwd_rel,
                        started,
                        streams,
                        mode,
                        sandbox_report.as_ref(),
                    );
                }
                let (stdout, stderr, _) =
                    collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes, tail_only).await;
                return ToolExecOutcome::Cancelled {
                    certainty: "unknown",
                    message: format!(
                        "[shell cancelled]\n{}",
                        format_partial_streams(&stdout, &stderr)
                    ),
                };
            }
            _ = tokio::time::sleep_until(deadline) => {
                timing::mark("timeout_observed");
                let (stdout, stderr, truncated) =
                    collect_outputs_offloaded(Some(guard), temp_files, max_output_bytes, tail_only).await;
                return ToolExecOutcome::Completed(
                    ToolExecutionOutput::err_text(format!(
                        "[shell timed out after {effective_timeout_ms}ms; partial output, final effect unknown]\n{}",
                        format_partial_streams(&stdout, &stderr)
                    ))
                    .with_details(&ToolResultDetails::Shell {
                        exit_code: None,
                        timed_out: true,
                        truncated,
                        timeout_ms: Some(effective_timeout_ms),
                        duration_ms: started.elapsed().as_millis() as u64,
                        cwd: Some(cwd_rel),
                        shell_program: Some(shell_prog.to_string()),
                        test_signal: diagnostics::observe(&stdout, &stderr),
                    }),
                );
            }
            _ = tokio::time::sleep(poll_interval) => {
                poll_interval = (poll_interval * 2).min(MAX_POLL_INTERVAL);
            }
        }
    }
}

/// Normal exit and cancellation racing with exit share one terminal representation.
fn completed_process(
    status: std::process::ExitStatus,
    program: &str,
    cwd: String,
    started: Instant,
    (stdout, stderr, truncated): (String, String, bool),
    mode: ShellOutput<'_>,
    sandbox_report: Option<&SandboxStatusReport>,
) -> ToolExecOutcome {
    let exit_code = status.code();
    let test_signal = diagnostics::observe(&stdout, &stderr);
    let formatted = match mode {
        ShellOutput::Stdout if status.success() => {
            if truncated || !stderr.is_empty() {
                return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
                    "incomplete command output or unexpected stderr",
                ));
            }
            stdout
        }
        _ => format_shell_output(
            exit_code,
            &stdout,
            &stderr,
            program == "direct",
            test_signal,
            sandbox_report,
        ),
    };
    let output = if status.success() {
        ToolExecutionOutput::ok_text(formatted)
    } else {
        ToolExecutionOutput::err_text(formatted)
    };
    ToolExecOutcome::Completed(output.with_details(&ToolResultDetails::Shell {
        exit_code,
        timed_out: false,
        truncated,
        timeout_ms: None,
        duration_ms: started.elapsed().as_millis() as u64,
        cwd: Some(cwd),
        shell_program: Some(program.to_owned()),
        test_signal,
    }))
}

async fn check_disk_safety_cap(
    temp_files: &TempOutputFiles,
    max_output_bytes: usize,
) -> Option<u64> {
    let max_temp_bytes = disk_safety_cap_bytes(max_output_bytes);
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
        deadline.min(Instant::now() + MAX_POLL_INTERVAL)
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

async fn collect_outputs_offloaded(
    guard: Option<ManagedChild>,
    files: TempOutputFiles,
    limit: usize,
    tail_only: bool,
) -> (String, String, bool) {
    // Cleanup & output reads MUST finish even when the tool's cancel token is already cancelled.
    timing::mark("cleanup_queued");
    let trace = timing::current();
    run_blocking_io(CancelToken::new(), move |_| {
        cleanup::collect(guard, files, limit, tail_only, trace.as_deref())
    })
    .await
    .unwrap_or_else(|_| (String::new(), String::new(), true))
}

pub(crate) fn compute_effective_timeout_ms(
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
        // Preserve the existing short, explicit shell timeout semantics.
        ms = ms.min(if req > 500 {
            platform::wait_budget_ms(req)
        } else {
            req
        });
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
            58_500
        );
        assert_eq!(
            compute_effective_timeout_ms(30_000, 180_000, Some(90_000), Some(90_000)),
            88_500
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
            stdin_path: None,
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

    #[test]
    fn h2_path_sanitizer_strips_all_relative_entries_for_direct_and_shell_commands() {
        let sep = if cfg!(windows) { ";" } else { ":" };
        let good_a = if cfg!(windows) {
            r"C:\Windows\System32"
        } else {
            "/usr/bin"
        };
        let good_b = if cfg!(windows) {
            r"C:\Tools\bin"
        } else {
            "/bin"
        };
        let dirty = [
            "",
            ".",
            "./",
            ".\\",
            "./bin",
            "bin",
            "../tools",
            "node_modules/.bin",
            "C:foo",
            "\\bin",
            good_a,
            "",
            good_b,
            "",
        ]
        .join(sep);
        let cleaned = platform::sanitize_path_env_value(std::ffi::OsStr::new(&dirty));
        let entries: Vec<std::path::PathBuf> = std::env::split_paths(&cleaned).collect();
        let expected = vec![
            std::path::PathBuf::from(good_a),
            std::path::PathBuf::from(good_b),
        ];
        assert_eq!(entries, expected);

        let cfg = ToolsPluginConfig {
            shell_env_allowlist: vec!["PATH".to_string()],
            ..Default::default()
        };
        let mut extra_env = BTreeMap::new();
        extra_env.insert("PATH".to_string(), dirty);

        let direct_cmd = platform::build_direct_command(
            "git",
            &["--version".to_string()],
            &std::env::temp_dir(),
            &cfg,
            &extra_env,
        );
        let shell_cmd =
            platform::build_shell_command("echo ok", &std::env::temp_dir(), &cfg, &extra_env);

        for (label, cmd) in [("direct", direct_cmd), ("shell", shell_cmd)] {
            let child_path = cmd
                .get_envs()
                .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")))
                .and_then(|(_, v)| v)
                .unwrap_or_else(|| panic!("PATH must remain set on {label} command"));
            let child_entries: Vec<std::path::PathBuf> =
                std::env::split_paths(child_path).collect();
            assert_eq!(
                child_entries, expected,
                "{label} command must strip all relative PATH entries"
            );
        }
    }

    #[test]
    fn shell_spec_gates_git_verification_fields_on_git_workspace_or_commit_base() {
        let base = std::env::temp_dir().join(format!("elfin_shell_spec_{}", std::process::id()));
        let non_git = base.join("plain");
        let git_ws = base.join("repo");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&non_git).expect("plain dir");
        std::fs::create_dir_all(git_ws.join(".git")).expect("git dir");

        let plain_sbx = WorkspaceSandbox::new(&non_git).expect("plain sandbox");
        assert!(!plain_sbx.is_git_root());
        let plain_spec = shell_spec(&ToolsPluginConfig::default(), plain_sbx.is_git_root());
        let plain_props = plain_spec.definition.parameters["properties"]
            .as_object()
            .expect("properties object");
        for k in ["baseline_commit", "compare_commit", "delivery_base"] {
            assert!(!plain_props.contains_key(k), "plain must omit {k}");
        }
        let git_sbx = WorkspaceSandbox::new(&git_ws).expect("git sandbox");
        assert!(git_sbx.is_git_root());
        let git_spec = shell_spec(&ToolsPluginConfig::default(), git_sbx.is_git_root());
        let git_props = git_spec.definition.parameters["properties"]
            .as_object()
            .expect("properties object");
        for k in ["baseline_commit", "compare_commit", "delivery_base"] {
            assert!(git_props.contains_key(k), "git must expose {k}");
        }
        let cb_spec = shell_spec(
            &ToolsPluginConfig {
                commit_base: Some("a".repeat(40)),
                ..Default::default()
            },
            false,
        );
        assert!(cb_spec.definition.parameters["properties"]["delivery_base"].is_object());
        let _ = std::fs::remove_dir_all(&base);
    }
}
